import json
import os
import stat
import sys

import pytest

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import BoundaryError, RuntimeFailure
from guardian_supervisor.images import ImageCatalogue
from guardian_supervisor.runtime import PodmanRuntime, WorkspaceSpec
from guardian_supervisor.storage import WorkspacePaths
from guardian_supervisor.supervisor import WorkspaceSupervisor

from test_supervisor_flow import (
    IMAGE,
    VALID_TOKEN,
    WS_ID,
    FakeApi,
    FakeClock,
    FakeRuntime,
    make_bootstrap,
)
from test_vm_supervisor import make_vm_base, vm_bootstrap

NAMESPACE = '/proc/4242/ns/net'


class FakeEnforcer:
    def __init__(self, *, fail_prepare=False):
        self.fail_prepare = fail_prepare
        self.calls = []
        self.active = False

    def prepare(self, public_id):
        self.calls.append(('prepare', public_id))
        if self.fail_prepare:
            raise RuntimeError('nftables apply failed in workspace namespace')
        self.active = True
        return {
            'public_id': public_id,
            'namespace_path': NAMESPACE,
            'holder_pid': 4242,
            'gateway_host': '10.0.2.2',
            'gateway_ports': [80, 443, 8080],
            'mode': 'gateway-only',
            'rules_installed': True,
            'pasta_started': True,
        }

    def namespace_for(self, public_id):
        return NAMESPACE if self.active else None

    def cleanup(self, public_id):
        self.calls.append(('cleanup', public_id))
        existed = self.active
        self.active = False
        return existed


def make_net_supervisor(tmp_path, *, enforcer=None, fail_prepare=False, bootstrap=None):
    token = VALID_TOKEN
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=token,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        poll_interval=0.2,
        net_enforce_enabled=True,
        net_gateway_ports=(80, 443, 8080),
    )
    enforcer = enforcer or FakeEnforcer(fail_prepare=fail_prepare)
    runtime = FakeRuntime()
    api = FakeApi(bootstrap or make_bootstrap())
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        paths=WorkspacePaths(config.workspaces_root),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        net_enforcer=enforcer,
        clock=FakeClock(),
    )
    return supervisor, api, runtime, enforcer


def test_podman_workspace_spec_network_namespace_validation_and_args(tmp_path):
    base = WorkspaceSpec(WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024)
    assert '--network=none' in PodmanRuntime('/usr/bin/podman').build_run_args(base)

    namespaced = WorkspaceSpec(
        WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024,
        network_namespace=NAMESPACE,
    )
    args = PodmanRuntime('/usr/bin/podman').build_run_args(namespaced)
    assert f'--network=ns:{NAMESPACE}' in args
    assert '--network=none' not in args
    for bad in ('proc/123/ns/net', '/proc/0/ns/net', '/proc/12/ns/user', '/tmp/ns', 'ns:/proc/1/ns/net'):
        with pytest.raises(BoundaryError):
            WorkspaceSpec(
                WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024,
                network_namespace=bad,
            )


def test_network_enforcement_prepared_for_launch_and_cleaned_on_stop_reset_delete(tmp_path):
    supervisor, api, runtime, enforcer = make_net_supervisor(tmp_path)
    assert supervisor.tick()['state'] == 'running'
    assert enforcer.calls[0] == ('prepare', WS_ID)
    launch_calls = [call for call in runtime.calls if call[0] == 'launch']
    assert len(launch_calls) == 1
    spec = launch_calls[0][1]
    assert spec.network_namespace == NAMESPACE
    assert api.reports[-1]['resources']['network'] == 'gateway-enforced'
    assert api.reports[-1]['resources']['runtime_kind'] == 'rootless-podman'

    # Stop cleans up the namespace; relaunch prepares it again.
    api.bootstrap.update(desired_state='stopped', desired_revision=2, pending_action='stop')
    assert supervisor.tick()['state'] == 'stopped'
    assert ('cleanup', WS_ID) in enforcer.calls
    api.bootstrap.update(desired_state='running', desired_revision=3, pending_action='launch')
    assert supervisor.tick()['state'] == 'running'
    assert len([call for call in enforcer.calls if call[0] == 'prepare']) == 2

    # Reset tools cleans up and relaunches with a freshly prepared namespace.
    api.bootstrap.update(desired_state='running', desired_revision=4, pending_action='reset_tools')
    assert supervisor.tick()['state'] == 'running'
    assert [call[0] for call in enforcer.calls].count('cleanup') == 2
    assert [call[0] for call in enforcer.calls].count('prepare') == 3

    # Reset clean with desired stopped removes everything and cleans up.
    enforcer.active = True
    api.bootstrap.update(desired_state='stopped', desired_revision=5, pending_action='reset_clean')
    assert supervisor.tick()['state'] == 'stopped'
    assert [call[0] for call in enforcer.calls].count('cleanup') == 3

    # Delete also cleans up even when the runtime has no container.
    enforcer.active = True
    api.bootstrap.update(desired_state='deleted', desired_revision=6, pending_action='delete')
    assert supervisor.tick()['state'] == 'deleted'
    assert [call[0] for call in enforcer.calls].count('cleanup') == 4
    assert not supervisor.paths.workspace_exists(WS_ID)


def test_network_prepare_failure_fails_closed_before_launch(tmp_path):
    supervisor, api, runtime, enforcer = make_net_supervisor(tmp_path, fail_prepare=True)
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'network enforcement failed' in result['detail']
    assert runtime.calls == []
    events = [event for batch in api.batches for event in batch['events']]
    assert [event['outcome'] for event in events] == ['requested', 'failed']
    assert events[-1]['action'] == 'workspace.launch'


def _write_fake_wrapper_tools(tmp_path):
    log = tmp_path / 'wrapper-log.jsonl'
    fail_marker = tmp_path / 'wrapper-fail'
    podman = tmp_path / 'fake-podman'
    nsenter = tmp_path / 'fake-nsenter'
    unshare = tmp_path / 'fake-unshare'
    common = f'''
import json, os, sys
from pathlib import Path
def log(prog, args):
    with Path({str(log)!r}).open('a') as handle:
        handle.write(json.dumps({{'prog': prog, 'argv': [sys.argv[0], *args], 'env': dict(os.environ)}}) + '\\n')
'''
    podman.write_text(f'''#!{sys.executable}
{common}
args = sys.argv[1:]
log('podman', args)
if args[:2] == ['container', 'exists']:
    sys.exit(1)
if args[:1] == ['run']:
    print('fake-container-id')
    sys.exit(0)
if args[:1] == ['rm']:
    sys.exit(0)
print('unsupported fake podman command', file=sys.stderr)
sys.exit(2)
''')
    nsenter.write_text(f'''#!{sys.executable}
{common}
args = sys.argv[1:]
log('nsenter', args)
if Path({str(fail_marker)!r}).exists():
    print('fake nsenter wrapper failure', file=sys.stderr)
    sys.exit(42)
index = args.index('--preserve-credentials') + 1
command = args[index:]
os.execv(command[0], command)
''')
    unshare.write_text(f'''#!{sys.executable}
{common}
args = sys.argv[1:]
log('unshare', args)
if args[:3] != ['--mount', '--propagation', 'private']:
    print('unexpected unshare wrapper arguments', file=sys.stderr)
    sys.exit(91)
command = args[3:]
os.execv(command[0], command)
''')
    for script in (podman, nsenter, unshare):
        script.chmod(0o700)
    return podman, nsenter, unshare, log, fail_marker


def _wrapper_entries(log):
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


def test_namespaced_launch_uses_fixed_wrapper_argv_and_sanitized_env(tmp_path, monkeypatch):
    podman, nsenter, unshare, log, _ = _write_fake_wrapper_tools(tmp_path)
    runtime_root = tmp_path / 'runtime-state'
    runtime = PodmanRuntime(
        str(podman),
        runtime_root=runtime_root,
        nsenter_path=str(nsenter),
        unshare_path=str(unshare),
    )
    secret_values = {
        'GUARDIAN_WORKSPACE_TOKEN': VALID_TOKEN,
        'SUPERVISOR_TOKEN': 'supervisor-secret',
        'CONTAINER_HOST': 'unix:///run/user/1000/podman/podman.sock',
        'DOCKER_HOST': 'tcp://127.0.0.1:2375',
        'LD_PRELOAD': '/tmp/injected.so',
        '_CONTAINERS_USERNS_CONFIGURED': 'attacker-value',
        '_CONTAINERS_ROOTLESS_UID': '0',
    }
    for key, value in secret_values.items():
        monkeypatch.setenv(key, value)
    spec = WorkspaceSpec(
        WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024,
        network_namespace=NAMESPACE,
    )
    runtime.launch(spec)
    entries = _wrapper_entries(log)
    assert [entry['prog'] for entry in entries] == ['podman', 'nsenter', 'unshare', 'podman']
    rm_entry, nsenter_entry, unshare_entry, run_entry = entries
    name = f'guardian-ws-{WS_ID}'

    # The initial cleanup talks to host Podman directly, without wrapper-only env.
    assert rm_entry['argv'][1:] == ['rm', '--force', name]
    assert rm_entry['env']['XDG_RUNTIME_DIR'] == str(runtime_root / WS_ID / 'run')
    assert rm_entry['env']['TMPDIR'] == str(runtime_root / WS_ID / 'tmp')
    assert '_CONTAINERS_USERNS_CONFIGURED' not in rm_entry['env']
    assert '_CONTAINERS_ROOTLESS_UID' not in rm_entry['env']

    # Wrapper enters holder user+net namespace, then a private mount namespace.
    assert nsenter_entry['argv'][1:] == [
        '--target', '4242',
        '--user',
        '--net',
        '--preserve-credentials',
        str(unshare),
        '--mount',
        '--propagation', 'private',
        str(podman),
        *run_entry['argv'][1:],
    ]
    assert unshare_entry['argv'][1:] == [
        '--mount',
        '--propagation', 'private',
        str(podman),
        *run_entry['argv'][1:],
    ]

    # The wrapper simulates rootless Podman with trusted internal env only.
    for entry in (nsenter_entry, unshare_entry, run_entry):
        env = entry['env']
        assert env['XDG_RUNTIME_DIR'] == str(runtime_root / WS_ID / 'run')
        assert env['TMPDIR'] == str(runtime_root / WS_ID / 'tmp')
        assert env['_CONTAINERS_USERNS_CONFIGURED'] == 'done'
        assert env['_CONTAINERS_ROOTLESS_UID'] == str(os.getuid())
        assert env['_CONTAINERS_ROOTLESS_GID'] == str(os.getgid())
        for key in secret_values:
            if key.startswith('_CONTAINERS_'):
                continue
            assert key not in env
        assert VALID_TOKEN not in env.values()
    run_dir = runtime_root / WS_ID / 'run'
    tmp_dir = runtime_root / WS_ID / 'tmp'
    for path in (runtime_root, runtime_root / WS_ID, run_dir, tmp_dir):
        info = path.lstat()
        assert stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
        assert info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) == 0o700

    # Podman itself runs inside the namespace with --network=host, keeping every
    # fixed isolation flag and the private bind mounts intact.
    podman_args = run_entry['argv'][1:]
    assert podman_args[0] == 'run'
    assert podman_args.count('--network=host') == 1
    assert f'--network=ns:{NAMESPACE}' not in podman_args
    assert '--network=none' not in podman_args
    assert '--pull=never' in podman_args
    assert '--read-only' in podman_args
    assert '--userns=keep-id' in podman_args
    assert '--cap-drop=ALL' in podman_args
    assert '--security-opt=no-new-privileges' in podman_args
    seccomp_options = [value for value in podman_args if value.startswith('--security-opt=seccomp=')]
    assert len(seccomp_options) == 1
    assert seccomp_options[0] != '--security-opt=seccomp=unconfined'
    assert '--privileged' not in podman_args
    assert '--device' not in podman_args
    assert not any('docker.sock' in value or 'podman.sock' in value for value in podman_args)
    assert podman_args.count('--volume') == 2
    assert f'{tmp_path / "project"}:/workspace/project:rw,Z' in podman_args
    assert f'{tmp_path / "env"}:/workspace/env:rw,Z' in podman_args
    assert podman_args[-1] == IMAGE


def test_podman_network_namespace_wrapper_failure_refuses_host_fallback(tmp_path):
    podman, nsenter, unshare, log, fail_marker = _write_fake_wrapper_tools(tmp_path)
    fail_marker.write_text('1')
    runtime = PodmanRuntime(
        str(podman),
        runtime_root=tmp_path / 'runtime-state',
        nsenter_path=str(nsenter),
        unshare_path=str(unshare),
    )
    spec = WorkspaceSpec(
        WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024,
        network_namespace=NAMESPACE,
    )
    with pytest.raises(RuntimeFailure) as excinfo:
        runtime.launch(spec)
    message = str(excinfo.value)
    assert 'refusing to fall back to host networking' in message
    assert 'fake nsenter wrapper failure' in message
    entries = _wrapper_entries(log)
    assert [entry['prog'] for entry in entries] == ['podman', 'nsenter']
    assert entries[0]['argv'][1:] == ['rm', '--force', f'guardian-ws-{WS_ID}']
    assert entries[1]['argv'][1:6] == [
        '--target', '4242', '--user', '--net', '--preserve-credentials',
    ]
    # Never invoke a direct Podman run (or host networking) on wrapper failure.
    assert not any(
        entry['prog'] == 'podman' and entry['argv'][1:2] == ['run']
        for entry in entries
    )


def test_podman_network_namespace_missing_wrapper_tool_fails_closed(tmp_path):
    podman, nsenter, unshare, log, _ = _write_fake_wrapper_tools(tmp_path)
    runtime = PodmanRuntime(
        str(podman),
        runtime_root=tmp_path / 'runtime-state',
        nsenter_path=str(tmp_path / 'missing-nsenter'),
        unshare_path=str(unshare),
    )
    spec = WorkspaceSpec(
        WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024,
        network_namespace=NAMESPACE,
    )
    with pytest.raises(RuntimeFailure) as excinfo:
        runtime.launch(spec)
    assert 'refusing to fall back to host networking' in str(excinfo.value)
    entries = _wrapper_entries(log)
    assert entries and all(entry['prog'] == 'podman' for entry in entries)
    assert not any(entry['argv'][1:2] == ['run'] for entry in entries)


def test_podman_runtime_refuses_host_network_namespace(tmp_path):
    runtime = PodmanRuntime('/usr/bin/podman', runtime_root=tmp_path / 'runtime-state')
    spec = WorkspaceSpec(
        WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024,
        network_namespace=f'/proc/{os.getpid()}/ns/net',
    )
    with pytest.raises(BoundaryError):
        runtime.build_namespaced_run_argv(spec)


def test_vm_profile_never_uses_net_enforcer(tmp_path):
    base, digest = make_vm_base(tmp_path)
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        net_enforce_enabled=True,
        net_gateway_ports=(80, 443),
        poll_interval=0.2,
    )
    from guardian_supervisor.vm_images import VMImageCatalogue

    class VM:
        def __init__(self):
            self.state = None
            self.calls = []

        def status(self, public_id):
            return self.state

        def launch(self, spec):
            self.calls.append(('launch', spec))
            self.state = 'running'
            return spec.public_id

        def pause(self, public_id):
            self.state = 'paused'

        def unpause(self, public_id):
            self.state = 'running'

        def stop(self, public_id):
            self.state = 'stopped'

        def remove(self, public_id, missing_ok=False):
            existed = self.state is not None
            self.state = None
            return existed

    enforcer = FakeEnforcer()
    api = FakeApi(vm_bootstrap())
    vm = VM()
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=FakeRuntime(),
        vm_runtime=vm,
        vm_images=VMImageCatalogue({
            'security-lab@mvp-1': {'base_image_path': str(base), 'sha256': digest},
        }),
        net_enforcer=enforcer,
        paths=WorkspacePaths(config.workspaces_root),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
    )
    assert supervisor.tick()['state'] == 'running'
    assert enforcer.calls == []
    assert api.reports[-1]['resources']['runtime_kind'] == 'kvm-vm'
    assert api.reports[-1]['resources']['network'] == 'none'
    spec = vm.calls[0][1]
    assert not hasattr(spec, 'network_namespace')


def test_network_enforcer_config_failure_fails_closed_at_launch(tmp_path, monkeypatch):
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        net_enforce_enabled=True,
        net_gateway_ports=(80,),
        poll_interval=0.2,
    )
    import guardian_supervisor.supervisor as supervisor_mod
    monkeypatch.setattr(supervisor_mod, 'ensure_sibling_packages', lambda: None)
    # Force enforcer construction failure by making the import fail.
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == 'guardian_net_enforce':
            raise ImportError('no net enforce')
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, '__import__', fake_import)
    runtime = FakeRuntime()
    supervisor = WorkspaceSupervisor(
        config,
        api=FakeApi(make_bootstrap()),
        runtime=runtime,
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        paths=WorkspacePaths(config.workspaces_root),
        clock=FakeClock(),
    )
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'Network enforcement is enabled but unavailable' in result['detail']
    assert runtime.calls == []
