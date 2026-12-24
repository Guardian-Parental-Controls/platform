import json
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


def test_podman_network_namespace_join_failure_refuses_host_fallback(tmp_path):
    state = tmp_path / 'podman-state.json'
    log = tmp_path / 'podman-args.jsonl'
    script = tmp_path / 'podman'
    script.write_text(f'''#!{sys.executable}
import json, sys
from pathlib import Path
state = Path({str(state)!r})
log = Path({str(log)!r})
args = sys.argv[1:]
with log.open('a') as handle:
    handle.write(json.dumps(args) + '\\n')
if args[:2] == ['container', 'exists']:
    sys.exit(1)
if args[:1] == ['run']:
    print('Error: cannot find specified network namespace path: faccessat {NAMESPACE}: permission denied', file=sys.stderr)
    sys.exit(125)
print('unsupported', file=sys.stderr)
sys.exit(2)
''')
    script.chmod(0o700)
    runtime = PodmanRuntime(str(script))
    spec = WorkspaceSpec(
        WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 2, 1024,
        network_namespace=NAMESPACE,
    )
    with pytest.raises(RuntimeFailure) as excinfo:
        runtime.launch(spec)
    message = str(excinfo.value)
    assert 'refusing to fall back to host networking' in message
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    run = [line for line in lines if line[:1] == ['run']][0]
    assert f'--network=ns:{NAMESPACE}' in run
    assert '--network=none' not in run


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
