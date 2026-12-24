"""Unit tests for host-guard subordinate identity mapping in the supervisor."""

import json
import os
import sys

import pytest

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import BoundaryError, ConfigError, RuntimeFailure
from guardian_supervisor.mount_acl import (
    MountAclError,
    mount_acl_specs,
    sync_mount_acls,
)
from guardian_supervisor.preflight import run_preflight
from guardian_supervisor.runtime import PodmanRuntime, WorkspaceSpec

from test_host_guard import (
    PidFakeRuntime,
    make_host_guard_supervisor,
)
from test_preflight import _run, _setup
from test_supervisor_flow import IMAGE, VALID_TOKEN, WS_ID, FakeApi, FakeClock, FakeRuntime, make_bootstrap
from test_vm_supervisor import make_vm_supervisor
from guardian_supervisor.images import ImageCatalogue
from guardian_supervisor.storage import WorkspacePaths
from guardian_supervisor.supervisor import WorkspaceSupervisor

from guardian_host_guard import ProcessHostIdentity

NAMESPACE = '/proc/4242/ns/net'


def _config(tmp_path, **overrides):
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
    }
    values.update(overrides)
    return SupervisorConfig(**values)


def _observed(uid=524288, gid=524288):
    return ProcessHostIdentity(
        pid=4242,
        real_uid=uid,
        effective_uid=uid,
        saved_uid=uid,
        fs_uid=uid,
        real_gid=gid,
        effective_gid=gid,
        saved_gid=gid,
        fs_gid=gid,
    )


def _mapping_spec(tmp_path, **overrides):
    values = {
        'public_id': WS_ID,
        'image_id': IMAGE,
        'project_dir': str(tmp_path / 'project'),
        'env_dir': str(tmp_path / 'env'),
        'cpu_cores': 2,
        'memory_mb': 1024,
        'subuid_start': 524288,
        'subuid_count': 4096,
        'subgid_start': 624288,
        'subgid_count': 4096,
    }
    values.update(overrides)
    return WorkspaceSpec(**values)


def test_config_identity_mapping_defaults_validation_env_and_cli(tmp_path, monkeypatch, capsys):
    assert _config(tmp_path).host_guard_identity_mapping is False
    with pytest.raises(ConfigError):
        _config(tmp_path, host_guard_identity_mapping=True)
    with pytest.raises(ConfigError):
        _config(
            tmp_path, host_guard_enabled=True, host_guard_identity_mapping='yes',
        )

    enabled = _config(
        tmp_path,
        host_guard_enabled=True,
        host_guard_identity_mapping=True,
    )
    assert enabled.host_guard_identity_mapping is True

    config = SupervisorConfig.from_values(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=str(tmp_path / 'state'),
        workspaces_root=str(tmp_path / 'workspaces'),
        images_file=str(tmp_path / 'images.json'),
        env={
            'GUARDIAN_SUPERVISOR_HOST_GUARD': 'true',
            'GUARDIAN_SUPERVISOR_HOST_GUARD_IDENTITY_MAPPING': 'true',
        },
    )
    assert config.host_guard_enabled is True
    assert config.host_guard_identity_mapping is True
    with pytest.raises(ConfigError):
        SupervisorConfig.from_values(
            server_url='http://127.0.0.1:5000',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=str(tmp_path / 'state'),
            workspaces_root=str(tmp_path / 'workspaces'),
            images_file=str(tmp_path / 'images.json'),
            env={'GUARDIAN_SUPERVISOR_HOST_GUARD_IDENTITY_MAPPING': 'yes'},
        )

    from guardian_supervisor import cli
    from guardian_supervisor import preflight as preflight_mod

    captured = {}

    class FakeConfig:
        @staticmethod
        def from_values(**kwargs):
            captured.update(kwargs)
            return object()

    monkeypatch.setattr(cli, 'SupervisorConfig', FakeConfig)
    monkeypatch.setattr(preflight_mod, 'run_preflight', lambda cfg: {'ready': True, 'checks': []})
    code = cli.main([
        '--preflight', '--host-guard', '--host-guard-identity-mapping',
    ])
    assert code == 0
    assert captured['host_guard_enabled'] is True
    assert captured['host_guard_identity_mapping'] is True
    assert json.loads(capsys.readouterr().out) == {'ready': True, 'checks': []}


def test_runtime_identity_mapping_arguments_preserve_hardening(tmp_path):
    spec = _mapping_spec(tmp_path)
    assert spec.identity_mapping is True
    runtime = PodmanRuntime('/usr/bin/podman')
    args = runtime.build_run_args(spec)
    assert '--userns=keep-id' not in args
    uid_index = args.index('--uidmap')
    assert args[uid_index + 1] == '0:@524288:4096'
    gid_index = args.index('--gidmap')
    assert args[gid_index + 1] == '0:@624288:4096'
    user_index = args.index('--user')
    assert args[user_index + 1] == '0:0'
    for flag in (
        '--pull=never', '--restart=no', '--read-only', '--cap-drop=ALL',
        '--security-opt=no-new-privileges', '--network=none',
    ):
        assert flag in args
    seccomp_options = [value for value in args if value.startswith('--security-opt=seccomp=')]
    assert len(seccomp_options) == 1
    assert 'unconfined' not in seccomp_options[0]
    assert args[-1] == IMAGE
    assert args.count('--volume') == 2
    assert '--privileged' not in args
    assert '--device' not in args

    namespaced = _mapping_spec(tmp_path, network_namespace=NAMESPACE)
    namespaced_args = runtime.build_namespaced_run_argv(namespaced)
    assert '--network=host' in namespaced_args
    assert '--uidmap' in namespaced_args
    assert '0:@524288:4096' in namespaced_args
    assert '0:@624288:4096' in namespaced_args
    assert '--userns=keep-id' not in namespaced_args
    assert '--user' in namespaced_args

    default_args = runtime.build_run_args(
        WorkspaceSpec(
            WS_ID, IMAGE, str(tmp_path / 'project'), str(tmp_path / 'env'), 1, 512,
        )
    )
    assert '--userns=keep-id' in default_args
    assert '--uidmap' not in default_args

    with pytest.raises(BoundaryError):
        _mapping_spec(tmp_path, subuid_count=None)
    with pytest.raises(BoundaryError):
        _mapping_spec(tmp_path, subuid_start=0)
    with pytest.raises(BoundaryError):
        _mapping_spec(tmp_path, subgid_start=2 ** 32 - 3, subgid_count=10)
    with pytest.raises(BoundaryError):
        _mapping_spec(tmp_path, subuid_count=True)
    overlap = _mapping_spec(
        tmp_path,
        subuid_start=max(1, os.geteuid()),
        subuid_count=1,
        subgid_start=624288,
        subgid_count=4096,
    )
    with pytest.raises(BoundaryError):
        runtime.build_run_args(overlap)


def test_runtime_identity_mapping_requires_mount_acl_tool_and_applies_acl(tmp_path):
    project = tmp_path / 'project'
    env_dir = tmp_path / 'env'
    project.mkdir()
    env_dir.mkdir()
    (project / 'host.txt').write_text('host')
    log = tmp_path / 'setfacl-log.jsonl'
    setfacl = tmp_path / 'fake-setfacl'
    setfacl.write_text(
        f'#!{sys.executable}\n'
        'import json, sys\n'
        f'with open({str(log)!r}, "a") as handle:\n'
        '    handle.write(json.dumps(sys.argv[1:]) + "\\n")\n',
        encoding='utf-8',
    )
    setfacl.chmod(0o700)
    spec = _mapping_spec(tmp_path)
    runtime = PodmanRuntime('/usr/bin/podman', setfacl_path=str(setfacl))
    info = runtime._sync_identity_mounts(spec)
    assert info['directories'] == 2
    assert info['files'] == 1
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(entries) == 2
    for entry in entries:
        assert entry[0] == '-n'
        assert entry[1] == '-m'
    assert any('u:524288:rwX' in entry[2] for entry in entries)
    assert any('d:u:524288:rwX' in entry[2] for entry in entries)

    missing = PodmanRuntime('/usr/bin/podman', setfacl_path=str(tmp_path / 'missing-setfacl'))
    with pytest.raises(RuntimeFailure) as excinfo:
        missing._sync_identity_mounts(spec)
    assert 'setfacl' in str(excinfo.value)


def test_mount_acl_specs_and_sync_rejects_unsafe_layouts(tmp_path):
    directory_spec, file_spec = mount_acl_specs(
        workspace_uid=524288, supervisor_uid=1000,
    )
    assert 'u:524288:rwX' in directory_spec
    assert 'u:1000:rwX' in directory_spec
    assert 'm::rwX' in directory_spec
    assert 'd:u:524288:rwX' in directory_spec
    assert 'd:u:1000:rwX' in directory_spec
    assert 'd:m::rwX' in directory_spec
    assert 'u:524288:rwX' in file_spec
    assert 'd:' not in file_spec
    with pytest.raises(MountAclError):
        mount_acl_specs(workspace_uid=1000, supervisor_uid=1000)
    with pytest.raises(MountAclError):
        mount_acl_specs(workspace_uid=-1, supervisor_uid=1000)

    project = tmp_path / 'project'
    env_dir = tmp_path / 'env'
    project.mkdir()
    env_dir.mkdir()
    (project / 'file.txt').write_text('x')
    (project / 'sub').mkdir()
    (project / 'sub' / 'nested.txt').write_text('y')
    link = project / 'link'
    link.symlink_to(project / 'file.txt')
    log = tmp_path / 'log'
    setfacl = tmp_path / 'setfacl'
    setfacl.write_text(
        f'#!{sys.executable}\nimport json,sys\nwith open({str(log)!r},"a") as h:\n    h.write(json.dumps(sys.argv[1:])+"\\n")\n',
        encoding='utf-8',
    )
    setfacl.chmod(0o700)
    result = sync_mount_acls(
        (project, env_dir),
        workspace_uid=524288,
        supervisor_uid=os.geteuid(),
        setfacl_path=str(setfacl),
    )
    assert result['directories'] == 3
    assert result['files'] == 2
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    all_paths = [part for call in calls for part in call[3:]]
    assert str(link) not in all_paths
    assert (project / 'sub' / 'nested.txt').as_posix() in all_paths

    bad_root = tmp_path / 'bad-root'
    bad_root.symlink_to(project)
    with pytest.raises(MountAclError):
        sync_mount_acls(
            (bad_root,), workspace_uid=524288, supervisor_uid=os.geteuid(),
            setfacl_path=str(setfacl),
        )


def test_supervisor_maps_verified_identity_and_reports_process_host_ids(tmp_path, monkeypatch):
    observed = _observed()
    calls = []

    def fake_verify(pid, identity, *, host_uid=None, host_gid=None):
        calls.append((pid, identity, host_uid, host_gid))
        return observed

    monkeypatch.setattr(
        'guardian_supervisor.supervisor._verify_host_process_identity', fake_verify,
    )
    runtime = PidFakeRuntime(pid=4242)
    supervisor, api, runtime, guard, _config_obj = make_host_guard_supervisor(
        tmp_path,
        runtime=runtime,
        config_overrides={'host_guard_identity_mapping': True},
    )
    result = supervisor.tick()
    assert result['state'] == 'running'
    launch_calls = [call for call in runtime.calls if call[0] == 'launch']
    assert len(launch_calls) == 1
    spec = launch_calls[0][1]
    assert spec.subuid_start == 524288
    assert spec.subuid_count == 4096
    assert spec.subgid_start == 524288
    assert spec.subgid_count == 4096
    assert calls and calls[0][0] == 4242
    assert calls[0][1].subuid_start == 524288
    assert calls[0][2] == os.geteuid()
    assert calls[0][3] == os.getegid()

    report = api.reports[-1]['resources']['host_guard']
    assert report['identity_mapping_requested'] is True
    assert report['runtime_uidmap_applied'] is True
    assert report['runtime_process']['pid'] == 4242
    assert report['runtime_process']['host_uid'] == 524288
    assert report['runtime_process']['host_gid'] == 524288
    assert report['runtime_process']['host_uids'] == [524288] * 4
    assert report['mapping_layout']['podman_uidmap'] == '0:@524288:4096'
    assert report['mapping_layout']['podman_gidmap'] == '0:@524288:4096'
    assert 'mapped into the workspace container' in report['identity_note']

    api.bootstrap.update(desired_state='stopped', desired_revision=2, pending_action='stop')
    assert supervisor.tick()['state'] == 'stopped'
    assert supervisor._verified_identity_mapping is None
    assert guard.state == 'released'


def test_supervisor_identity_verification_failure_stops_and_cleans_up(tmp_path, monkeypatch):
    def fail_verify(pid, identity, *, host_uid=None, host_gid=None):
        from guardian_host_guard import IdentityMappingError
        raise IdentityMappingError('process still uses supervisor UID 1000')

    monkeypatch.setattr(
        'guardian_supervisor.supervisor._verify_host_process_identity', fail_verify,
    )
    runtime = PidFakeRuntime(pid=4242)
    supervisor, api, runtime, guard, _config_obj = make_host_guard_supervisor(
        tmp_path,
        runtime=runtime,
        config_overrides={'host_guard_identity_mapping': True},
    )
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'host identity verification failed' in result['detail']
    names = [call[0] for call in runtime.calls]
    assert 'launch' in names and 'stop' in names and 'remove' in names
    assert runtime.container is None
    assert guard.cleanup_calls()
    assert supervisor._verified_identity_mapping is None


def test_supervisor_identity_mapping_fails_closed_for_vm_profiles(tmp_path, monkeypatch):
    supervisor, api, runtime, vm_runtime, config = make_vm_supervisor(
        tmp_path,
        config_overrides={
            'host_guard_enabled': True,
            'host_guard_identity_mapping': True,
            'host_guard_cgroup_backend': 'systemd',
        },
    )

    class FakeGuard:
        def __init__(self):
            self.calls = []

        def prepare(self, public_id, policy, *, range_size=None):
            self.calls.append(('prepare', public_id))
            return {
                'public_id': public_id,
                'state': 'active',
                'identity': {
                    'public_id': public_id,
                    'host_user': 'testuser',
                    'subuid_start': 524288,
                    'subuid_count': 4096,
                    'subgid_start': 524288,
                    'subgid_count': 4096,
                    'state': 'active',
                    'created_at': '2026-01-01T00:00:00+00:00',
                    'updated_at': '2026-01-01T00:00:00+00:00',
                    'released_at': None,
                },
                'limits': {},
                'backend': 'systemd',
                'scope': {'active': True},
            }

        def status(self, public_id):
            return {'public_id': public_id, 'state': 'absent', 'identity': None, 'scope': None}

        def cleanup(self, public_id):
            self.calls.append(('cleanup', public_id))
            return {'public_id': public_id, 'state': 'released', 'released': False}

    guard = FakeGuard()
    supervisor.host_guard = guard
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'only supported for rootless Podman' in result['detail']
    assert vm_runtime.calls == []


def test_preflight_identity_mapping_tools_pass_and_fail_closed(tmp_path, monkeypatch):
    config = _setup(
        tmp_path,
        host_guard_enabled=True,
        host_guard_identity_mapping=True,
        host_guard_range_size=4096,
        host_guard_cgroup_backend='systemd',
    )

    def good_probe(_config):
        return {
            'ok': True,
            'host_user': 'testuser',
            'range_size': 4096,
            'subuid_available': True,
            'subgid_available': True,
            'subuid_start': 524288,
            'subgid_start': 524288,
            'backend': 'systemd',
            'backend_error': None,
        }

    report = _run(config, tmp_path, host_guard_probe=good_probe)
    by_name = {check['name']: check for check in report['checks']}
    assert report['ready'] is True
    assert by_name['host_guard_identity_mapping']['status'] == 'pass'
    for tool in ('newuidmap', 'newgidmap', 'setfacl'):
        assert by_name[f'host_guard_identity_{tool}']['status'] == 'pass'

    import guardian_supervisor.preflight as preflight_mod
    original_tool_path = preflight_mod._tool_path
    monkeypatch.setattr(
        preflight_mod, '_tool_path',
        lambda name: None if name == 'setfacl' else original_tool_path(name),
    )
    missing = _run(config, tmp_path, host_guard_probe=good_probe)
    missing_by_name = {check['name']: check for check in missing['checks']}
    assert missing['ready'] is False
    assert missing_by_name['host_guard_identity_setfacl']['status'] == 'fail'
    assert missing_by_name['host_guard_identity_mapping']['status'] == 'fail'
    assert 'setfacl' in missing_by_name['host_guard_identity_mapping']['detail']
