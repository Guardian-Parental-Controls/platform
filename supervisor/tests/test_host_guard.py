"""Host identity/cgroup guard integration tests for the workspace supervisor."""

import json
from datetime import timedelta

import pytest

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.images import ImageCatalogue
from guardian_supervisor.security import isoformat_z, utc_now
from guardian_supervisor.storage import WorkspacePaths
from guardian_supervisor.supervisor import WorkspaceSupervisor

from test_preflight import _run, _setup
from test_supervisor_flow import (
    IMAGE,
    VALID_TOKEN,
    WS_ID,
    FakeApi,
    FakeClock,
    FakeRuntime,
    make_bootstrap,
)


class FakeHostGuard:
    def __init__(
        self,
        *,
        prepare_error=None,
        attach_error=None,
        cleanup_error=None,
    ):
        self.prepare_error = prepare_error
        self.attach_error = attach_error
        self.cleanup_error = cleanup_error
        self.calls = []
        self.state_calls = []
        self.state = 'absent'
        self.scope_active = False
        self.attached_pid = None
        self.identity = {
            'public_id': WS_ID,
            'host_user': 'testuser',
            'subuid_start': 524288,
            'subuid_count': 4096,
            'subgid_start': 524288,
            'subgid_count': 4096,
            'state': 'active',
            'created_at': '2026-01-01T00:00:00+00:00',
            'updated_at': '2026-01-01T00:00:00+00:00',
            'released_at': None,
        }
        self.limits = None

    def _scope(self):
        active = self.state == 'active' and self.scope_active
        return {
            'public_id': WS_ID,
            'backend': 'systemd',
            'unit': f'guardian-workspace-{WS_ID}.service',
            'active': active,
            'state': 'active' if active else ('stale' if self.state == 'stale' else 'not-found'),
            'cgroup_path': f'/sys/fs/cgroup/fake.slice/guardian-workspace-{WS_ID}.service',
            'limits': dict(self.limits or {}),
            'timer_enforced': bool(active and self.limits),
            'details': {'sub_state': 'running' if active else 'dead'},
        }

    def prepare(self, public_id, policy, *, range_size=None):
        self.calls.append(('prepare', public_id, dict(policy), range_size))
        if self.prepare_error is not None:
            raise self.prepare_error
        self.state = 'active'
        self.scope_active = True
        session_minutes = policy.get('session_minutes')
        self.limits = {
            'cpu_cores': policy.get('cpu_cores'),
            'memory_mb': policy.get('memory_mb'),
            'pids': policy.get('pids'),
            'runtime_sec': (session_minutes * 60) if isinstance(session_minutes, int) else None,
        }
        return {
            'public_id': public_id,
            'state': 'active',
            'idempotent': False,
            'identity': dict(self.identity),
            'limits': dict(self.limits),
            'backend': 'systemd',
            'scope': self._scope(),
            'created_at': self.identity['created_at'],
            'updated_at': self.identity['updated_at'],
        }

    def attach(self, public_id, pid):
        self.calls.append(('attach', public_id, pid))
        if self.attach_error is not None:
            raise self.attach_error
        if self.state != 'active' or not self.scope_active:
            raise RuntimeError('scope is not active')
        self.attached_pid = pid
        return self._scope()

    def cleanup(self, public_id):
        self.calls.append(('cleanup', public_id))
        if self.cleanup_error is not None:
            raise self.cleanup_error
        existed = self.state in {'active', 'stale'}
        self.scope_active = False
        self.attached_pid = None
        self.state = 'released' if existed else 'absent'
        return {
            'public_id': public_id,
            'state': 'released',
            'released': existed,
            'identity': dict(self.identity, state='released') if existed else None,
            'scope': self._scope(),
        }

    def status(self, public_id):
        self.state_calls.append(('status', public_id))
        if self.state == 'absent':
            return {
                'public_id': public_id,
                'state': 'absent',
                'identity': None,
                'scope': None,
            }
        if self.state == 'released':
            return {
                'public_id': public_id,
                'state': 'released',
                'identity': dict(self.identity, state='released'),
                'scope': self._scope(),
            }
        return {
            'public_id': public_id,
            'state': self.state,
            'identity': dict(self.identity),
            'limits': dict(self.limits or {}),
            'backend': 'systemd',
            'scope': self._scope(),
            'created_at': self.identity['created_at'],
            'updated_at': self.identity['updated_at'],
        }

    def expire(self):
        self.state = 'stale'
        self.scope_active = False

    def cleanup_calls(self):
        return [call for call in self.calls if call[0] == 'cleanup']


class PidFakeRuntime(FakeRuntime):
    def __init__(self, pid=4242):
        super().__init__()
        self.pid_value = pid

    def pid(self, public_id):
        if self.container in {'running', 'paused'}:
            return self.pid_value
        return None


def make_host_guard_supervisor(
    tmp_path,
    bootstrap=None,
    *,
    guard=None,
    runtime=None,
    config_overrides=None,
    net_enforcer=None,
):
    guard = guard or FakeHostGuard()
    runtime = runtime or PidFakeRuntime()
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
        'poll_interval': 0.2,
        'host_guard_enabled': True,
        'host_guard_range_size': 4096,
        'host_guard_cgroup_backend': 'systemd',
    }
    if config_overrides:
        values.update(config_overrides)
    config = SupervisorConfig(**values)
    api = FakeApi(bootstrap or make_bootstrap())
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        paths=WorkspacePaths(config.workspaces_root),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        host_guard=guard,
        net_enforcer=net_enforcer,
        clock=FakeClock(),
    )
    return supervisor, api, runtime, guard, config


def test_config_host_guard_defaults_and_validation(tmp_path):
    token_file = tmp_path / 'token'
    token_file.write_text(VALID_TOKEN + '\n')
    token_file.chmod(0o600)
    config = SupervisorConfig.from_values(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token_file=str(token_file),
        state_dir=str(tmp_path / 'state'),
        workspaces_root=str(tmp_path / 'workspaces'),
        images_file=str(tmp_path / 'images.json'),
        env={},
    )
    assert config.host_guard_enabled is False
    assert config.host_guard_state_dir is None
    assert config.host_guard_range_size == 65536
    assert config.host_guard_cgroup_backend == 'auto'

    enabled = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        host_guard_enabled=True,
    )
    assert enabled.host_guard_state_dir == (tmp_path / 'state' / 'host_guard').resolve()

    for field, value in (
        ('host_guard_range_size', 0),
        ('host_guard_range_size', -5),
        ('host_guard_range_size', True),
        ('host_guard_range_size', 2 ** 32),
        ('host_guard_cgroup_backend', 'invalid'),
        ('host_guard_enabled', 'yes'),
    ):
        with pytest.raises(Exception):
            SupervisorConfig(
                server_url='http://127.0.0.1:5000',
                workspace_public_id=WS_ID,
                token=VALID_TOKEN,
                state_dir=tmp_path / 'state',
                workspaces_root=tmp_path / 'workspaces',
                images_file=tmp_path / 'images.json',
                **{field: value},
            )

    # The guard state directory cannot overlap the writable workspaces root.
    with pytest.raises(Exception):
        SupervisorConfig(
            server_url='http://127.0.0.1:5000',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=tmp_path / 'state',
            workspaces_root=tmp_path / 'workspaces',
            images_file=tmp_path / 'images.json',
            host_guard_enabled=True,
            host_guard_state_dir=tmp_path / 'workspaces' / 'guard-state',
        )

    open_dir = tmp_path / 'open-guard-state'
    open_dir.mkdir()
    open_dir.chmod(0o755)
    with pytest.raises(Exception):
        SupervisorConfig(
            server_url='http://127.0.0.1:5000',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=tmp_path / 'state',
            workspaces_root=tmp_path / 'workspaces',
            images_file=tmp_path / 'images.json',
            host_guard_enabled=True,
            host_guard_state_dir=open_dir,
        )


def test_config_from_values_reads_host_guard_environment(tmp_path):
    env = {
        'GUARDIAN_SUPERVISOR_HOST_GUARD': 'true',
        'GUARDIAN_SUPERVISOR_HOST_GUARD_STATE_DIR': str(tmp_path / 'guard-state'),
        'GUARDIAN_SUPERVISOR_HOST_GUARD_RANGE_SIZE': '4096',
        'GUARDIAN_SUPERVISOR_HOST_GUARD_CGROUP_BACKEND': 'cgroup',
    }
    config = SupervisorConfig.from_values(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=str(tmp_path / 'state'),
        workspaces_root=str(tmp_path / 'workspaces'),
        images_file=str(tmp_path / 'images.json'),
        env=env,
    )
    assert config.host_guard_enabled is True
    assert config.host_guard_state_dir == (tmp_path / 'guard-state').resolve()
    assert config.host_guard_range_size == 4096
    assert config.host_guard_cgroup_backend == 'cgroup'

    with pytest.raises(Exception):
        SupervisorConfig.from_values(
            server_url='http://127.0.0.1:5000',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=str(tmp_path / 'state'),
            workspaces_root=str(tmp_path / 'workspaces'),
            images_file=str(tmp_path / 'images.json'),
            env=dict(env, GUARDIAN_SUPERVISOR_HOST_GUARD='maybe'),
        )
    with pytest.raises(Exception):
        SupervisorConfig.from_values(
            server_url='http://127.0.0.1:5000',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=str(tmp_path / 'state'),
            workspaces_root=str(tmp_path / 'workspaces'),
            images_file=str(tmp_path / 'images.json'),
            env=dict(env, GUARDIAN_SUPERVISOR_HOST_GUARD_RANGE_SIZE='nope'),
        )
    with pytest.raises(Exception):
        SupervisorConfig.from_values(
            server_url='http://127.0.0.1:5000',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=str(tmp_path / 'state'),
            workspaces_root=str(tmp_path / 'workspaces'),
            images_file=str(tmp_path / 'images.json'),
            env=dict(env, GUARDIAN_SUPERVISOR_HOST_GUARD_CGROUP_BACKEND='bad'),
        )


def test_cli_passes_host_guard_flags(tmp_path, monkeypatch, capsys):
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
        '--preflight',
        '--host-guard',
        '--host-guard-state-dir', str(tmp_path / 'guard-state'),
        '--host-guard-range-size', '4096',
        '--host-guard-cgroup-backend', 'cgroup',
    ])
    assert code == 0
    assert captured['host_guard_enabled'] is True
    assert captured['host_guard_state_dir'] == str(tmp_path / 'guard-state')
    assert captured['host_guard_range_size'] == 4096
    assert captured['host_guard_cgroup_backend'] == 'cgroup'
    assert json.loads(capsys.readouterr().out) == {'ready': True, 'checks': []}


def test_host_guard_disabled_keeps_resources_and_actions_unchanged(tmp_path):
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        poll_interval=0.2,
    )
    runtime = FakeRuntime()
    api = FakeApi(make_bootstrap())
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        paths=WorkspacePaths(config.workspaces_root),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
    )
    assert supervisor.host_guard is None
    assert supervisor.tick()['state'] == 'running'
    assert 'host_guard' not in api.reports[-1]['resources']
    assert [call[0] for call in runtime.calls] == ['launch']


def test_host_guard_prepares_attaches_and_reports_on_launch(tmp_path):
    guard = FakeHostGuard()
    runtime = PidFakeRuntime(pid=777)
    supervisor, api, runtime, guard, config = make_host_guard_supervisor(
        tmp_path, guard=guard, runtime=runtime,
    )
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert guard.calls[0] == (
        'prepare',
        WS_ID,
        {'cpu_cores': 2, 'memory_mb': 4096, 'pids': 256, 'session_minutes': 120},
        4096,
    )
    assert ('attach', WS_ID, 777) in guard.calls
    assert guard.state == 'active' and guard.attached_pid == 777
    launch_calls = [call for call in runtime.calls if call[0] == 'launch']
    assert len(launch_calls) == 1

    host_guard = api.reports[-1]['resources']['host_guard']
    assert host_guard['enabled'] is True
    assert host_guard['status'] == 'active'
    assert host_guard['public_id'] == WS_ID
    assert host_guard['host_user'] == 'testuser'
    assert host_guard['subuid_start'] == 524288
    assert host_guard['subuid_count'] == 4096
    assert host_guard['subgid_start'] == 524288
    assert host_guard['subgid_count'] == 4096
    assert host_guard['backend'] == 'systemd'
    assert host_guard['unit'] == f'guardian-workspace-{WS_ID}.service'
    assert host_guard['timer_enforced'] is True
    assert host_guard['limits']['cpu_cores'] == 2
    assert host_guard['limits']['memory_mb'] == 4096
    assert host_guard['limits']['pids'] == 256
    assert host_guard['limits']['runtime_sec'] == 7200
    assert host_guard['scope_active'] is True
    assert host_guard['configured_backend'] == 'systemd'
    assert host_guard['range_size'] == 4096
    assert host_guard['runtime_uidmap_applied'] is False
    assert 'not applied' in host_guard['identity_note']


def test_host_guard_prepare_failure_fails_closed_cleans_state_and_network(tmp_path):
    from test_network_enforcement import FakeEnforcer

    guard = FakeHostGuard(prepare_error=RuntimeError('no systemd and no cgroup'))
    runtime = PidFakeRuntime()
    enforcer = FakeEnforcer()
    supervisor, api, runtime, guard, _config = make_host_guard_supervisor(
        tmp_path,
        guard=guard,
        runtime=runtime,
        net_enforcer=enforcer,
        config_overrides={
            'net_enforce_enabled': True,
            'net_gateway_ports': (80, 443),
        },
    )
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'host guard prepare failed' in result['detail']
    assert 'no systemd and no cgroup' in result['detail']
    assert [call for call in runtime.calls if call[0] == 'launch'] == []
    assert guard.cleanup_calls()
    assert ('cleanup', WS_ID) in enforcer.calls


def test_host_guard_attach_failure_stops_and_removes_runtime_and_cleans_up(tmp_path):
    guard = FakeHostGuard(attach_error=RuntimeError('could not attach pid'))
    runtime = PidFakeRuntime()
    supervisor, api, runtime, guard, _config = make_host_guard_supervisor(
        tmp_path, guard=guard, runtime=runtime,
    )
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'could not attach runtime process 4242' in result['detail']
    names = [call[0] for call in runtime.calls]
    assert 'launch' in names
    assert 'stop' in names
    assert 'remove' in names
    assert runtime.container is None
    assert guard.cleanup_calls()
    assert guard.state != 'active'
    assert api.reports[-1]['state'] == 'error'


def test_host_guard_cleaned_on_stop_reset_delete_and_session_limit(tmp_path):
    guard = FakeHostGuard()
    runtime = PidFakeRuntime()
    supervisor, api, runtime, guard, _config = make_host_guard_supervisor(
        tmp_path, guard=guard, runtime=runtime,
    )
    assert supervisor.tick()['state'] == 'running'
    assert guard.state_calls  # resources report queried guard status

    api.bootstrap.update(desired_state='stopped', desired_revision=2, pending_action='stop')
    assert supervisor.tick()['state'] == 'stopped'
    assert guard.state == 'released'
    assert len(guard.cleanup_calls()) == 1

    api.bootstrap.update(desired_state='running', desired_revision=3, pending_action='launch')
    assert supervisor.tick()['state'] == 'running'
    assert [call[0] for call in guard.calls].count('prepare') == 2
    assert [call[0] for call in guard.calls].count('attach') == 2
    assert guard.state == 'active'

    api.bootstrap.update(desired_state='running', desired_revision=4, pending_action='reset_tools')
    assert supervisor.tick()['state'] == 'running'
    assert len(guard.cleanup_calls()) == 2
    assert [call[0] for call in guard.calls].count('prepare') == 3
    assert guard.state == 'active'

    # Session limit expiry stops the workspace and releases the guard state.
    api.bootstrap.update(pending_action=None, desired_state='running')
    supervisor.store.set_meta(
        'session_started_at', isoformat_z(utc_now() - timedelta(minutes=121)),
    )
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'Session time limit' in result['detail']
    assert len(guard.cleanup_calls()) == 3
    assert guard.state == 'released'

    # Delete cleans up again when a guard state exists (idempotent).
    guard.state = 'active'
    guard.scope_active = True
    api.bootstrap.update(desired_state='deleted', desired_revision=5, pending_action='delete')
    result = supervisor.tick()
    assert result['state'] == 'deleted'
    assert len(guard.cleanup_calls()) == 4
    assert not supervisor.paths.workspace_exists(WS_ID)


def test_host_guard_expired_scope_stops_blocks_auto_relaunch_until_new_revision(tmp_path):
    guard = FakeHostGuard()
    runtime = PidFakeRuntime()
    supervisor, api, runtime, guard, _config = make_host_guard_supervisor(
        tmp_path, guard=guard, runtime=runtime,
    )
    assert supervisor.tick()['state'] == 'running'
    assert [call[0] for call in runtime.calls].count('launch') == 1

    # Simulate the systemd RuntimeMaxSec timer expiring: the unit is inactive
    # and its holder/attached container process was terminated.
    guard.expire()
    runtime.container = 'stopped'
    api.bootstrap['pending_action'] = None
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'Host guard' in result['detail']
    assert [call[0] for call in runtime.calls].count('launch') == 1
    assert guard.cleanup_calls()
    assert supervisor.store.get_meta('auto_restart_block_revision') == '1'

    # Repeated polls keep reporting the blocked stop without relaunching or
    # cleaning repeatedly.
    cleanup_count = len(guard.cleanup_calls())
    again = supervisor.tick()
    assert again['state'] == 'stopped'
    assert 'Host guard' in again['detail']
    assert [call[0] for call in runtime.calls].count('launch') == 1
    assert len(guard.cleanup_calls()) == cleanup_count

    # A new policy revision clears the local limit block and permits a fresh
    # guarded launch.
    api.bootstrap.update(desired_revision=2, pending_action=None, desired_state='running')
    resumed = supervisor.tick()
    assert resumed['state'] == 'running'
    assert [call[0] for call in runtime.calls].count('launch') == 2
    assert guard.state == 'active'
    assert guard.attached_pid == 4242


def test_host_guard_expired_while_runtime_still_running_is_stopped_fail_closed(tmp_path):
    guard = FakeHostGuard()
    runtime = PidFakeRuntime()
    supervisor, api, runtime, guard, _config = make_host_guard_supervisor(
        tmp_path, guard=guard, runtime=runtime,
    )
    assert supervisor.tick()['state'] == 'running'
    guard.expire()
    runtime.container = 'running'
    api.bootstrap['pending_action'] = None
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'Host guard' in result['detail']
    assert runtime.container == 'stopped'
    assert ('stop',) in runtime.calls
    assert guard.cleanup_calls()
    assert supervisor.store.get_meta('auto_restart_block_revision') == '1'


def test_preflight_host_guard_checks_pass_and_fail_closed(tmp_path):
    def good_probe(_config):
        return {
            'ok': True,
            'host_user': 'testuser',
            'range_size': 4096,
            'subuid_available': True,
            'subgid_available': True,
            'subuid_start': 524288,
            'subgid_start': 524288,
            'subuid_error': None,
            'subgid_error': None,
            'backend': 'systemd',
            'backend_error': None,
        }

    config = _setup(
        tmp_path,
        host_guard_enabled=True,
        host_guard_range_size=4096,
        host_guard_cgroup_backend='systemd',
    )
    report = _run(config, tmp_path, host_guard_probe=good_probe)
    by_name = {check['name']: check for check in report['checks']}
    assert report['ready'] is True
    assert by_name['host_guard']['status'] == 'pass'
    assert by_name['host_guard_subuid']['status'] == 'pass'
    assert by_name['host_guard_subgid']['status'] == 'pass'
    assert by_name['host_guard_backend']['status'] == 'pass'
    assert by_name['host_guard_backend']['detail'].endswith('systemd.')
    assert by_name['host_guard_state_directory']['status'] == 'pass'

    bad = _run(
        config, tmp_path,
        host_guard_probe=lambda _cfg: {
            'ok': False,
            'host_user': 'testuser',
            'range_size': 4096,
            'subuid_available': False,
            'subgid_available': True,
            'subuid_error': 'insufficient subordinate UIDs',
            'backend': None,
            'backend_error': 'no usable cgroup backend',
        },
    )
    bad_by_name = {check['name']: check for check in bad['checks']}
    assert bad['ready'] is False
    assert bad_by_name['host_guard']['status'] == 'fail'
    assert bad_by_name['host_guard_subuid']['status'] == 'fail'
    assert bad_by_name['host_guard_subgid']['status'] == 'pass'
    assert bad_by_name['host_guard_backend']['status'] == 'fail'

    raised = _run(
        config, tmp_path,
        host_guard_probe=lambda _cfg: (_ for _ in ()).throw(RuntimeError('probe boom')),
    )
    raised_by_name = {check['name']: check for check in raised['checks']}
    assert raised['ready'] is False
    assert raised_by_name['host_guard']['status'] == 'fail'
    assert 'probe boom' in raised_by_name['host_guard']['detail']


def test_preflight_host_guard_disabled_and_bad_state_directory(tmp_path):
    disabled = _run(_setup(tmp_path), tmp_path)
    disabled_by_name = {check['name']: check for check in disabled['checks']}
    assert disabled['ready'] is True
    assert disabled_by_name['host_guard']['status'] == 'warn'
    assert 'disabled' in disabled_by_name['host_guard']['detail']

    guard_dir = tmp_path / 'host-guard-state'
    config = _setup(
        tmp_path,
        host_guard_enabled=True,
        host_guard_state_dir=guard_dir,
    )
    guard_dir.mkdir(mode=0o755)
    guard_dir.chmod(0o755)
    report = _run(config, tmp_path, host_guard_probe=lambda _cfg: {'ok': True})
    by_name = {check['name']: check for check in report['checks']}
    assert report['ready'] is False
    assert by_name['host_guard_state_directory']['status'] == 'fail'
    assert by_name['host_guard']['status'] == 'fail'
