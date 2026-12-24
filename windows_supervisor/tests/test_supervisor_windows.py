from __future__ import annotations

import copy

import pytest

from guardian_windows_supervisor.errors import BoundaryError, ConfigError, RuntimeFailure
from guardian_windows_supervisor.images import ImageCatalogue
from guardian_windows_supervisor.runtime import HyperVRuntime, Wsl2Runtime
from guardian_windows_supervisor.supervisor import (
    RESTART_BLOCK_REVISION,
    SESSION_STARTED_AT,
    WorkspaceSupervisor,
)
from guardian_windows_supervisor.security import isoformat_z, utc_now
from support import (
    IMAGE,
    WS_ID,
    FakeApi,
    FakeRuntime,
    make_bootstrap,
    make_config,
    make_supervisor,
)


@pytest.mark.parametrize('backend', ['wsl2', 'hyperv'])
def test_launch_pause_resume_stop_flow_records_and_flushes_audit(tmp_path, backend):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path, backend=backend)
    result = supervisor.tick()
    assert result == {
        'state': 'running', 'detail': 'Workspace started.', 'ack_revision': 1,
        'reported': True, 'flushed_events': 2,
    }
    assert runtime.calls[0][0] == 'launch'
    spec = runtime.calls[0][1]
    assert spec.public_id == WS_ID
    assert spec.cpu_cores == 2
    assert spec.memory_mb == 4096
    assert spec.image_id == (IMAGE if backend == 'wsl2' else None)
    assert runtime.container == 'running'
    assert api.reports[-1]['state'] == 'running'
    assert api.reports[-1]['desired_revision'] == 1
    assert api.reports[-1]['supervisor_id']
    assert api.registered
    resources = api.reports[-1]['resources']
    assert resources['runtime'] == f'windows-{backend}'
    assert resources['network'] == 'none'
    assert resources['backend'] == backend
    assert resources['disk_quota_mb'] == 20480
    assert [payload['events'][0]['action'] for payload in api.batches] == ['workspace.launch']
    assert [event['outcome'] for event in api.batches[0]['events']] == ['requested', 'applied']
    assert store.count_pending() == 0
    assert store.get_cached_bootstrap()['desired_state'] == 'running'
    assert paths.workspace_exists(WS_ID)

    api.bootstrap.update(desired_state='paused', desired_revision=2, pending_action='pause')
    result = supervisor.tick()
    assert result['state'] == 'paused'
    assert runtime.container == 'paused'
    assert api.reports[-1]['desired_revision'] == 2

    api.bootstrap.update(desired_state='running', desired_revision=3, pending_action='launch')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert any(call[0] == 'unpause' for call in runtime.calls)
    assert [call[0] for call in runtime.calls].count('launch') == 1

    api.bootstrap.update(desired_state='stopped', desired_revision=4, pending_action='stop')
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert runtime.container == 'stopped'
    assert api.reports[-1]['desired_revision'] == 4
    assert store.count_pending() == 0
    assert all(len(batch['events']) >= 1 for batch in api.batches)


def test_weakened_boundary_and_unknown_actions_are_refused(tmp_path):
    for key, value in (
        ('host_home_mounted', True),
        ('lan_access', True),
        ('gpu_access', True),
        ('usb_access', True),
        ('privilege_escalation', True),
        ('public_network_bypass', True),
        ('package_gate_required', False),
    ):
        boundary = dict(make_bootstrap()['boundary'])
        boundary[key] = value
        supervisor, _api, runtime, _paths, store = make_supervisor(
            tmp_path / key, make_bootstrap(boundary=boundary),
        )
        with pytest.raises(BoundaryError):
            supervisor.tick()
        assert runtime.calls == []
        assert store.get_cached_bootstrap() is None

    supervisor, _api, runtime, _paths, store = make_supervisor(
        tmp_path / 'missing-boundary', make_bootstrap(boundary={}),
    )
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert runtime.calls == []

    for action in ('exec', 'shell', 'run_command', 'delete_everything'):
        supervisor, _api, runtime, _paths, _store = make_supervisor(
            tmp_path / ('action-' + action),
            make_bootstrap(pending_action=action),
        )
        with pytest.raises(BoundaryError):
            supervisor.tick()
        assert runtime.calls == []

    supervisor, _api, runtime, _paths, _store = make_supervisor(
        tmp_path / 'desired', make_bootstrap(desired_state='root'),
    )
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert runtime.calls == []


def test_resets_and_delete_manage_managed_directories_only(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    layout = paths.layout(WS_ID)
    (layout['project'] / 'main.py').write_text('print(1)', encoding='utf-8')
    (layout['env'] / 'cache.txt').write_text('cache', encoding='utf-8')
    runtime.container = 'running'

    api.bootstrap.update(desired_state='running', desired_revision=2, pending_action='reset_tools')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['detail'] == 'Workspace tools reset and the workspace restarted.'
    assert (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'cache.txt').exists()
    assert runtime.container == 'running'
    assert [call[0] for call in runtime.calls].count('launch') == 1

    (layout['env'] / 'cache2.txt').write_text('cache', encoding='utf-8')
    api.bootstrap.update(desired_state='stopped', desired_revision=3, pending_action='reset_clean')
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert not (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'cache2.txt').exists()
    assert paths.workspace_exists(WS_ID)
    assert runtime.container is None

    api.bootstrap.update(desired_state='deleted', desired_revision=4, pending_action='delete')
    result = supervisor.tick()
    assert result['state'] == 'deleted'
    assert result['ack_revision'] == 4
    assert not paths.workspace_exists(WS_ID)
    assert runtime.container is None
    assert store.count_pending() == 0

    api.bootstrap.update(pending_action=None)
    result = supervisor.tick()
    assert result['state'] == 'deleted'
    assert not paths.workspace_exists(WS_ID)


def test_reset_clean_restarts_when_desired_running(tmp_path):
    supervisor, api, runtime, paths, _store = make_supervisor(tmp_path)
    layout = paths.layout(WS_ID)
    (layout['project'] / 'main.py').write_text('print(1)', encoding='utf-8')
    (layout['env'] / 'cache.txt').write_text('cache', encoding='utf-8')
    runtime.container = 'running'
    api.bootstrap.update(desired_state='running', desired_revision=2, pending_action='reset_clean')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['detail'] == 'Workspace reset clean and restarted.'
    assert not (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'cache.txt').exists()
    assert runtime.container == 'running'
    assert runtime.calls[-1][0] == 'launch'


def test_session_and_storage_limits_stop_and_block_auto_restart(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    runtime.container = 'running'
    store.set_meta(SESSION_STARTED_AT, isoformat_z(utc_now().replace(year=utc_now().year - 1)))
    api.bootstrap.update(desired_state='running', desired_revision=1, pending_action=None)
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'Session time limit' in result['detail']
    assert store.get_meta(RESTART_BLOCK_REVISION) == '1'
    assert any(event['action'] == 'workspace.session_limit' for batch in api.batches for event in batch['events'])

    runtime.calls.clear()
    api.bootstrap.update(pending_action=None)
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert runtime.calls == []
    assert store.get_meta(RESTART_BLOCK_REVISION) == '1'

    api.bootstrap.update(desired_state='running', desired_revision=2, pending_action=None)
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert runtime.calls and runtime.calls[-1][0] == 'launch'

    # Storage quota exceeded while running.
    runtime.container = 'running'
    store.set_meta(SESSION_STARTED_AT, isoformat_z(utc_now()))
    layout = paths.layout(WS_ID)
    big = layout['project'] / 'big.bin'
    with open(big, 'wb') as handle:
        handle.truncate(600 * 1024 * 1024)
    api.bootstrap.update(
        desired_state='running',
        desired_revision=3,
        pending_action=None,
        policy=copy.deepcopy(api.bootstrap['policy']),
    )
    api.bootstrap['policy']['quotas']['disk_mb'] = 512
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'storage quota' in result['detail'].lower()
    assert store.get_meta(RESTART_BLOCK_REVISION) == '3'


def test_missing_wsl_image_and_shared_actions_fail_closed(tmp_path):
    supervisor, api, runtime, _paths, _store = make_supervisor(
        tmp_path, images=ImageCatalogue({}),
    )
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'No pinned local image' in result['detail']
    assert runtime.calls == []
    # Same revision failure is held without retrying every poll.
    result = supervisor.tick()
    assert result['state'] == 'error'

    api.bootstrap.update(desired_revision=2, pending_action='launch')
    result = supervisor.tick()
    assert result['state'] == 'error'

    # Security Lab is rejected by the fixed normal boundary on both backends.
    for backend in ('wsl2', 'hyperv'):
        lab_profile = {
            'key': 'security-lab', 'profile_version': 'mvp-1',
            'runtime': 'kvm-vm', 'requires_vm': True,
        }
        sup, _api, rt, _p, _s = make_supervisor(
            tmp_path / ('lab-' + backend),
            make_bootstrap(profile=lab_profile),
            backend=backend,
        )
        result = sup.tick()
        assert result['state'] == 'error'
        assert 'Security Lab' in result['detail'] or 'requires a separate VM runtime' in result['detail']
        assert rt.calls == []


def test_runtime_selection_for_backends(tmp_path):
    wsl_config = make_config(tmp_path / 'wsl', backend='wsl2', wsl_distro='GuardianUbuntu')
    wsl = WorkspaceSupervisor(
        wsl_config,
        api=FakeApi(make_bootstrap()),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
    )
    assert isinstance(wsl.runtime, Wsl2Runtime)
    assert wsl.runtime.wsl_distro == 'GuardianUbuntu'

    hyper_config = make_config(tmp_path / 'hyper', backend='hyperv')
    hyper = WorkspaceSupervisor(
        hyper_config,
        api=FakeApi(make_bootstrap()),
        images=ImageCatalogue({}),
    )
    assert isinstance(hyper.runtime, HyperVRuntime)
    assert str(hyper.runtime.base_image_path).endswith('base.vhdx')


def test_launch_failure_is_audited_and_cached_until_revision_changes(tmp_path):
    class FailingRuntime(FakeRuntime):
        def __init__(self):
            super().__init__()
            self.fail = True

        def launch(self, spec):
            if self.fail:
                self.calls.append(('launch-failed', spec))
                raise RuntimeFailure('guest image will not start')
            return super().launch(spec)

    runtime = FailingRuntime()
    supervisor, api, _rt, _paths, store = make_supervisor(tmp_path, runtime=runtime)
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'guest image will not start' in result['detail']
    assert len(runtime.calls) == 1
    assert store.count_pending() == 0
    assert any(
        event['outcome'] == 'failed'
        for batch in api.batches for event in batch['events']
    )
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert len(runtime.calls) == 1
    runtime.fail = False
    api.bootstrap.update(desired_revision=2, pending_action='launch')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert runtime.container == 'running'
    assert any(
        event['action'] == 'workspace.launch' and event['outcome'] == 'failed'
        for batch in api.batches for event in batch['events']
    )


def test_offline_cached_policy_runs_without_reporting_or_flushing(tmp_path):
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path)
    assert supervisor.tick()['state'] == 'running'
    api.offline = True
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['reported'] is False
    assert result['flushed_events'] == 0
    assert store.get_cached_bootstrap() is not None

    # A non-transient API error is not replaced by the cache.
    api.offline = False
    from guardian_windows_supervisor.errors import ApiError

    def reject():
        raise ApiError('bad token', status=401, code='not_authenticated')

    api.get_state = reject
    with pytest.raises(ApiError):
        supervisor.tick()
