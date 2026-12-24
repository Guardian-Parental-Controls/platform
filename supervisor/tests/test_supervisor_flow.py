import copy
import json

import pytest

from guardian_supervisor.audit import compute_batch_hash
from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import ApiError, BoundaryError, RuntimeFailure
from guardian_supervisor.images import ImageCatalogue
from datetime import timedelta

from guardian_supervisor.security import GENESIS_HASH, canonical_json, isoformat_z, utc_now
from guardian_supervisor.storage import WorkspacePaths
from guardian_supervisor.supervisor import DESIRED_STATES, REQUIRED_BOUNDARY, WorkspaceSupervisor

WS_ID = 'ws_abcdefghijklmnop'
VALID_TOKEN = 'gws_sup_' + 'x' * 32
IMAGE = 'sha256:' + 'c' * 64


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeApi:
    def __init__(self, bootstrap):
        self.bootstrap = copy.deepcopy(bootstrap)
        self.reports = []
        self.registered = []
        self.batches = []
        self.accepted = {}
        self.fail_reports = 0
        self.fail_submits = 0
        self.fail_snapshot_reports = 0
        self.fail_completions = 0
        self.complete_conflicts = 0
        self.snapshot_reports = []
        self.backup_completions = []
        self.offline = False

    def register_signing_key(self, key_id, public_key):
        if self.offline:
            raise ApiError('offline')
        self.registered.append((key_id, public_key))
        return {'key_id': key_id, 'public_key': public_key, 'duplicate': len(self.registered) > 1}

    def get_state(self):
        if self.offline:
            raise ApiError('offline')
        return copy.deepcopy(self.bootstrap)

    def report_state(self, **kwargs):
        if self.offline:
            raise ApiError('offline')
        if self.fail_reports:
            self.fail_reports -= 1
            raise ApiError('temporary report failure', status=503)
        self.reports.append(kwargs)
        revision = kwargs.get('desired_revision')
        if revision is not None and revision >= self.bootstrap['desired_revision']:
            self.bootstrap['pending_action'] = None
        return {'public_id': WS_ID}

    def report_snapshot(self, payload):
        if self.offline:
            raise ApiError('offline')
        if self.fail_snapshot_reports:
            self.fail_snapshot_reports -= 1
            raise ApiError('temporary snapshot failure', status=503)
        self.snapshot_reports.append(copy.deepcopy(payload))
        return {
            'success': True,
            'snapshot': copy.deepcopy(payload.get('snapshot')),
            'duplicate': False,
        }

    def complete_backup_action(self, request_id, payload):
        if self.offline:
            raise ApiError('offline')
        if self.fail_completions:
            self.fail_completions -= 1
            raise ApiError('temporary completion failure', status=503)
        if self.complete_conflicts:
            self.complete_conflicts -= 1
            raise ApiError('Backup action is no longer pending.', status=409)
        self.backup_completions.append((request_id, copy.deepcopy(payload)))
        actions = self.bootstrap.get('backup_actions') or []
        self.bootstrap['backup_actions'] = [
            action for action in actions if action.get('request_id') != request_id
        ]
        return {
            'success': True,
            'action': {'request_id': request_id, 'status': 'complete'},
        }

    def submit_audit_batch(self, payload):
        if self.offline:
            raise ApiError('offline')
        if self.fail_submits:
            self.fail_submits -= 1
            raise ApiError('temporary audit failure', status=503)
        self.batches.append(payload)
        batch_hash = compute_batch_hash(
            WS_ID, payload['batch_id'], payload['key_id'], GENESIS_HASH, payload['events'],
        )
        # A real server returns the prior batch hash from its own store; this fake
        # is enough to check that mark_batch_submitted consumes it.
        if payload['batch_id'] in self.accepted:
            duplicate = True
            batch_hash = self.accepted[payload['batch_id']]
        else:
            duplicate = False
            self.accepted[payload['batch_id']] = batch_hash
        return {
            'success': True,
            'duplicate': duplicate,
            'batch': {'batch_id': payload['batch_id'], 'hash': batch_hash},
        }


class FakeRuntime:
    def __init__(self):
        self.container = None
        self.calls = []

    def status(self, public_id):
        return self.container

    def pid(self, public_id):
        return 4242 if self.container in {'running', 'paused'} else None

    def launch(self, spec):
        self.calls.append(('launch', spec))
        self.container = 'running'
        return 'fake-id'

    def pause(self, public_id):
        self.calls.append(('pause',))
        self.container = 'paused'

    def unpause(self, public_id):
        self.calls.append(('unpause',))
        self.container = 'running'

    def stop(self, public_id):
        self.calls.append(('stop',))
        self.container = 'stopped'

    def remove(self, public_id, missing_ok=False):
        self.calls.append(('remove',))
        existed = self.container is not None
        self.container = None
        if not existed and not missing_ok:
            raise RuntimeFailure('missing container')
        return existed


def make_bootstrap(**overrides):
    payload = {
        'workspace': {'public_id': WS_ID},
        'desired_state': 'running',
        'desired_revision': 1,
        'pending_action': 'launch',
        'policy_version': 1,
        'policy': {
            'presentation_mode': 'automatic',
            'network': {'web_enabled': True, 'allow_project_grants': True},
            'packages': {'allow_unscanned': True},
            'review': {'external_actions': {'hardware_access': 'blocked_in_normal_workspace'}},
            'content': {'age_profile': 'eight12', 'blocked_categories': []},
            'audit': {'retention_days': 90},
            'quotas': {'cpu_cores': 2, 'memory_mb': 4096, 'disk_mb': 20480, 'session_minutes': 120},
            'updates': {'channel': 'stable'},
        },
        'profile': {
            'key': 'starter', 'profile_version': 'mvp-1', 'runtime': 'rootless-podman', 'requires_vm': False,
        },
        'boundary': dict(REQUIRED_BOUNDARY),
        'supervisor': {'key_id': None, 'public_key': None, 'revision_ack': None},
        'network_grants': [],
    }
    payload.update(overrides)
    return payload


def make_supervisor(tmp_path, bootstrap=None, *, images=None, api=None, runtime=None, gateway=None, clock=None):
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        poll_interval=0.2,
    )
    api = api or FakeApi(bootstrap or make_bootstrap())
    runtime = runtime or FakeRuntime()
    store = None
    paths = WorkspacePaths(config.workspaces_root)
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        paths=paths,
        images=images if images is not None else ImageCatalogue({'starter@mvp-1': IMAGE}),
        gateway=gateway,
        clock=clock or FakeClock(),
    )
    store = supervisor.store
    return supervisor, api, runtime, paths, store


def test_launch_pause_resume_stop_flow_records_and_flushes_audit(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    result = supervisor.tick()
    assert result == {
        'state': 'running', 'detail': 'Workspace started.', 'ack_revision': 1,
        'reported': True, 'flushed_events': 2,
    }
    assert runtime.calls[0][0] == 'launch'
    assert runtime.container == 'running'
    assert api.reports[-1]['state'] == 'running'
    assert api.reports[-1]['desired_revision'] == 1
    assert api.reports[-1]['supervisor_id']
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
    assert ('unpause',) in runtime.calls
    assert [call[0] for call in runtime.calls].count('launch') == 1

    api.bootstrap.update(desired_state='stopped', desired_revision=4, pending_action='stop')
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert runtime.container == 'stopped'
    assert api.reports[-1]['desired_revision'] == 4
    assert store.count_pending() == 0
    assert all(len(batch['events']) >= 1 for batch in api.batches)


def test_resets_and_delete_manage_managed_directories_only(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    layout = paths.layout(WS_ID)
    (layout['project'] / 'main.py').write_text('print(1)')
    (layout['env'] / 'cache.txt').write_text('cache')
    runtime.container = 'running'

    api.bootstrap.update(desired_state='running', desired_revision=2, pending_action='reset_tools')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['detail'] == 'Workspace tools reset and the workspace restarted.'
    assert (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'cache.txt').exists()
    assert runtime.container == 'running'
    assert [call[0] for call in runtime.calls].count('launch') == 1

    (layout['env'] / 'cache2.txt').write_text('cache')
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

    # Once deleted, repeated polling is a no-op and does not recreate the folder.
    api.bootstrap.update(pending_action=None)
    result = supervisor.tick()
    assert result['state'] == 'deleted'
    assert not paths.workspace_exists(WS_ID)


def test_missing_image_is_held_as_error_and_not_retried_until_parent_revision_changes(tmp_path):
    clock = FakeClock()
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, images=ImageCatalogue({}), clock=clock)
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'pinned local image' in result['detail']
    assert result['ack_revision'] is None
    assert runtime.calls == []
    assert api.reports[-1]['state'] == 'error'
    assert api.reports[-1]['desired_revision'] is None
    assert store.count_pending() == 0
    assert len(api.batches) == 1
    assert [event['outcome'] for event in api.batches[0]['events']] == ['requested', 'failed']
    assert api.bootstrap['pending_action'] == 'launch'

    # Same desired revision: report is suppressed by the heartbeat cache and no new event/action occurs.
    calls_before = len(runtime.calls)
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert result['reported'] is False
    assert len(runtime.calls) == calls_before
    assert len(api.batches) == 1

    clock.advance(61)
    result = supervisor.tick()
    assert result['reported'] is True
    assert api.reports[-1]['state'] == 'error'
    assert len(api.batches) == 1

    # A new parent revision retries the action and records a new attempted pair.
    api.bootstrap.update(desired_revision=2)
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert len(api.batches) == 2


def test_vm_only_profile_is_rejected_without_starting_podman(tmp_path):
    bootstrap = make_bootstrap(profile={
        'key': 'security-lab', 'profile_version': 'mvp-1', 'runtime': 'kvm-vm', 'requires_vm': True,
    })
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, bootstrap=bootstrap)
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'VM runtime' in result['detail']
    assert runtime.calls == []
    assert store.count_pending() == 0


def test_supervisor_refuses_a_weakened_boundary(tmp_path):
    bootstrap = make_bootstrap()
    bootstrap['boundary']['lan_access'] = True
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, bootstrap=bootstrap)
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert runtime.calls == []
    assert api.reports == []
    assert store.get_cached_bootstrap() is None


def test_report_failure_after_action_does_not_rerun_action(tmp_path):
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path)
    api.fail_reports = 1
    with pytest.raises(ApiError):
        supervisor.tick()
    assert runtime.container == 'running'
    assert [call[0] for call in runtime.calls].count('launch') == 1
    assert store.count_pending() == 2

    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['ack_revision'] == 1
    assert [call[0] for call in runtime.calls].count('launch') == 1
    assert store.count_pending() == 0
    assert len(api.batches) == 1


def test_audit_flush_retry_keeps_events_and_does_not_duplicate(tmp_path):
    clock = FakeClock()
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, clock=clock)
    api.fail_submits = 1
    with pytest.raises(ApiError):
        supervisor.tick()
    assert runtime.container == 'running'
    assert store.count_pending() == 2
    assert api.bootstrap['pending_action'] is None
    assert api.reports[-1]['desired_revision'] == 1

    result = supervisor.tick()
    assert result['flushed_events'] == 2
    assert result['state'] == 'running'
    assert store.count_pending() == 0
    assert len(api.batches) == 1
    assert [event['sequence'] for event in api.batches[0]['events']] == [1, 2]
    assert api.batches[0]['events'][0]['prev_hash'] == GENESIS_HASH


def test_reconcile_desired_state_when_pending_action_was_cleared(tmp_path):
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path)
    api.bootstrap.update(pending_action=None, desired_state='running', desired_revision=1)
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert runtime.container == 'running'
    assert result['ack_revision'] is None

    api.bootstrap.update(desired_state='paused')
    result = supervisor.tick()
    assert result['state'] == 'paused'
    assert runtime.container == 'paused'

    api.bootstrap.update(desired_state='stopped')
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert runtime.container == 'stopped'

    api.bootstrap.update(desired_state='deleted')
    result = supervisor.tick()
    assert result['state'] == 'deleted'
    assert not (tmp_path / 'workspaces' / WS_ID).exists()


def test_session_limit_stops_and_blocks_auto_restart_until_new_revision(tmp_path):
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path)
    assert supervisor.tick()['state'] == 'running'
    store.set_meta('session_started_at', isoformat_z(utc_now() - timedelta(minutes=121)))
    api.bootstrap['pending_action'] = None
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'Session time limit' in result['detail']
    assert runtime.container == 'stopped'
    assert ('stop',) in runtime.calls
    stops = [call for call in runtime.calls if call[0] == 'stop']
    assert len(stops) == 1

    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'Session time limit' in result['detail']
    assert [call for call in runtime.calls if call[0] == 'stop'] == stops

    api.bootstrap.update(desired_revision=2, pending_action='launch', desired_state='running')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['ack_revision'] == 2
    assert [call[0] for call in runtime.calls].count('launch') == 2


def test_continuous_disk_quota_stops_running_workspace(tmp_path):
    bootstrap = make_bootstrap()
    bootstrap['policy']['quotas']['disk_mb'] = 512
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path, bootstrap=bootstrap)
    assert supervisor.tick()['state'] == 'running'
    api.bootstrap['pending_action'] = None
    big = paths.layout(WS_ID)['project'] / 'oversized.bin'
    with big.open('wb') as handle:
        handle.truncate(513 * 1024 * 1024)
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'storage quota exceeded' in result['detail']
    assert runtime.container == 'stopped'
    assert ('stop',) in runtime.calls

    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert [call[0] for call in runtime.calls].count('stop') == 1


def test_crash_recovery_stops_container_and_requires_new_launch(tmp_path):
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path)
    assert supervisor.tick()['state'] == 'running'
    api.bootstrap['pending_action'] = None
    store.set_meta('service_active', '1')
    assert supervisor.begin_service() is True
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert 'unexpected supervisor exit' in result['detail']
    assert runtime.container == 'stopped'
    assert ('stop',) in runtime.calls
    assert store.get_meta('auto_restart_block_revision') == '1'
    events = [event for batch in api.batches for event in batch['events']]
    assert any(event['action'] == 'workspace.crash_recovery' for event in events)

    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert [call[0] for call in runtime.calls].count('stop') == 1

    api.bootstrap.update(desired_revision=2, pending_action='launch', desired_state='running')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['ack_revision'] == 2


def test_crash_recovery_restores_missing_project_from_latest_snapshot(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    assert supervisor.tick()['state'] == 'running'
    api.bootstrap['pending_action'] = None
    layout = paths.layout(WS_ID)
    (layout['project'] / 'main.py').write_text('print("saved")\n')
    supervisor.snapshots.create(WS_ID, layout['project'], max_bytes=1024 * 1024)
    import shutil
    shutil.rmtree(layout['project'])
    store.set_meta('service_active', '1')
    assert supervisor.begin_service() is True
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert (layout['project'] / 'main.py').read_text() == 'print("saved")\n'
    last_event = [
        event for batch in api.batches for event in batch['events']
        if event['action'] == 'workspace.crash_recovery'
    ][-1]
    assert last_event['data']['project_restored_from_snapshot'] is True


def test_offline_mode_uses_cached_policy_and_flushes_after_reconnect(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    first = supervisor.tick()
    assert first['state'] == 'running'
    assert store.count_pending() == 0
    first_batches = len(api.batches)

    # The next poll caches revision 2, executes pause, but reporting fails.
    api.bootstrap.update(desired_state='paused', desired_revision=2, pending_action='pause')
    api.fail_reports = 1
    with pytest.raises(ApiError):
        supervisor.tick()
    assert runtime.container == 'paused'
    assert store.get_cached_bootstrap()['desired_revision'] == 2
    assert store.count_pending() >= 2

    # Control plane is now unreachable. The cached policy keeps the paused
    # workspace consistent and queues audit instead of failing or relaunching.
    api.offline = True
    offline = supervisor.tick()
    assert offline['state'] == 'paused'
    assert offline['reported'] is False
    assert offline['flushed_events'] == 0
    assert runtime.container == 'paused'
    assert [call[0] for call in runtime.calls].count('pause') == 1
    queued_before = store.count_pending()

    # A fresh process with the cached policy and registration metadata can also
    # continue offline without recreating the signing key or relaunching.
    restarted = WorkspaceSupervisor(
        supervisor.config, api=api, runtime=runtime, paths=paths,
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
    )
    restarted_result = restarted.tick()
    assert restarted_result['state'] == 'paused'
    assert restarted._offline is True
    assert runtime.container == 'paused'

    # Reconnect: configuration sync, report acknowledgement and queued signed batches.
    api.offline = False
    api.fail_reports = 0
    online = supervisor.tick()
    assert online['state'] == 'paused'
    assert online['reported'] is True
    assert online['flushed_events'] >= 2
    assert len(api.batches) > first_batches
    assert store.count_pending() == 0
    assert api.bootstrap['pending_action'] is None


def _set_backups(bootstrap, *, enabled=True, interval_minutes=15, keep=3):
    bootstrap['policy']['backups'] = {
        'enabled': enabled,
        'interval_minutes': interval_minutes,
        'keep': keep,
    }
    return bootstrap


def _all_events(api):
    return [event for batch in api.batches for event in batch['events']]


def test_scheduled_snapshot_is_disabled_when_backup_policy_is_missing(tmp_path):
    clock = FakeClock()
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path, clock=clock)
    assert supervisor.tick()['state'] == 'running'
    (paths.layout(WS_ID)['project'] / 'main.py').write_text('print(1)\n')
    api.bootstrap['pending_action'] = None
    assert supervisor.tick()['state'] == 'running'
    clock.advance(24 * 60 * 60)
    assert supervisor.tick()['state'] == 'running'
    assert api.snapshot_reports == []
    assert store.get_meta('last_scheduled_snapshot_at') is None


def test_scheduled_snapshot_first_check_waits_interval_then_reports_and_prunes(tmp_path):
    clock = FakeClock()
    bootstrap = _set_backups(make_bootstrap(), interval_minutes=15, keep=2)
    supervisor, api, runtime, paths, store = make_supervisor(
        tmp_path, bootstrap=bootstrap, clock=clock,
    )
    assert supervisor.tick()['state'] == 'running'
    project = paths.layout(WS_ID)['project']
    (project / 'main.py').write_text('print("scheduled")\n')
    api.bootstrap['pending_action'] = None

    # First running reconcile establishes the schedule baseline without snapshotting.
    assert supervisor.tick()['state'] == 'running'
    assert api.snapshot_reports == []
    assert store.get_meta('last_scheduled_snapshot_at')
    assert float(store.get_meta('last_scheduled_snapshot_clock')) == clock.now

    clock.advance(14 * 60)
    assert supervisor.tick()['state'] == 'running'
    assert api.snapshot_reports == []

    clock.advance(60)
    assert supervisor.tick()['state'] == 'running'
    assert len(api.snapshot_reports) == 1
    report = api.snapshot_reports[0]
    assert report['reason'] == 'scheduled'
    snapshot = report['snapshot']
    assert set(snapshot) == {
        'file', 'sha256', 'bytes', 'source_bytes', 'files', 'created_at',
    }
    assert '/' not in snapshot['file'] and snapshot['files'] == 1
    assert snapshot['source_bytes'] == len('print("scheduled")\n')
    assert store.get_meta('pending_scheduled_snapshot_json') == ''
    assert float(store.get_meta('last_scheduled_snapshot_clock')) == clock.now
    snapshots_dir = tmp_path / 'state' / 'snapshots' / WS_ID
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 1

    clock.advance(15 * 60)
    assert supervisor.tick()['state'] == 'running'
    clock.advance(15 * 60)
    assert supervisor.tick()['state'] == 'running'
    assert len(api.snapshot_reports) == 3
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 2
    snapshot_events = [
        event for event in _all_events(api)
        if event['action'] == 'workspace.snapshot' and event['outcome'] == 'applied'
    ]
    assert len(snapshot_events) == 3
    assert all(event['data']['reason'] == 'scheduled' for event in snapshot_events)


def test_scheduled_snapshot_report_failure_retries_same_snapshot_without_duplicating(tmp_path):
    clock = FakeClock()
    bootstrap = _set_backups(make_bootstrap(), interval_minutes=15, keep=3)
    supervisor, api, runtime, paths, store = make_supervisor(
        tmp_path, bootstrap=bootstrap, clock=clock,
    )
    assert supervisor.tick()['state'] == 'running'
    (paths.layout(WS_ID)['project'] / 'main.py').write_text('print(1)\n')
    api.bootstrap['pending_action'] = None
    assert supervisor.tick()['state'] == 'running'
    clock.advance(15 * 60)

    api.fail_snapshot_reports = 1
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert api.snapshot_reports == []
    snapshots_dir = tmp_path / 'state' / 'snapshots' / WS_ID
    files = list(snapshots_dir.glob('*.tar.gz'))
    assert len(files) == 1
    pending = json.loads(store.get_meta('pending_scheduled_snapshot_json'))
    pending_file = pending['snapshot']['file']
    assert pending_file == files[0].name

    # The next tick retries the stored payload before considering a new snapshot.
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert len(api.snapshot_reports) == 1
    assert api.snapshot_reports[0]['snapshot']['file'] == pending_file
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 1
    assert store.get_meta('pending_scheduled_snapshot_json') == ''

    # A subsequent tick without elapsed time does not create or report another snapshot.
    assert supervisor.tick()['state'] == 'running'
    assert len(api.snapshot_reports) == 1
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 1


@pytest.mark.parametrize('backups', [
    {'enabled': 'yes', 'interval_minutes': 15, 'keep': 3},
    {'enabled': True, 'interval_minutes': 5, 'keep': 3},
    {'enabled': True, 'interval_minutes': 15, 'keep': 0},
    {'enabled': True, 'interval_minutes': 15, 'keep': 11},
    {'enabled': True, 'interval_minutes': True, 'keep': 3},
    ['not', 'an', 'object'],
])
def test_malformed_backup_policy_fails_closed(tmp_path, backups):
    bootstrap = make_bootstrap()
    bootstrap['policy']['backups'] = backups
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, bootstrap=bootstrap)
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert runtime.calls == []
    assert api.reports == []


def test_malformed_backup_actions_fail_closed(tmp_path):
    bootstrap = make_bootstrap(backup_actions=[{
        'id': 1, 'request_id': 'bak_1', 'kind': 'delete',
        'snapshot_file': None, 'note': 'bad kind',
    }])
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, bootstrap=bootstrap)
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert runtime.calls == []
    assert api.reports == []


def test_manual_backup_snapshots_and_completes_action(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    project = paths.layout(WS_ID)['project']
    (project / 'main.py').write_text('print("manual")\n')
    runtime.container = 'running'
    api.bootstrap.update(pending_action=None, desired_state='running', backup_actions=[{
        'id': 7, 'request_id': 'bak_manual_1', 'kind': 'backup',
        'snapshot_file': None, 'note': 'Parent requested backup',
    }])
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert len(api.backup_completions) == 1
    request_id, payload = api.backup_completions[0]
    assert request_id == 'bak_manual_1'
    assert payload['status'] == 'applied'
    assert payload['detail'] == 'Backup snapshot created.'
    snapshot = payload['snapshot']
    assert snapshot['files'] == 1
    assert snapshot['source_bytes'] == len('print("manual")\n')
    assert supervisor.snapshots.find(WS_ID, snapshot['file']).is_file()
    assert api.bootstrap['backup_actions'] == []
    assert store.get_meta('backup_action_result:bak_manual_1') == ''
    assert 'bak_manual_1' in json.loads(store.get_meta('backup_actions_done'))
    events = [event for event in _all_events(api) if event['action'] == 'workspace.snapshot']
    assert any(
        event['outcome'] == 'applied' and event['data']['reason'] == 'manual'
        for event in events
    )


def test_manual_backup_completion_failure_retries_cached_result_without_duplicate_snapshot(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    project = paths.layout(WS_ID)['project']
    (project / 'main.py').write_text('print("retry")\n')
    runtime.container = 'running'
    api.bootstrap.update(pending_action=None, desired_state='running', backup_actions=[{
        'id': 8, 'request_id': 'bak_retry_1', 'kind': 'backup',
        'snapshot_file': None, 'note': '',
    }])
    api.fail_completions = 1
    assert supervisor.tick()['state'] == 'running'
    snapshots_dir = tmp_path / 'state' / 'snapshots' / WS_ID
    files = list(snapshots_dir.glob('*.tar.gz'))
    assert len(files) == 1
    assert api.backup_completions == []
    cached = json.loads(store.get_meta('backup_action_result:bak_retry_1'))
    assert cached['status'] == 'applied'
    assert cached['snapshot']['file'] == files[0].name
    assert len(api.bootstrap['backup_actions']) == 1

    assert supervisor.tick()['state'] == 'running'
    assert len(api.backup_completions) == 1
    assert api.backup_completions[0][1]['snapshot']['file'] == files[0].name
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 1
    assert store.get_meta('backup_action_result:bak_retry_1') == ''
    assert api.bootstrap['backup_actions'] == []

    # Even if a stale bootstrap lists the completed request again, it is not re-run.
    api.bootstrap['backup_actions'] = [{
        'id': 8, 'request_id': 'bak_retry_1', 'kind': 'backup',
        'snapshot_file': None, 'note': '',
    }]
    assert supervisor.tick()['state'] == 'running'
    assert len(api.backup_completions) == 1
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 1
    api.bootstrap['backup_actions'] = []
    assert supervisor.tick()['state'] == 'running'
    assert store.get_meta('backup_actions_done') == ''


def test_manual_backup_conflict_409_is_treated_as_done(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    (paths.layout(WS_ID)['project'] / 'main.py').write_text('print("conflict")\n')
    runtime.container = 'running'
    api.bootstrap.update(pending_action=None, desired_state='running', backup_actions=[{
        'id': 9, 'request_id': 'bak_conflict_1', 'kind': 'backup',
        'snapshot_file': None, 'note': '',
    }])
    api.complete_conflicts = 1
    assert supervisor.tick()['state'] == 'running'
    snapshots_dir = tmp_path / 'state' / 'snapshots' / WS_ID
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 1
    assert api.backup_completions == []
    assert store.get_meta('backup_action_result:bak_conflict_1') == ''
    assert 'bak_conflict_1' in json.loads(store.get_meta('backup_actions_done'))

    # The stale pending entry is ignored because the action was already completed.
    assert supervisor.tick()['state'] == 'running'
    assert len(list(snapshots_dir.glob('*.tar.gz'))) == 1
    assert api.backup_completions == []


def test_manual_restore_stops_runtime_restores_project_and_completes_action(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    layout = paths.layout(WS_ID)
    project = layout['project']
    (project / 'main.py').write_text('print("saved")\n')
    snapshot = supervisor.snapshots.create(WS_ID, project, max_bytes=1024 * 1024)
    (project / 'main.py').write_text('print("tampered")\n')
    (project / 'extra.txt').write_text('remove me')
    runtime.container = 'running'
    store.set_meta('auto_restart_block_revision', '99')
    store.set_meta('auto_restart_block_detail', 'blocked')
    store.set_meta('session_started_at', isoformat_z(utc_now()))
    api.bootstrap.update(
        pending_action=None,
        desired_state='stopped',
        backup_actions=[{
            'id': 10, 'request_id': 'bak_restore_1', 'kind': 'restore',
            'snapshot_file': snapshot['file'], 'note': 'Restore my project',
        }],
    )
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert runtime.container == 'stopped'
    assert ('stop',) in runtime.calls
    assert (project / 'main.py').read_text() == 'print("saved")\n'
    assert not (project / 'extra.txt').exists()
    assert store.get_meta('auto_restart_block_revision') == ''
    assert store.get_meta('auto_restart_block_detail') == ''
    assert store.get_meta('session_started_at') == ''
    assert len(api.backup_completions) == 1
    request_id, payload = api.backup_completions[0]
    assert request_id == 'bak_restore_1'
    assert payload['status'] == 'applied'
    assert payload['detail'] == 'Project files restored from snapshot.'
    assert 'snapshot' not in payload
    assert api.bootstrap['backup_actions'] == []
    events = [
        event for event in _all_events(api)
        if event['action'] == 'workspace.restore'
    ]
    assert len(events) == 1
    assert events[0]['event_type'] == 'snapshot'
    assert events[0]['outcome'] == 'applied'
    assert events[0]['data']['snapshot_file'] == snapshot['file']
    assert events[0]['data']['request_id'] == 'bak_restore_1'

    # A later desired running state relaunches after the restore.
    api.bootstrap.update(desired_state='running', pending_action=None)
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert [call[0] for call in runtime.calls].count('launch') == 1


def test_failed_restore_completes_failed_without_crashing_and_keeps_project(tmp_path):
    supervisor, api, runtime, paths, store = make_supervisor(tmp_path)
    project = paths.layout(WS_ID)['project']
    (project / 'main.py').write_text('print("keep me")\n')
    runtime.container = None
    api.bootstrap.update(
        pending_action=None,
        desired_state='stopped',
        backup_actions=[
            {
                'id': 11, 'request_id': 'bak_restore_missing', 'kind': 'restore',
                'snapshot_file': 'missing.tar.gz', 'note': '',
            },
            {
                'id': 12, 'request_id': 'bak_restore_traversal', 'kind': 'restore',
                'snapshot_file': '../escape.tar.gz', 'note': '',
            },
        ],
    )
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert (project / 'main.py').read_text() == 'print("keep me")\n'
    assert len(api.backup_completions) == 2
    for _request_id, payload in api.backup_completions:
        assert payload['status'] == 'failed'
        assert payload['detail'].startswith('Project restore failed:')
        assert 'snapshot' not in payload
    events = [
        event for event in _all_events(api)
        if event['action'] == 'workspace.restore'
    ]
    assert len(events) == 2
    assert all(event['event_type'] == 'snapshot' for event in events)
    assert all(event['outcome'] == 'failed' for event in events)
    assert api.bootstrap['backup_actions'] == []


def test_offline_tick_skips_backup_actions_and_scheduled_snapshots(tmp_path):
    clock = FakeClock()
    bootstrap = _set_backups(make_bootstrap(), interval_minutes=15, keep=3)
    supervisor, api, runtime, paths, store = make_supervisor(
        tmp_path, bootstrap=bootstrap, clock=clock,
    )
    assert supervisor.tick()['state'] == 'running'
    api.bootstrap['pending_action'] = None
    assert supervisor.tick()['state'] == 'running'
    clock.advance(15 * 60)
    (paths.layout(WS_ID)['project'] / 'main.py').write_text('print(1)\n')
    cached = copy.deepcopy(api.bootstrap)
    cached['backup_actions'] = [{
        'id': 13, 'request_id': 'bak_offline_1', 'kind': 'backup',
        'snapshot_file': None, 'note': '',
    }]
    store.cache_bootstrap(cached)
    api.offline = True
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert api.snapshot_reports == []
    assert api.backup_completions == []
    assert not (tmp_path / 'state' / 'snapshots' / WS_ID).exists()
    assert store.get_meta('backup_action_result:bak_offline_1') is None
