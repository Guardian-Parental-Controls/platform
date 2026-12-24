import copy
import json
import os

import pytest

from guardian_supervisor.audit import LocalAuditStore
from guardian_supervisor.companions import CompanionWorkers
from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import ConfigError
from guardian_supervisor.images import ImageCatalogue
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


def make_config(tmp_path, **overrides):
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
        'poll_interval': 0.2,
    }
    values.update(overrides)
    return SupervisorConfig(**values)


def _seed_decision(storage, workspace_id, *, name='pkg', verdict='allowed'):
    return storage.record_decision({
        'workspace_id': workspace_id,
        'request_id': f'req-{workspace_id}-{name}',
        'ecosystem': 'pypi',
        'name': name,
        'version': '1.0',
        'source': 'pypi',
        'source_verified': True,
        'artifact_digest': 'b' * 64,
        'filename': 'x.whl',
        'upstream_identity': 'pypi',
        'scan_status': 'completed',
        'cached': False,
        'verdict': verdict,
        'reason_code': 'no_known_issues',
        'explanation': 'ok',
        'findings': {},
        'remediation': None,
        'policy_version': 1,
        'advisory_version': 'v1',
        'is_rescan': False,
    })


def test_companion_config_defaults_env_and_validation(tmp_path):
    default = make_config(tmp_path)
    assert default.package_reporting_enabled is False
    assert default.review_worker_enabled is False
    assert default.companion_interval_seconds == 30
    assert default.package_gate_data_dir is None
    assert default.package_gate_workspace_id == 'default'
    assert default.review_worker_command == ('python3', 'main.py')
    assert default.review_worker_timeout_seconds == 30
    assert default.review_worker_age_profile == 'eight12'

    gate = tmp_path / 'gate-data'
    gate.mkdir()
    env = {
        'GUARDIAN_SUPERVISOR_PACKAGE_REPORTING': 'true',
        'GUARDIAN_SUPERVISOR_PACKAGE_GATE_DATA': str(gate),
        'GUARDIAN_SUPERVISOR_PACKAGE_GATE_WORKSPACE': 'custom-ws',
        'GUARDIAN_SUPERVISOR_REVIEW_WORKER': '1',
        'GUARDIAN_SUPERVISOR_REVIEW_WORKER_COMMAND': 'python3 tools/check.py flag value',
        'GUARDIAN_SUPERVISOR_REVIEW_WORKER_TIMEOUT': '45',
        'GUARDIAN_SUPERVISOR_REVIEW_WORKER_AGE_PROFILE': 'teen',
        'GUARDIAN_SUPERVISOR_COMPANION_INTERVAL': '60',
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
    assert config.package_reporting_enabled is True
    assert config.package_gate_data_dir == gate.resolve()
    assert config.package_gate_workspace_id == 'custom-ws'
    assert config.review_worker_enabled is True
    assert config.review_worker_command == (
        'python3', 'tools/check.py', 'flag', 'value',
    )
    assert config.review_worker_timeout_seconds == 45
    assert config.review_worker_age_profile == 'teen'
    assert config.companion_interval_seconds == 60

    with pytest.raises(ConfigError):
        make_config(tmp_path, package_reporting_enabled=True)
    with pytest.raises(ConfigError):
        make_config(
            tmp_path, package_reporting_enabled=True,
            package_gate_data_dir=tmp_path / 'missing-gate',
        )
    file_path = tmp_path / 'not-a-dir'
    file_path.write_text('x')
    with pytest.raises(ConfigError):
        make_config(
            tmp_path, package_reporting_enabled=True,
            package_gate_data_dir=file_path,
        )
    link = tmp_path / 'gate-link'
    link.symlink_to(gate)
    with pytest.raises(ConfigError):
        make_config(
            tmp_path, package_reporting_enabled=True,
            package_gate_data_dir=link,
        )
    with pytest.raises(ConfigError):
        make_config(tmp_path, package_gate_workspace_id='bad\x00ws')
    for bad_command in (
        'python3 -c print(1)',
        ('bash', 'main.py'),
        ('python3', '/tmp/main.py'),
        ('python3', '../main.py'),
        ('python3', 'main.txt'),
        ('python3', 'main.py', '--flag'),
        ('python3', 'main.py', 'bad;arg'),
        ('python3',),
        None,
    ):
        with pytest.raises(ConfigError):
            make_config(tmp_path, review_worker_command=bad_command)
    for bad_timeout in (0, 301, True, 'abc'):
        with pytest.raises(ConfigError):
            make_config(tmp_path, review_worker_timeout_seconds=bad_timeout)
    for bad_interval in (4, 3601, False, 'x'):
        with pytest.raises(ConfigError):
            make_config(tmp_path, companion_interval_seconds=bad_interval)
    with pytest.raises(ConfigError):
        make_config(tmp_path, review_worker_age_profile='adult')
    with pytest.raises(ConfigError):
        SupervisorConfig.from_values(
            server_url='http://127.0.0.1:5000',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=str(tmp_path / 'state'),
            workspaces_root=str(tmp_path / 'workspaces'),
            images_file=str(tmp_path / 'images.json'),
            env={'GUARDIAN_SUPERVISOR_PACKAGE_REPORTING': 'maybe'},
        )


class FakeRepositoryReporter:
    def __init__(self, *, fail_token=None):
        self.reports = []
        self.fail_token = fail_token

    def submit(self, report):
        if self.fail_token is not None:
            raise RuntimeError(f'submit failed for {self.fail_token}')
        self.reports.append(report)
        return {'success': True}


def _package_companion_setup(tmp_path, *, workspace_id='gate-ws', reporter=None):
    from guardian_supervisor._siblings import ensure_sibling_packages

    ensure_sibling_packages()
    from guardian_package_gate.storage import Storage

    gate = tmp_path / 'gate-data'
    gate.mkdir(exist_ok=True)
    config = make_config(
        tmp_path,
        package_reporting_enabled=True,
        package_gate_data_dir=gate,
        package_gate_workspace_id=workspace_id,
    )
    seed = Storage(gate / 'gate.sqlite3')
    _seed_decision(seed, workspace_id, name='wanted')
    _seed_decision(seed, 'other-ws', name='ignored')
    seed.close()
    store = LocalAuditStore(tmp_path / 'supervisor.db')
    paths = WorkspacePaths(tmp_path / 'workspaces')
    clock = FakeClock()
    reporter = reporter or FakeRepositoryReporter()
    factory_calls = []

    def reporter_factory(server_url, public_id, token):
        factory_calls.append((server_url, public_id, token))
        return reporter

    companions = CompanionWorkers(
        config, store, paths, clock=clock, package_reporter_factory=reporter_factory,
    )
    return companions, config, store, clock, reporter, factory_calls


def test_package_reporting_syncs_selected_workspace_and_rate_limits(tmp_path):
    companions, config, store, clock, reporter, factory_calls = _package_companion_setup(
        tmp_path,
    )
    result = companions.run_package_reporting(None, WS_ID, VALID_TOKEN)
    assert result['ran'] is True and result['ok'] is True
    assert result['result']['checked'] == 1
    assert result['result']['synced'] == 1
    assert [report['request_id'] for report in reporter.reports] == [
        'gate-decision-1',
    ]
    assert reporter.reports[0]['ecosystem'] == 'pypi'
    assert factory_calls == [('http://127.0.0.1:5000', WS_ID, VALID_TOKEN)]
    assert store.get_meta('companion_package_reporting_last_run_at') is not None
    assert store.get_meta('companion_package_reporting_last_outcome') == 'applied'
    events = store.pending_events(limit=10)
    assert len(events) == 1
    assert events[0]['event_type'] == 'companion'
    assert events[0]['action'] == 'package_reporting'
    assert events[0]['outcome'] == 'applied'
    assert events[0]['data']['checked'] == 1
    assert events[0]['data']['synced'] == 1

    # Same clock: interval suppresses work, audit and reporter calls.
    second = companions.run_package_reporting(None, WS_ID, VALID_TOKEN)
    assert second == {'ran': False, 'skipped': 'interval'}
    assert len(reporter.reports) == 1
    assert len(store.pending_events(limit=10)) == 1

    # Next interval runs again, but package gate's own sync cursor avoids resends.
    clock.advance(31)
    third = companions.run_package_reporting(None, WS_ID, VALID_TOKEN)
    assert third['ran'] is True and third['ok'] is True
    assert third['result'] == {'checked': 0, 'synced': 0, 'last_decision_id': 1}
    assert len(reporter.reports) == 1
    assert len(store.pending_events(limit=10)) == 2

    offline = companions.run_package_reporting(
        None, WS_ID, VALID_TOKEN, offline=True,
    )
    assert offline == {'ran': False, 'skipped': 'offline'}
    store.close()


def test_package_reporting_failure_is_nonfatal_audited_and_redacted(tmp_path):
    reporter = FakeRepositoryReporter(fail_token=VALID_TOKEN)
    companions, config, store, clock, reporter, _calls = _package_companion_setup(
        tmp_path, reporter=reporter,
    )
    result = companions.run_package_reporting(None, WS_ID, VALID_TOKEN)
    assert result['ran'] is True and result['ok'] is False
    assert VALID_TOKEN not in result['error']
    events = store.pending_events(limit=10)
    assert len(events) == 1
    assert events[0]['action'] == 'package_reporting'
    assert events[0]['outcome'] == 'failed'
    serialized = json.dumps(events, sort_keys=True)
    assert VALID_TOKEN not in serialized
    assert 'gws_sup_' not in serialized
    assert store.get_meta('companion_package_reporting_last_outcome') == 'failed'
    store.close()


class FakeReviewApi:
    def __init__(self, reviews):
        self.reviews = copy.deepcopy(reviews)
        self.calls = 0

    def list_reviews(self, status=None):
        self.calls += 1
        if status is None:
            return copy.deepcopy(self.reviews)
        return [
            copy.deepcopy(item) for item in self.reviews
            if item.get('status') == status
        ]


class FakeAnalysisWorker:
    def __init__(self, *, fail_refs=None, status='completed', error_token=None):
        self.fail_refs = set(fail_refs or ())
        self.status = status
        self.error_token = error_token
        self.calls = []

    def analyze_review(self, review_ref, source_dir, *, command, timeout,
                       age_profile):
        self.calls.append({
            'review_ref': review_ref,
            'source_dir': source_dir,
            'command': command,
            'timeout': timeout,
            'age_profile': age_profile,
        })
        if str(review_ref) in self.fail_refs:
            raise RuntimeError(f'worker failed for {self.error_token or review_ref}')
        return {'analysis_payload': {'status': self.status}}


def _review_companion_setup(tmp_path, reviews, *, worker=None, timeout=30):
    config = make_config(
        tmp_path,
        review_worker_enabled=True,
        review_worker_timeout_seconds=timeout,
    )
    store = LocalAuditStore(tmp_path / 'supervisor.db')
    paths = WorkspacePaths(tmp_path / 'workspaces')
    clock = FakeClock()
    worker = worker or FakeAnalysisWorker()
    factory_calls = []

    def worker_factory(client, allowed_root):
        allowed_root.mkdir(parents=True, exist_ok=True)
        factory_calls.append((client, allowed_root))
        return worker

    companions = CompanionWorkers(
        config, store, paths, clock=clock,
        review_worker_factory=worker_factory,
    )
    return companions, config, store, paths, clock, worker, factory_calls


def _review(review_id, *, request_id=None, status='allowed', analysis=None):
    return {
        'id': review_id,
        'request_id': request_id or f'req-{review_id}',
        'status': status,
        'action_type': 'export_file',
        'dynamic_analysis': analysis,
    }


def test_review_worker_polls_filters_limits_and_deduplicates(tmp_path):
    reviews = [
        _review(1),
        _review(2, status='blocked'),
        _review(3, status='needs_parent_review'),
        _review(4),
        _review(5, status='learning_exercise'),
        _review(6, analysis={'status': 'completed'}),
        _review(7, status='kept_paused'),
    ]
    api = FakeReviewApi(reviews)
    companions, config, store, paths, clock, worker, factory_calls = (
        _review_companion_setup(tmp_path, reviews)
    )
    project = paths.layout(WS_ID)['project']
    (project / 'main.py').write_text('print(1)\n')

    first = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert first['ran'] is True and first['ok'] is True
    assert first['checked'] == 7
    assert first['processed'] == 3
    assert [call['review_ref'] for call in worker.calls] == ['req-1', 'req-2', 'req-3']
    assert all(call['source_dir'] == project for call in worker.calls)
    assert all(call['command'] == ('python3', 'main.py') for call in worker.calls)
    assert all(call['timeout'] == 30 for call in worker.calls)
    assert all(call['age_profile'] == 'eight12' for call in worker.calls)
    assert len(factory_calls) == 1
    assert factory_calls[0][1] == project.parent
    assert json.loads(store.get_meta('companion_review_worker_processed_ids')) == [
        'req-1', 'req-2', 'req-3',
    ]
    events = store.pending_events(limit=10)
    assert len(events) == 1
    assert events[0]['event_type'] == 'companion'
    assert events[0]['action'] == 'review_worker'
    assert events[0]['outcome'] == 'applied'
    assert events[0]['data']['processed'] == 3

    clock.advance(31)
    second = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert second['processed'] == 1
    assert [call['review_ref'] for call in worker.calls] == [
        'req-1', 'req-2', 'req-3', 'req-4',
    ]
    assert json.loads(store.get_meta('companion_review_worker_processed_ids')) == [
        'req-1', 'req-2', 'req-3', 'req-4',
    ]

    clock.advance(31)
    third = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert third['processed'] == 0
    assert len(worker.calls) == 4
    assert len(factory_calls) == 2

    offline = companions.run_review_worker(api, WS_ID, VALID_TOKEN, offline=True)
    assert offline == {'ran': False, 'skipped': 'offline'}
    store.close()


def test_review_worker_failure_is_nonfatal_and_unprocessed_review_retries(tmp_path):
    reviews = [_review(1), _review(2)]
    api = FakeReviewApi(reviews)
    worker = FakeAnalysisWorker(fail_refs={'req-1'}, error_token=VALID_TOKEN)
    companions, config, store, paths, clock, worker, _calls = (
        _review_companion_setup(tmp_path, reviews, worker=worker)
    )
    project = paths.layout(WS_ID)['project']
    (project / 'main.py').write_text('print(1)\n')

    first = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert first['ran'] is True and first['ok'] is False
    assert first['processed'] == 1
    assert first['failed'] == 1
    assert VALID_TOKEN not in first['error']
    assert json.loads(store.get_meta('companion_review_worker_processed_ids')) == [
        'req-2',
    ]
    events = store.pending_events(limit=10)
    assert len(events) == 1
    assert events[0]['outcome'] == 'failed'
    assert VALID_TOKEN not in json.dumps(events, sort_keys=True)
    assert store.get_meta('companion_review_worker_last_outcome') == 'failed'

    worker.fail_refs.clear()
    clock.advance(31)
    second = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert second['ok'] is True
    assert second['processed'] == 1
    assert json.loads(store.get_meta('companion_review_worker_processed_ids')) == [
        'req-2', 'req-1',
    ]
    store.close()


def test_review_worker_skips_missing_project_script_and_bad_timeout(tmp_path):
    reviews = [_review(1)]
    api = FakeReviewApi(reviews)
    companions, config, store, paths, clock, worker, factory_calls = (
        _review_companion_setup(tmp_path, reviews)
    )
    missing_project = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert missing_project['skipped'] == 'project_missing'
    assert worker.calls == []
    assert factory_calls == []

    project = paths.layout(WS_ID)['project']
    clock.advance(31)
    missing_script = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert missing_script['skipped'] == 'script_missing'
    assert worker.calls == []

    (project / 'main.py').write_text('print(1)\n')
    clock.advance(31)
    processed = companions.run_review_worker(api, WS_ID, VALID_TOKEN)
    assert processed['ok'] is True and processed['processed'] == 1
    assert len(worker.calls) == 1
    store.close()

    # Configuration accepts 1..300 as requested, but the runner only supports
    # 5..120; the companion reports that as a non-fatal failure without touching
    # the review.
    bad_timeout = tmp_path / 'bad-timeout'
    bad_timeout.mkdir()
    api2 = FakeReviewApi([_review(1)])
    companions2, _config, store2, paths2, clock2, worker2, factory_calls2 = (
        _review_companion_setup(bad_timeout, [ _review(1) ], timeout=1)
    )
    project2 = paths2.layout(WS_ID)['project']
    (project2 / 'main.py').write_text('print(1)\n')
    result = companions2.run_review_worker(api2, WS_ID, VALID_TOKEN)
    assert result['ran'] is True and result['ok'] is False
    assert '5..120' in result['error']
    assert worker2.calls == []
    assert factory_calls2 == []
    assert store2.pending_events(limit=10)[0]['outcome'] == 'failed'
    store2.close()


class RecordingCompanions:
    def __init__(self, *, fail_package=False, fail_review=False):
        self.fail_package = fail_package
        self.fail_review = fail_review
        self.calls = []

    def run_package_reporting(self, api_client, workspace_public_id, token):
        self.calls.append(('package_reporting', workspace_public_id))
        if self.fail_package:
            raise RuntimeError(f'package failed {token}')
        return {'ran': True, 'ok': True}

    def run_review_worker(self, api_client, workspace_public_id, token):
        self.calls.append(('review_worker', workspace_public_id))
        if self.fail_review:
            raise RuntimeError(f'review failed {token}')
        return {'ran': True, 'ok': True}


def _flow_supervisor(tmp_path, *, companions=None, config_overrides=None):
    gate = tmp_path / 'gate-data'
    gate.mkdir(exist_ok=True)
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
        'poll_interval': 0.2,
    }
    values.update(config_overrides or {})
    config = SupervisorConfig(**values)
    api = FakeApi(make_bootstrap())
    runtime = FakeRuntime()
    paths = WorkspacePaths(config.workspaces_root)
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        paths=paths,
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
        companions=companions,
    )
    return supervisor, api, runtime, paths, gate


def test_supervisor_tick_runs_enabled_companions_without_changing_result(tmp_path):
    fake = RecordingCompanions()
    gate = tmp_path / 'gate-data'
    gate.mkdir()
    supervisor, api, runtime, paths, gate = _flow_supervisor(
        tmp_path,
        companions=fake,
        config_overrides={
            'package_reporting_enabled': True,
            'package_gate_data_dir': gate,
            'review_worker_enabled': True,
        },
    )
    result = supervisor.tick()
    assert set(result) == {
        'state', 'detail', 'ack_revision', 'reported', 'flushed_events',
    }
    assert result['state'] == 'running'
    assert fake.calls == [
        ('package_reporting', WS_ID), ('review_worker', WS_ID),
    ]

    # Offline tick skips both companions.
    fake.calls.clear()
    api.offline = True
    offline = supervisor.tick()
    assert offline['state'] == 'running'
    assert offline['reported'] is False
    assert fake.calls == []
    supervisor.store.close()


def test_supervisor_tick_companion_failures_are_audited_nonfatal_and_redacted(tmp_path):
    fake = RecordingCompanions(fail_package=True, fail_review=True)
    gate = tmp_path / 'gate-data'
    gate.mkdir()
    supervisor, api, runtime, paths, gate = _flow_supervisor(
        tmp_path,
        companions=fake,
        config_overrides={
            'package_reporting_enabled': True,
            'package_gate_data_dir': gate,
            'review_worker_enabled': True,
        },
    )
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['reported'] is True
    assert [name for name, _ in fake.calls] == [
        'package_reporting', 'review_worker',
    ]
    flattened = [
        event for batch in api.batches for event in batch['events']
    ]
    companion_events = [
        event for event in flattened if event['event_type'] == 'companion'
    ]
    assert {event['action'] for event in companion_events} == {
        'package_reporting', 'review_worker',
    }
    assert all(event['outcome'] == 'failed' for event in companion_events)
    serialized = json.dumps(api.batches, sort_keys=True)
    assert VALID_TOKEN not in serialized
    assert 'gws_sup_' not in serialized
    assert supervisor.store.count_pending() == 0
    supervisor.store.close()


def test_supervisor_tick_no_companions_when_disabled_and_lazy_build(tmp_path):
    fake = RecordingCompanions()
    supervisor, api, runtime, paths, gate = _flow_supervisor(
        tmp_path, companions=fake,
    )
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert fake.calls == []
    assert supervisor.store.pending_events(limit=10) == []
    supervisor.store.close()

    lazy_dir = tmp_path / 'lazy-flow'
    lazy_dir.mkdir()
    lazy_gate = lazy_dir / 'gate-data'
    lazy_gate.mkdir()
    lazy_supervisor, lazy_api, _runtime, _paths, _gate = _flow_supervisor(
        lazy_dir,
        config_overrides={
            'package_reporting_enabled': True,
            'package_gate_data_dir': lazy_gate,
        },
    )
    assert lazy_supervisor.companions is None
    lazy_result = lazy_supervisor.tick()
    assert lazy_result['state'] == 'running'
    assert isinstance(lazy_supervisor.companions, CompanionWorkers)
    assert (lazy_gate / 'gate.sqlite3').is_file()
    events = lazy_supervisor.store.pending_events(limit=10)
    # Companion event was appended before flush and submitted in the same tick.
    assert events == []
    submitted = [
        event for batch in lazy_api.batches for event in batch['events']
    ]
    companion_events = [
        event for event in submitted if event['event_type'] == 'companion'
    ]
    assert len(companion_events) == 1
    assert companion_events[0]['action'] == 'package_reporting'
    assert companion_events[0]['outcome'] == 'applied'
    lazy_supervisor.store.close()


def test_preflight_reports_companion_checks(tmp_path):
    from test_preflight import _run, _setup

    disabled = _run(_setup(tmp_path), tmp_path)
    by_name = {check['name']: check for check in disabled['checks']}
    assert disabled['ready'] is True
    assert by_name['package_reporting']['status'] == 'warn'
    assert by_name['review_worker']['status'] == 'warn'

    gate = tmp_path / 'gate-data'
    gate.mkdir()
    config = _setup(
        tmp_path,
        package_reporting_enabled=True,
        package_gate_data_dir=gate,
        review_worker_enabled=True,
    )
    enabled = _run(config, tmp_path)
    by_name = {check['name']: check for check in enabled['checks']}
    assert enabled['ready'] is True
    assert by_name['package_reporting']['status'] == 'pass'
    assert 'not present yet' in by_name['package_reporting']['detail']
    assert by_name['review_worker']['status'] == 'pass'

    (gate / 'gate.sqlite3').write_bytes(b'not a sqlite database')
    corrupt = _run(config, tmp_path)
    by_name = {check['name']: check for check in corrupt['checks']}
    assert corrupt['ready'] is False
    assert by_name['package_reporting']['status'] == 'fail'
