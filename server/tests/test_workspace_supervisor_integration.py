"""End-to-end supervisor client integration against the real Flask app."""

from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

SUPERVISOR_ROOT = Path(__file__).resolve().parents[2] / 'supervisor'
if str(SUPERVISOR_ROOT) not in sys.path:
    sys.path.insert(0, str(SUPERVISOR_ROOT))

from guardian_supervisor.config import SupervisorConfig  # noqa: E402
from guardian_supervisor.images import ImageCatalogue  # noqa: E402
from guardian_supervisor.supervisor import WorkspaceSupervisor  # noqa: E402
from src.models import WorkspaceAuditBatch, WorkspaceAuditEvent  # noqa: E402
from src.workspaces import service  # noqa: E402

from workspace_test_utils import create_workspace, make_family  # noqa: E402

IMAGE = 'sha256:' + 'd' * 64


class FakeRuntime:
    def __init__(self):
        self.container = None
        self.calls = []

    def status(self, public_id):
        return self.container

    def launch(self, spec):
        self.calls.append(('launch', spec))
        self.container = 'running'
        return 'fake-container'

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
        return existed


@pytest.fixture
def live_server(app):
    server = make_server('127.0.0.1', 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_supervisor_real_http_launch_pause_and_signed_audit_chain(
    app, db_session, tmp_path, live_server,
):
    family = make_family(db_session)
    created = create_workspace(db_session, family['child'], name='Supervisor Integration')
    db_session.commit()
    public_id = created['workspace']['public_id']
    token = created['supervisor_token']

    config = SupervisorConfig(
        server_url=live_server,
        workspace_public_id=public_id,
        token=token,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        poll_interval=0.2,
    )
    runtime = FakeRuntime()
    supervisor = WorkspaceSupervisor(
        config,
        runtime=runtime,
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
    )

    first = supervisor.tick()
    assert first['state'] == 'running'
    assert first['ack_revision'] == 1
    assert runtime.container == 'running'
    assert runtime.calls[0][0] == 'launch'

    db_session.remove()
    workspace = service.get_workspace(public_id)
    detail = service.workspace_detail(workspace)
    assert workspace.state == 'running'
    assert workspace.supervisor_revision_ack == 1
    assert workspace.supervisor_key_id == supervisor._key_id
    assert workspace.supervisor_public_key == supervisor._public_key
    assert workspace.last_audit_sequence == 2
    assert detail['policy']['settings']['presentation_mode'] == 'automatic'
    first_batch = WorkspaceAuditBatch.query.filter_by(workspace_id=workspace.id).one()
    first_batch_hash = first_batch.hash
    assert first_batch.event_count == 2

    service.apply_lifecycle_action(workspace, 'pause', actor='parent')
    db_session.commit()
    second = supervisor.tick()
    assert second['state'] == 'paused'
    assert second['ack_revision'] == 2
    assert runtime.container == 'paused'

    db_session.remove()
    workspace = service.get_workspace(public_id)
    assert workspace.state == 'paused'
    assert workspace.pending_action is None
    assert workspace.desired_revision == 2
    assert workspace.last_audit_sequence == 4
    batches = WorkspaceAuditBatch.query.filter_by(workspace_id=workspace.id).order_by(
        WorkspaceAuditBatch.start_sequence.asc()
    ).all()
    assert [batch.event_count for batch in batches] == [2, 2]
    assert batches[1].prev_hash == first_batch_hash
    events = WorkspaceAuditEvent.query.filter_by(
        workspace_id=workspace.id, origin='supervisor',
    ).order_by(WorkspaceAuditEvent.sequence.asc()).all()
    assert [event.action for event in events] == [
        'workspace.launch', 'workspace.launch', 'workspace.pause', 'workspace.pause',
    ]
    assert [event.outcome for event in events] == ['requested', 'applied', 'requested', 'applied']


def test_child_viewer_end_to_end_against_live_supervisor_api(
    app, db_session, tmp_path, live_server,
):
    import http.client
    import json

    VIEWER_ROOT = Path(__file__).resolve().parents[2] / 'viewer'
    if str(VIEWER_ROOT) not in sys.path:
        sys.path.insert(0, str(VIEWER_ROOT))
    from guardian_viewer.config import ViewerConfig
    from guardian_viewer.server import ViewerServer
    from src.models import WorkspaceReviewAnnotation
    from src.workspaces.review import evaluate_review_request

    family = make_family(db_session)
    created = create_workspace(db_session, family['child'], name='Viewer Integration')
    public_id = created['workspace']['public_id']
    token = created['supervisor_token']
    workspace_row = service.get_workspace(public_id)
    review_result = evaluate_review_request(workspace_row, {
        'request_id': 'viewer-review-1',
        'action_type': 'share',
        'project_name': 'Story',
        'target': 'example.com',
        'description': 'Please share my story',
        'files': [{'path': 'story.txt', 'content': 'This is an explicit sex scene written for the story.'}],
    })
    db_session.commit()
    assert review_result['review']['status'] == 'needs_parent_review'
    review_id = review_result['review']['id']

    token_path = tmp_path / 'supervisor-token'
    token_path.write_text(token, encoding='utf-8')
    token_path.chmod(0o600)
    config = ViewerConfig.from_values(
        supervisor_url=live_server,
        workspace=public_id,
        token_file=token_path,
        port=0,
    )
    viewer = ViewerServer(config)
    thread = threading.Thread(target=viewer.httpd.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    thread.start()

    def request(method, path, headers=None, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', viewer.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        finally:
            connection.close()

    try:
        status, headers, _ = request('GET', f'/?viewer_token={viewer.session_token}')
        assert status == 302
        cookie = headers['set-cookie'].split(';', 1)[0]
        status, _, body = request('GET', '/api/reviews', headers={'Cookie': cookie})
        assert status == 200
        payload = json.loads(body)
        assert payload['reviews'][0]['id'] == review_id
        assert payload['reviews'][0]['status'] == 'needs_parent_review'
        assert payload['reviews'][0]['findings'][0]['evidence']['path'] == 'story.txt'
        assert b'"context"' not in body and b'"snapshot_digest"' not in body

        status, _, body = request(
            'POST', f'/api/reviews/{review_id}/annotations',
            headers={
                'Cookie': cookie,
                'Content-Type': 'application/json',
                'X-Guardian-Viewer': '1',
            },
            body=json.dumps({'body': 'This is a lesson about writing dialogue'}).encode(),
        )
        assert status == 201
        result = json.loads(body)
        assert result['annotation']['author'] == 'child'
        assert result['review']['status'] == 'needs_parent_review'

        status, _, body = request('GET', '/api/audit?limit=30', headers={'Cookie': cookie})
        assert status == 200
        audit = json.loads(body)
        assert any(event['event_type'] == 'annotation' for event in audit['events'])

        db_session.remove()
        stored = WorkspaceReviewAnnotation.query.filter_by(review_id=review_id).one()
        assert stored.author == 'child'
        assert stored.body == 'This is a lesson about writing dialogue'
    finally:
        viewer.shutdown()
        thread.join(timeout=3)


def test_transfer_mediary_gated_export_end_to_end(
    app, db_session, tmp_path, live_server,
):
    import os

    TRANSFER_ROOT = Path(__file__).resolve().parents[2] / 'transfer'
    if str(TRANSFER_ROOT) not in sys.path:
        sys.path.insert(0, str(TRANSFER_ROOT))
    from guardian_transfer.gate import SupervisorReviewGate
    from guardian_transfer.service import TransferConfig, TransferService
    from src.workspaces.review import resolve_review

    family = make_family(db_session)
    created = create_workspace(db_session, family['child'], name='Transfer Integration')
    public_id = created['workspace']['public_id']
    token = created['supervisor_token']
    roots = tmp_path / 'transfer'
    project = roots / 'project'
    inbox = roots / 'inbox'
    outbox = roots / 'outbox'
    state = roots / 'state'
    project.mkdir(parents=True)
    inbox.mkdir()
    (project / 'notes.txt').write_text('Notes for my family\n', encoding='utf-8')
    (project / 'story.txt').write_text('This is an explicit sex scene written for the story.', encoding='utf-8')
    token_path = tmp_path / 'transfer-token'
    token_path.write_text(token, encoding='utf-8')
    os.chmod(token_path, 0o600)

    config = TransferConfig.from_paths(
        project_root=project, import_root=inbox, export_root=outbox, state_dir=state,
    )
    gate = SupervisorReviewGate(live_server, public_id, token)
    service_transfer = TransferService(config, gate=gate)
    try:
        clean = service_transfer.export_files(
            ['notes.txt'], request_id='transfer-clean-1', project_name='Notes', target='family-drive',
        )
        assert clean['allowed'] is True
        assert clean['status'] == 'completed'
        assert (outbox / clean['job_id'] / 'notes.txt').read_text() == 'Notes for my family\n'

        blocked = service_transfer.export_files(
            ['story.txt'], request_id='transfer-story-1', project_name='Story', target='family-drive',
        )
        assert blocked['allowed'] is False
        assert blocked['status'] == 'needs_parent_review'
        assert not (outbox / blocked['job_id']).exists()
        assert len([p for p in outbox.iterdir() if p.is_dir()]) == 1
        review_id = blocked['review']['id']

        db_session.remove()
        workspace_row = service.get_workspace(public_id)
        resolve_review(workspace_row, review_id, decision='allow', note='Family story', actor='parent')
        db_session.commit()

        allowed_later = service_transfer.export_files(
            ['story.txt'], request_id='transfer-story-1', project_name='Story', target='family-drive',
        )
        assert allowed_later['allowed'] is True
        assert allowed_later['job_id'] == blocked['job_id']
        assert (outbox / allowed_later['job_id'] / 'story.txt').read_text().startswith('This is an explicit')
    finally:
        service_transfer.close()


def test_package_gate_report_bridge_reaches_control_plane(
    app, db_session, tmp_path, live_server,
):
    GATE_ROOT = Path(__file__).resolve().parents[2] / 'package_gate'
    if str(GATE_ROOT) not in sys.path:
        sys.path.insert(0, str(GATE_ROOT))
    from guardian_package_gate.reporting import SupervisorPackageReporter, decision_to_report
    from src.models import WorkspacePackageDecision
    from src.workspaces.packages import list_package_decisions

    family = make_family(db_session)
    created = create_workspace(db_session, family['child'], name='Gate Bridge Integration')
    public_id = created['workspace']['public_id']
    token = created['supervisor_token']
    reporter = SupervisorPackageReporter(live_server, public_id, token)
    report = decision_to_report({
        'id': 12, 'ecosystem': 'pypi', 'name': 'lookalike', 'version': '1.0.0',
        'source': 'https://pypi.org/simple/lookalike/', 'source_verified': True,
        'artifact_digest': 'e' * 64, 'scan_status': 'completed', 'cached': False,
        'is_rescan': False,
        'findings': {'malicious': [{'id': 'MAL-12', 'summary': 'Known malicious package'}], 'vulnerabilities': []},
    })
    result = reporter.submit(report)
    assert result['decision']['verdict'] == 'blocked'
    assert result['decision']['reason_code'] == 'malicious_package'
    db_session.remove()
    workspace_row = service.get_workspace(public_id)
    decisions = list_package_decisions(workspace_row)
    assert decisions[0]['name'] == 'lookalike'
    assert decisions[0]['verdict'] == 'blocked'
    assert WorkspacePackageDecision.query.filter_by(workspace_id=workspace_row.id).count() == 1


def test_gateway_policy_and_audit_sync_end_to_end(
    app, db_session, tmp_path, live_server,
):
    GATEWAY_ROOT = Path(__file__).resolve().parents[2] / 'gateway'
    if str(GATEWAY_ROOT) not in sys.path:
        sys.path.insert(0, str(GATEWAY_ROOT))
    from guardian_gateway import Gateway, GatewayConfig
    from guardian_supervisor.gateway import GatewayAdminClient
    from src.workspaces.review import evaluate_review_request

    family = make_family(db_session)
    created = create_workspace(db_session, family['child'], name='Gateway Integration')
    public_id = created['workspace']['public_id']
    token = created['supervisor_token']
    workspace_row = service.get_workspace(public_id)
    review_result = evaluate_review_request(workspace_row, {
        'request_id': 'gateway-net-1',
        'action_type': 'project_network_grant',
        'project_name': 'Weather',
        'destinations': ['api.example.com'],
        'protocols': ['https'],
        'expires_in_minutes': 60,
        'files': [{'path': 'main.py', 'content': 'print("hello")\n'}],
    })
    db_session.commit()
    assert review_result['review']['status'] == 'allowed'
    grant_id = review_result['grant']['id']

    admin_token = 'gateway-admin-token-integration-0001'
    gateway = Gateway(GatewayConfig(
        gateway_token='gateway-proxy-token-integration-0001',
        admin_token=admin_token,
        workspace_id=public_id,
    ))
    gateway_server = gateway.create_admin_server('127.0.0.1', 0)
    gateway_thread = threading.Thread(target=gateway_server.serve_forever, daemon=True)
    gateway_thread.start()
    try:
        admin_url = f'http://127.0.0.1:{gateway_server.server_port}'
        config = SupervisorConfig(
            server_url=live_server,
            workspace_public_id=public_id,
            token=token,
            state_dir=tmp_path / 'state',
            workspaces_root=tmp_path / 'workspaces',
            images_file=tmp_path / 'images.json',
            poll_interval=0.2,
            gateway_admin_url=admin_url,
            gateway_admin_token=admin_token,
        )
        runtime = FakeRuntime()
        supervisor = WorkspaceSupervisor(
            config,
            runtime=runtime,
            images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        )
        first = supervisor.tick()
        assert first['state'] == 'running'
        assert first['ack_revision'] == 1

        admin = GatewayAdminClient(admin_url, admin_token)
        policy = admin.get_policy()
        assert policy['web_enabled'] is True
        assert [grant['id'] for grant in policy['grants']] == [f'grant-{grant_id}']
        grant = policy['grants'][0]
        assert grant['project'] == 'Weather'
        assert grant['destinations'] == [{'host': 'api.example.com', 'include_subdomains': False}]
        assert grant['protocols'] == ['https']
        assert grant['rpm'] == 30

        gateway_audit = admin.get_audit()
        assert gateway_audit['events']
        assert any(event['event_type'] == 'policy_updated' for event in gateway_audit['events'])

        workspace_id = workspace_row.id
        db_session.remove()
        forwarded = WorkspaceAuditEvent.query.filter_by(
            workspace_id=workspace_id,
            actor='gateway',
        ).order_by(WorkspaceAuditEvent.sequence.asc()).all()
        assert forwarded
        assert any(
            event.action.startswith('gateway.')
            and (event.data_json or {}).get('gateway_event_type') == 'policy_updated'
            for event in forwarded
        )
        assert all(event.origin == 'supervisor' for event in forwarded)
    finally:
        gateway_server.shutdown()
        gateway_thread.join(timeout=5)
        gateway_server.server_close()
