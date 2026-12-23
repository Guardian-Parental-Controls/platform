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
