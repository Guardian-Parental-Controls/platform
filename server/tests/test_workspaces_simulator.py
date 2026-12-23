"""Tests for the supervisor simulator's signed batch construction."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.workspaces import service
from src.workspaces.audit import ingest_audit_batch
from src.workspaces.security import GENESIS_HASH

from workspace_test_utils import create_workspace, generate_signing_key, make_family

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / 'scripts'
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import workspace_simulator  # noqa: E402


def test_simulator_build_signed_batch_is_accepted_by_ingest(db_session):
    family = make_family(db_session)
    created = create_workspace(db_session, family['child'])
    workspace = service.get_workspace(created['workspace']['public_id'])
    private_key, public_key = generate_signing_key()
    service.register_supervisor_key(workspace, {'key_id': 'sim-key', 'public_key': public_key})
    db_session.commit()

    now = datetime.now(timezone.utc)
    events = [
        {
            'event_id': 'sim-test-1',
            'sequence': 1,
            'occurred_at': now,
            'event_type': 'lifecycle',
            'actor': 'simulator',
            'action': 'supervisor.preflight',
            'target': workspace.public_id,
            'outcome': 'passed',
            'policy_version': 1,
            'rule_id': 'mvp-simulator',
            'data': {'note': 'test'},
            'prev_hash': GENESIS_HASH,
            '_prev_batch_hash': GENESIS_HASH,
        },
        {
            'event_id': 'sim-test-2',
            'sequence': 2,
            'occurred_at': now + timedelta(seconds=1),
            'event_type': 'lifecycle',
            'actor': 'simulator',
            'action': 'supervisor.state_report',
            'target': workspace.public_id,
            'outcome': 'running',
            'policy_version': 1,
            'rule_id': 'mvp-simulator',
            'data': {'note': 'test'},
            'prev_hash': GENESIS_HASH,
            '_prev_batch_hash': GENESIS_HASH,
        },
    ]
    payload = workspace_simulator.build_signed_batch(
        private_key, 'sim-key', workspace.public_id, events, batch_id='sim-batch-test',
    )
    assert all('_prev_batch_hash' not in event for event in payload['events'])
    assert payload['events'][0]['prev_hash'] == GENESIS_HASH
    assert payload['events'][1]['prev_hash'] == payload['events'][0]['hash']
    result = ingest_audit_batch(workspace, payload)
    db_session.commit()
    assert result['duplicate'] is False
    assert [event['sequence'] for event in result['events']] == [1, 2]
    assert workspace.last_audit_sequence == 2
    assert workspace.last_batch_hash == result['batch']['hash']


def test_simulator_package_payload_shape():
    payload = workspace_simulator.package_payload('req-1', name='pkg')
    assert payload['request_id'] == 'req-1'
    assert payload['name'] == 'pkg'
    assert payload['scan_status'] == 'completed'
    assert payload['source_verified'] is True
    assert payload['signature_verified'] is True
    assert payload['malicious_findings'] == []
    assert payload['vulnerabilities'] == []
