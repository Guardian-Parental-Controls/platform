from __future__ import annotations

import sqlite3

import pytest

from guardian_windows_supervisor.audit import (
    LocalAuditStore,
    batch_signature_payload,
    compute_batch_hash,
    compute_event_hash,
)
from guardian_windows_supervisor.errors import SupervisorError
from guardian_windows_supervisor.security import (
    GENESIS_HASH,
    key_id_for,
    load_or_create_signing_key,
    public_key_b64,
    sha256_hex,
    verify_signature,
)

WS_ID = 'ws_abcdefghijklmnop'


def test_audit_store_builds_valid_signed_chained_batches(tmp_path):
    key = load_or_create_signing_key(tmp_path / 'ed25519.pem')
    key_id = key_id_for(key)
    public = public_key_b64(key)
    store = LocalAuditStore(tmp_path / 'supervisor.db')
    first = store.append_event(
        event_type='lifecycle', action='workspace.launch', outcome='requested',
        target=WS_ID, policy_version=1, rule_id='windows-wsl2',
        data={'desired_revision': 1},
    )
    second = store.append_event(
        event_type='lifecycle', action='workspace.launch', outcome='applied',
        target=WS_ID, policy_version=1, rule_id='windows-wsl2',
        data={'observed_state': 'running'},
    )
    assert first['sequence'] == 1
    assert first['prev_hash'] == GENESIS_HASH
    assert second['sequence'] == 2
    assert second['prev_hash'] == first['hash']
    assert compute_event_hash(first) == first['hash']
    assert store.count_pending() == 2

    pair = store.next_batch(WS_ID, key, key_id)
    assert pair is not None
    payload, events = pair
    assert payload['batch_id'] == 'sup-00000001-00000002'
    assert [event['sequence'] for event in payload['events']] == [1, 2]
    assert events == payload['events'] or [e['event_id'] for e in events] == [e['event_id'] for e in payload['events']]
    signature_payload = batch_signature_payload(
        WS_ID, payload['batch_id'], key_id, GENESIS_HASH, payload['events'],
    )
    assert verify_signature(public, signature_payload, payload['signature'])
    batch_hash = compute_batch_hash(
        WS_ID, payload['batch_id'], key_id, GENESIS_HASH, payload['events'],
    )
    # The batch is deterministic while unsubmitted.
    assert store.next_batch(WS_ID, key, key_id)[0] == payload

    store.mark_batch_submitted(events, {'batch_id': payload['batch_id'], 'hash': batch_hash})
    assert store.count_pending() == 0
    third = store.append_event(
        event_type='lifecycle', action='workspace.pause', outcome='applied',
        target=WS_ID, data={},
    )
    assert third['sequence'] == 3
    assert third['prev_hash'] == second['hash']
    payload3, events3 = store.next_batch(WS_ID, key, key_id)
    assert payload3['batch_id'] == 'sup-00000003-00000003'
    assert events3[0]['prev_hash'] == second['hash']
    assert verify_signature(
        public,
        batch_signature_payload(
            WS_ID, payload3['batch_id'], key_id, batch_hash, payload3['events'],
        ),
        payload3['signature'],
    )
    store.mark_batch_submitted(events3, {
        'batch_id': payload3['batch_id'], 'hash': sha256_hex('batch3'),
    })
    store.close()

    reopened = LocalAuditStore(tmp_path / 'supervisor.db')
    assert reopened.count_pending() == 0
    fourth = reopened.append_event(event_type='lifecycle', action='workspace.stop', outcome='applied')
    assert fourth['sequence'] == 4
    assert fourth['prev_hash'] == third['hash']
    reopened.close()


def test_audit_store_is_append_only_with_sqlite_triggers(tmp_path):
    store = LocalAuditStore(tmp_path / 'supervisor.db')
    event = store.append_event(event_type='lifecycle', action='workspace.launch', outcome='requested')
    with pytest.raises(sqlite3.IntegrityError):
        with store._conn:
            store._conn.execute('DELETE FROM audit_events WHERE sequence=?', (event['sequence'],))
    with pytest.raises(sqlite3.IntegrityError):
        with store._conn:
            store._conn.execute(
                'UPDATE audit_events SET action=? WHERE sequence=?', ('workspace.delete', event['sequence']),
            )
    with pytest.raises(sqlite3.IntegrityError):
        with store._conn:
            store._conn.execute(
                'UPDATE audit_events SET hash=? WHERE sequence=?', ('0' * 64, event['sequence']),
            )
    assert store.count_pending() == 1
    key = load_or_create_signing_key(tmp_path / 'ed25519.pem')
    payload, events = store.next_batch(WS_ID, key)
    batch_hash = compute_batch_hash(
        WS_ID, payload['batch_id'], payload['key_id'], GENESIS_HASH, payload['events'],
    )
    store.mark_batch_submitted(events, {'batch_id': payload['batch_id'], 'hash': batch_hash})
    # Submitted rows cannot be modified again.
    with pytest.raises(sqlite3.IntegrityError):
        with store._conn:
            store._conn.execute(
                'UPDATE audit_events SET submitted_at=NULL WHERE sequence=?', (event['sequence'],),
            )
    store.close()


def test_audit_store_rejects_bad_data_and_oversized_events(tmp_path):
    store = LocalAuditStore(tmp_path / 'supervisor.db')
    with pytest.raises(SupervisorError):
        store.append_event(event_type='x', action='y', data={'blob': 'a' * 40000})
    with pytest.raises(SupervisorError):
        store.append_event(event_type='x', action='y', data=['not', 'object'])
    with pytest.raises(SupervisorError):
        store.append_event(event_type='x', action='y', policy_version=0)
    with pytest.raises(SupervisorError):
        store.mark_batch_submitted([], {'hash': 'bad'})
    with pytest.raises(SupervisorError):
        store.mark_batch_submitted([], {'batch_id': 'x', 'hash': 'a' * 64})
    event = store.append_event(event_type='x', action='y')
    with pytest.raises(SupervisorError):
        store.mark_batch_submitted([event], {'batch_id': 'x', 'hash': 'bad'})
    store.close()


def test_audit_store_caches_bootstrap(tmp_path):
    store = LocalAuditStore(tmp_path / 'supervisor.db')
    assert store.get_cached_bootstrap() is None
    payload = {'desired_state': 'stopped', 'desired_revision': 3}
    store.cache_bootstrap(payload)
    assert store.get_cached_bootstrap() == payload
    store.close()
