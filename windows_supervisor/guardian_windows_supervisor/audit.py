"""Durable local append-only audit queue compatible with the control plane."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path

from .errors import ConfigError, SupervisorError
from .security import (
    EVENT_ID_PATTERN,
    GENESIS_HASH,
    SHA256_PATTERN,
    canonical_json,
    generate_event_id,
    isoformat_z,
    key_id_for,
    sha256_hex,
    sign_payload,
    utc_now,
)

MAX_EVENTS_PER_BATCH = 500
MAX_EVENT_DATA_BYTES = 32768


def _event_timestamp(value):
    if isinstance(value, datetime):
        return isoformat_z(value)
    if not isinstance(value, str) or not value:
        raise SupervisorError('Audit event occurred_at is required.')
    return value


def event_hash_payload(event):
    return {
        'event_id': event['event_id'],
        'sequence': event['sequence'],
        'occurred_at': _event_timestamp(event['occurred_at']),
        'event_type': event['event_type'],
        'actor': event['actor'],
        'action': event['action'],
        'target': event.get('target'),
        'outcome': event['outcome'],
        'policy_version': event.get('policy_version'),
        'rule_id': event.get('rule_id'),
        'data': event.get('data') or {},
        'prev_hash': event['prev_hash'],
    }


def compute_event_hash(event):
    return sha256_hex(canonical_json(event_hash_payload(event)))


def _signed_event_entry(event):
    entry = event_hash_payload(event)
    entry['hash'] = event['hash']
    return entry


def batch_signature_payload(workspace_public_id, batch_id, key_id, prev_hash, events):
    payload = {
        'workspace_public_id': workspace_public_id,
        'batch_id': batch_id,
        'key_id': key_id,
        'prev_hash': prev_hash,
        'events': [_signed_event_entry(event) for event in events],
    }
    return canonical_json(payload).encode('utf-8')


def compute_batch_hash(workspace_public_id, batch_id, key_id, prev_hash, events):
    payload = {
        'workspace_public_id': workspace_public_id,
        'batch_id': batch_id,
        'key_id': key_id,
        'prev_hash': prev_hash,
        'events': [
            {
                'event_id': event['event_id'],
                'sequence': event['sequence'],
                'hash': event['hash'],
            }
            for event in events
        ],
    }
    return sha256_hex(canonical_json(payload))


def _bounded_text(value, name, maximum, *, required=True):
    if value is None:
        if required:
            raise SupervisorError(f'Audit event {name} is required.')
        return None
    if not isinstance(value, str):
        raise SupervisorError(f'Audit event {name} must be text.')
    value = value.strip()
    if required and not value:
        raise SupervisorError(f'Audit event {name} is required.')
    if len(value) > maximum:
        raise SupervisorError(f'Audit event {name} is too long.')
    return value or None


class LocalAuditStore:
    """SQLite-backed append-only local audit queue and cached bootstrap."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise ConfigError('Audit store must not be a symlink.')
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute('PRAGMA trusted_schema=OFF')
        except sqlite3.DatabaseError:
            pass
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self._conn.execute('PRAGMA journal_mode=WAL')
        self._conn.execute('PRAGMA synchronous=FULL')
        self._conn.executescript(
            '''
            CREATE TABLE IF NOT EXISTS audit_events (
                sequence INTEGER PRIMARY KEY,
                event_id TEXT NOT NULL UNIQUE,
                occurred_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                outcome TEXT NOT NULL,
                policy_version INTEGER,
                rule_id TEXT,
                data_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL,
                batch_id TEXT,
                submitted_at TEXT
            );
            CREATE INDEX IF NOT EXISTS ix_audit_events_unsubmitted
                ON audit_events (submitted_at, sequence);
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit events are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS audit_events_append_only
            BEFORE UPDATE ON audit_events
            WHEN OLD.sequence IS NOT NEW.sequence
              OR OLD.event_id IS NOT NEW.event_id
              OR OLD.occurred_at IS NOT NEW.occurred_at
              OR OLD.event_type IS NOT NEW.event_type
              OR OLD.actor IS NOT NEW.actor
              OR OLD.action IS NOT NEW.action
              OR OLD.target IS NOT NEW.target
              OR OLD.outcome IS NOT NEW.outcome
              OR OLD.policy_version IS NOT NEW.policy_version
              OR OLD.rule_id IS NOT NEW.rule_id
              OR OLD.data_json IS NOT NEW.data_json
              OR OLD.prev_hash IS NOT NEW.prev_hash
              OR OLD.hash IS NOT NEW.hash
              OR OLD.submitted_at IS NOT NULL
            BEGIN
                SELECT RAISE(ABORT, 'audit events are append-only');
            END;
            '''
        )
        self._conn.commit()
        if self.get_meta('last_batch_hash') is None:
            self.set_meta('last_batch_hash', GENESIS_HASH)

    def close(self):
        self._conn.close()

    def get_meta(self, key):
        row = self._conn.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return row['value'] if row else None

    def set_meta(self, key, value):
        with self._conn:
            self._conn.execute(
                'INSERT INTO meta (key, value) VALUES (?, ?) '
                'ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                (key, str(value)),
            )

    def cache_bootstrap(self, payload):
        self.set_meta('cached_bootstrap', json.dumps(payload, sort_keys=True, ensure_ascii=False))

    def get_cached_bootstrap(self):
        raw = self.get_meta('cached_bootstrap')
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def _row_to_event(self, row):
        return {
            'event_id': row['event_id'],
            'sequence': row['sequence'],
            'occurred_at': row['occurred_at'],
            'event_type': row['event_type'],
            'actor': row['actor'],
            'action': row['action'],
            'target': row['target'],
            'outcome': row['outcome'],
            'policy_version': row['policy_version'],
            'rule_id': row['rule_id'],
            'data': json.loads(row['data_json']),
            'prev_hash': row['prev_hash'],
            'hash': row['hash'],
        }

    def append_event(self, *, event_type, action, actor='supervisor', outcome='recorded',
                     target=None, rule_id=None, data=None, policy_version=None, occurred_at=None):
        event_type = _bounded_text(event_type, 'event_type', 48)
        action = _bounded_text(action, 'action', 80)
        actor = _bounded_text(actor, 'actor', 40)
        outcome = _bounded_text(outcome, 'outcome', 40)
        target = _bounded_text(target, 'target', 255, required=False)
        rule_id = _bounded_text(rule_id, 'rule_id', 80, required=False)
        if policy_version is not None and (
            isinstance(policy_version, bool) or not isinstance(policy_version, int) or policy_version < 1
        ):
            raise SupervisorError('Audit policy_version must be a positive whole number or null.')
        payload = {} if data is None else data
        if not isinstance(payload, dict):
            raise SupervisorError('Audit event data must be an object.')
        try:
            data_json = canonical_json(payload)
        except (TypeError, ValueError) as exc:
            raise SupervisorError('Audit event data must be JSON serializable.') from exc
        if len(data_json.encode('utf-8')) > MAX_EVENT_DATA_BYTES:
            raise SupervisorError('Audit event data is too large.')
        timestamp = isoformat_z(occurred_at or utc_now())
        with self._conn:
            last = self._conn.execute(
                'SELECT sequence, hash FROM audit_events ORDER BY sequence DESC LIMIT 1'
            ).fetchone()
            sequence = (last['sequence'] if last else 0) + 1
            prev_hash = last['hash'] if last else GENESIS_HASH
            event = {
                'event_id': generate_event_id(),
                'sequence': sequence,
                'occurred_at': timestamp,
                'event_type': event_type,
                'actor': actor,
                'action': action,
                'target': target,
                'outcome': outcome,
                'policy_version': policy_version,
                'rule_id': rule_id,
                'data': payload,
                'prev_hash': prev_hash,
            }
            event['hash'] = compute_event_hash(event)
            self._conn.execute(
                'INSERT INTO audit_events (sequence, event_id, occurred_at, event_type, actor, '
                'action, target, outcome, policy_version, rule_id, data_json, prev_hash, hash) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (
                    sequence, event['event_id'], timestamp, event_type, actor, action, target,
                    outcome, policy_version, rule_id, data_json, prev_hash, event['hash'],
                ),
            )
        return event

    def count_pending(self):
        row = self._conn.execute(
            'SELECT COUNT(*) AS count FROM audit_events WHERE submitted_at IS NULL'
        ).fetchone()
        return int(row['count'])

    def pending_events(self, limit=MAX_EVENTS_PER_BATCH):
        rows = self._conn.execute(
            'SELECT * FROM audit_events WHERE submitted_at IS NULL ORDER BY sequence LIMIT ?',
            (limit,),
        ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def next_batch(self, workspace_public_id, private_key, key_id=None, limit=MAX_EVENTS_PER_BATCH):
        events = self.pending_events(limit=limit)
        if not events:
            return None
        key_id = key_id or key_id_for(private_key)
        start_sequence = events[0]['sequence']
        end_sequence = events[-1]['sequence']
        batch_id = f'sup-{start_sequence:08d}-{end_sequence:08d}'
        prev_hash = self.get_meta('last_batch_hash') or GENESIS_HASH
        signed_payload = batch_signature_payload(
            workspace_public_id, batch_id, key_id, prev_hash, events,
        )
        signature = sign_payload(private_key, signed_payload)
        return {
            'batch_id': batch_id,
            'key_id': key_id,
            'events': [dict(event) for event in events],
            'signature': signature,
        }, events

    def mark_batch_submitted(self, events, server_batch):
        if not isinstance(server_batch, dict):
            raise SupervisorError('Control plane did not return batch metadata.')
        batch_hash = server_batch.get('hash')
        batch_id = server_batch.get('batch_id')
        if not isinstance(batch_hash, str) or not SHA256_PATTERN.match(batch_hash) or not isinstance(batch_id, str):
            raise SupervisorError('Control plane returned an invalid batch hash.')
        sequences = [event['sequence'] for event in events]
        if not sequences:
            raise SupervisorError('Cannot mark an empty audit batch as submitted.')
        now = isoformat_z(utc_now())
        with self._conn:
            for sequence in sequences:
                self._conn.execute(
                    'UPDATE audit_events SET submitted_at=?, batch_id=? '
                    'WHERE sequence=? AND submitted_at IS NULL',
                    (now, batch_id, sequence),
                )
            self._conn.execute(
                'INSERT INTO meta (key, value) VALUES (?, ?) '
                'ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                ('last_batch_hash', batch_hash),
            )
            self._conn.execute(
                'INSERT INTO meta (key, value) VALUES (?, ?) '
                'ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                ('last_sent_sequence', str(sequences[-1])),
            )


def validate_event_id(event_id):
    return isinstance(event_id, str) and bool(EVENT_ID_PATTERN.match(event_id))
