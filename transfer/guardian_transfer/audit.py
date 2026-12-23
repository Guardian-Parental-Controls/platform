"""Append-only local transfer audit trail (SQLite)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .errors import TransferConfigError


def _now_iso():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


class TransferAuditStore:
    """Records import/export decisions locally; rows are never updated or deleted."""

    def __init__(self, db_path):
        self.path = Path(db_path)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.is_symlink():
                raise TransferConfigError('Transfer audit database must not be a symlink.')
            self._connection = sqlite3.connect(str(self.path), timeout=5)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute('PRAGMA journal_mode=WAL')
            self._connection.execute('PRAGMA synchronous=FULL')
            self._connection.execute(
                'CREATE TABLE IF NOT EXISTS transfer_events ('
                'sequence INTEGER PRIMARY KEY AUTOINCREMENT, '
                'event_id TEXT NOT NULL UNIQUE, '
                'job_id TEXT NOT NULL, '
                'kind TEXT NOT NULL, '
                'outcome TEXT NOT NULL, '
                'detail_json TEXT NOT NULL, '
                'created_at TEXT NOT NULL)'
            )
            self._connection.execute(
                'CREATE TABLE IF NOT EXISTS transfer_jobs ('
                'job_id TEXT PRIMARY KEY, '
                'request_id TEXT NOT NULL UNIQUE, '
                'kind TEXT NOT NULL, '
                'status TEXT NOT NULL, '
                'manifest_digest TEXT NOT NULL, '
                'destination TEXT, '
                'review_id TEXT, '
                'detail_json TEXT NOT NULL, '
                'created_at TEXT NOT NULL, '
                'updated_at TEXT NOT NULL)'
            )
            self._connection.commit()
        except sqlite3.Error as exc:
            raise TransferConfigError(f'Cannot open transfer audit store: {exc}.') from exc

    def append(self, *, event_id, job_id, kind, outcome, detail=None):
        payload = json.dumps(detail or {}, sort_keys=True, separators=(',', ':'))
        try:
            cursor = self._connection.execute(
                'INSERT INTO transfer_events (event_id, job_id, kind, outcome, detail_json, created_at) '
                'VALUES (?, ?, ?, ?, ?, ?)',
                (event_id, job_id, kind, outcome, payload, _now_iso()),
            )
            self._connection.commit()
            return cursor.lastrowid
        except sqlite3.IntegrityError:
            return None

    def create_job(self, *, job_id, request_id, kind, status, manifest_digest, destination=None, detail=None):
        now = _now_iso()
        self._connection.execute(
            'INSERT INTO transfer_jobs (job_id, request_id, kind, status, manifest_digest, destination, '
            'review_id, detail_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)',
            (job_id, request_id, kind, status, manifest_digest, destination,
             json.dumps(detail or {}, sort_keys=True, separators=(',', ':')), now, now),
        )
        self._connection.commit()
        return self.get_job(job_id)

    def update_job(self, job_id, *, status=None, destination=None, review_id=None, detail=None):
        current = self.get_job(job_id)
        if current is None:
            return None
        merged = dict(current['detail'])
        if detail:
            merged.update(detail)
        self._connection.execute(
            'UPDATE transfer_jobs SET status = ?, destination = ?, review_id = ?, detail_json = ?, updated_at = ? '
            'WHERE job_id = ?',
            (
                status if status is not None else current['status'],
                destination if destination is not None else current['destination'],
                str(review_id) if review_id is not None else current['review_id'],
                json.dumps(merged, sort_keys=True, separators=(',', ':')),
                _now_iso(),
                job_id,
            ),
        )
        self._connection.commit()
        return self.get_job(job_id)

    def get_job(self, job_id):
        row = self._connection.execute('SELECT * FROM transfer_jobs WHERE job_id = ?', (job_id,)).fetchone()
        return self._row_to_job(row) if row else None

    def get_job_by_request(self, request_id):
        row = self._connection.execute('SELECT * FROM transfer_jobs WHERE request_id = ?', (request_id,)).fetchone()
        return self._row_to_job(row) if row else None

    @staticmethod
    def _row_to_job(row):
        return {
            'job_id': row['job_id'],
            'request_id': row['request_id'],
            'kind': row['kind'],
            'status': row['status'],
            'manifest_digest': row['manifest_digest'],
            'destination': row['destination'],
            'review_id': row['review_id'],
            'detail': json.loads(row['detail_json']),
            'created_at': row['created_at'],
            'updated_at': row['updated_at'],
        }

    def list_events(self, limit=100):
        limit = max(1, min(int(limit), 500))
        rows = self._connection.execute(
            'SELECT * FROM transfer_events ORDER BY sequence DESC LIMIT ?', (limit,),
        ).fetchall()
        return [
            {
                'sequence': row['sequence'],
                'event_id': row['event_id'],
                'job_id': row['job_id'],
                'kind': row['kind'],
                'outcome': row['outcome'],
                'detail': json.loads(row['detail_json']),
                'created_at': row['created_at'],
            }
            for row in rows
        ]

    def close(self):
        self._connection.close()
