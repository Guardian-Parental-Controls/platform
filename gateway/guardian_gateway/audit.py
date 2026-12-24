"""Durable append-only SQLite audit log.

The :class:`AuditLog` API intentionally exposes only ``append`` and read
helpers.  Database triggers also abort any UPDATE or DELETE on the audit table,
so the record is append-only even if another connection tries to modify it.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    event_type TEXT NOT NULL,
    action TEXT NOT NULL,
    block_reason TEXT,
    workspace_id TEXT NOT NULL,
    lane TEXT,
    host TEXT,
    port INTEGER,
    protocol TEXT,
    method TEXT,
    status INTEGER,
    bytes INTEGER NOT NULL DEFAULT 0,
    grant_id TEXT,
    policy_version INTEGER NOT NULL DEFAULT 1,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_events_type ON audit_events(event_type);
CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
"""


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    timestamp: float
    event_type: str
    action: str
    block_reason: Optional[str]
    workspace_id: str
    lane: Optional[str]
    host: Optional[str]
    port: Optional[int]
    protocol: Optional[str]
    method: Optional[str]
    status: Optional[int]
    bytes: int
    grant_id: Optional[str]
    policy_version: int
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "action": self.action,
            "block_reason": self.block_reason,
            "workspace_id": self.workspace_id,
            "lane": self.lane,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "method": self.method,
            "status": self.status,
            "bytes": self.bytes,
            "grant_id": self.grant_id,
            "policy_version": self.policy_version,
            "detail": self.detail,
        }


class AuditLog:
    """Thread-safe, append-only SQLite event log."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._path = str(path)
        self._lock = threading.Lock()
        if self._path != ":memory:":
            parent = Path(self._path).parent
            if str(parent) not in ("", "."):
                parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self._path,
            check_same_thread=False,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self._path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA busy_timeout=10000")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    @property
    def path(self) -> str:
        return self._path

    def append(
        self,
        *,
        timestamp: float,
        event_type: str,
        action: str,
        workspace_id: str,
        block_reason: Optional[str] = None,
        lane: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
        method: Optional[str] = None,
        status: Optional[int] = None,
        bytes: int = 0,
        grant_id: Optional[str] = None,
        policy_version: int = 1,
        detail: Optional[dict[str, Any]] = None,
    ) -> AuditEvent:
        detail_obj = dict(detail) if detail else {}
        try:
            detail_json = json.dumps(detail_obj, separators=(",", ":"), sort_keys=True)
        except (TypeError, ValueError):
            detail_obj = {"info": str(detail_obj)}
            detail_json = json.dumps(detail_obj, separators=(",", ":"), sort_keys=True)
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp, event_type, action, block_reason, workspace_id,
                    lane, host, port, protocol, method, status, bytes,
                    grant_id, policy_version, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    float(timestamp),
                    str(event_type),
                    str(action),
                    block_reason,
                    str(workspace_id),
                    lane,
                    host,
                    port,
                    protocol,
                    method,
                    status,
                    int(bytes),
                    grant_id,
                    int(policy_version),
                    detail_json,
                ),
            )
            self._conn.commit()
            seq = int(cursor.lastrowid)
        return AuditEvent(
            seq=seq,
            timestamp=float(timestamp),
            event_type=str(event_type),
            action=str(action),
            block_reason=block_reason,
            workspace_id=str(workspace_id),
            lane=lane,
            host=host,
            port=port,
            protocol=protocol,
            method=method,
            status=status,
            bytes=int(bytes),
            grant_id=grant_id,
            policy_version=int(policy_version),
            detail=detail_obj,
        )

    def tail(self, after_seq: int = 0, limit: int = 100) -> list[AuditEvent]:
        if after_seq < 0:
            raise ValueError("after_seq must be non-negative")
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM audit_events
                WHERE seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (int(after_seq), int(limit)),
            ).fetchall()
        events: list[AuditEvent] = []
        for row in rows:
            events.append(self._row_to_event(row))
        return events

    def latest_seq(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS latest FROM audit_events"
            ).fetchone()
        return int(row["latest"]) if row is not None else 0

    def count(self, event_type: Optional[str] = None) -> int:
        with self._lock:
            if event_type is None:
                row = self._conn.execute("SELECT COUNT(*) AS count FROM audit_events").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS count FROM audit_events WHERE event_type = ?",
                    (event_type,),
                ).fetchone()
        return int(row["count"]) if row is not None else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> AuditEvent:
        detail: dict[str, Any] = {}
        raw_detail = row["detail"]
        if raw_detail:
            try:
                loaded = json.loads(raw_detail)
                if isinstance(loaded, dict):
                    detail = loaded
            except (TypeError, ValueError):
                detail = {"raw": str(raw_detail)}
        return AuditEvent(
            seq=int(row["seq"]),
            timestamp=float(row["timestamp"]),
            event_type=str(row["event_type"]),
            action=str(row["action"]),
            block_reason=row["block_reason"],
            workspace_id=str(row["workspace_id"]),
            lane=row["lane"],
            host=row["host"],
            port=row["port"],
            protocol=row["protocol"],
            method=row["method"],
            status=row["status"],
            bytes=int(row["bytes"]),
            grant_id=row["grant_id"],
            policy_version=int(row["policy_version"]),
            detail=detail,
        )
