"""SQLite persistence for package decisions, workspace inventory, append-only
package events and content-cache metadata."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .util import canonical_json, generate_id, now_iso, sha256_hex

GENESIS_HASH = "0" * 64
RUNNABLE_VERDICTS = ("allowed", "allowed_with_warning", "unscanned")
INVENTORY_STATUS = {
    "allowed": "checked",
    "allowed_with_warning": "vulnerable",
    "unscanned": "unscanned",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id TEXT NOT NULL,
    request_id TEXT,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    source TEXT,
    source_verified INTEGER NOT NULL DEFAULT 0,
    artifact_digest TEXT,
    filename TEXT,
    upstream_identity TEXT,
    scan_status TEXT NOT NULL,
    cached INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    explanation TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    remediation_json TEXT,
    policy_version INTEGER,
    advisory_version TEXT,
    is_rescan INTEGER NOT NULL DEFAULT 0,
    provenance_json TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_workspace ON decisions(workspace_id, created_at);
CREATE INDEX IF NOT EXISTS idx_decisions_name ON decisions(ecosystem, name, version);
CREATE TABLE IF NOT EXISTS inventory (
    workspace_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    artifact_digest TEXT,
    status TEXT NOT NULL,
    advisory_ids_json TEXT NOT NULL DEFAULT '[]',
    malicious_ids_json TEXT NOT NULL DEFAULT '[]',
    last_decision_id INTEGER,
    provenance_json TEXT,
    installed_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, ecosystem, name)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    workspace_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    occurred_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL,
    rule_id TEXT,
    policy_version INTEGER,
    data_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    UNIQUE (workspace_id, sequence)
);
CREATE TRIGGER IF NOT EXISTS events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'package events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'package events are append-only');
END;
CREATE TABLE IF NOT EXISTS cache_objects (
    digest TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    last_accessed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cache_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    digest TEXT NOT NULL,
    upstream_identity TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    advisory_version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    explanation TEXT NOT NULL,
    scan_status TEXT NOT NULL,
    source_verified INTEGER NOT NULL,
    findings_json TEXT NOT NULL,
    remediation_json TEXT,
    created_at TEXT NOT NULL,
    last_accessed_at TEXT NOT NULL,
    UNIQUE (digest, upstream_identity, policy_version, advisory_version)
);
CREATE INDEX IF NOT EXISTS idx_cache_entries_digest ON cache_entries(digest);
CREATE TABLE IF NOT EXISTS cache_hashes (
    algorithm TEXT NOT NULL,
    value TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (algorithm, value, digest)
);
CREATE INDEX IF NOT EXISTS idx_cache_hashes_digest ON cache_hashes(digest);
"""


def _json_loads(value, default=None):
    if value is None:
        return default
    try:
        return json.loads(value)
    except ValueError:
        return default


class Storage:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._migrate_columns()
            self._conn.commit()

    def _migrate_columns(self) -> None:
        """Add columns introduced after the initial schema to legacy DBs."""

        migrations = {
            "decisions": ("provenance_json",),
            "inventory": ("provenance_json",),
        }
        for table, columns in migrations.items():
            existing = {
                row[1]
                for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            for column in columns:
                if column not in existing:
                    self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _execute(self, sql, params=()):
        with self._lock:
            cursor = self._conn.execute(sql, params)
            self._conn.commit()
            return cursor

    # -- metadata ---------------------------------------------------------
    def get_metadata(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
            return row["value"] if row else None

    def set_metadata(self, key: str, value: str) -> None:
        self._execute(
            "INSERT INTO metadata(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    # -- decisions --------------------------------------------------------
    def record_decision(self, record: dict) -> int:
        findings = record.get("findings")
        remediation = record.get("remediation")
        now = record.get("created_at") or now_iso()
        provenance = record.get("provenance")
        cursor = self._execute(
            """
            INSERT INTO decisions(
                workspace_id, request_id, ecosystem, name, version, source, source_verified,
                artifact_digest, filename, upstream_identity, scan_status, cached, verdict,
                reason_code, explanation, findings_json, remediation_json, policy_version,
                advisory_version, is_rescan, provenance_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["workspace_id"],
                record.get("request_id"),
                record["ecosystem"],
                record["name"],
                record["version"],
                record.get("source"),
                1 if record.get("source_verified") else 0,
                record.get("artifact_digest"),
                record.get("filename"),
                record.get("upstream_identity"),
                record["scan_status"],
                1 if record.get("cached") else 0,
                record["verdict"],
                record["reason_code"],
                record["explanation"],
                canonical_json(findings or {}),
                json.dumps(remediation, ensure_ascii=False, sort_keys=True) if remediation is not None else None,
                record.get("policy_version"),
                record.get("advisory_version"),
                1 if record.get("is_rescan") else 0,
                canonical_json(provenance) if isinstance(provenance, dict) and provenance else None,
                now,
            ),
        )
        return int(cursor.lastrowid)

    def list_decisions(self, workspace_id: str | None = None, limit: int = 200) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        with self._lock:
            if workspace_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM decisions ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM decisions WHERE workspace_id=? ORDER BY id DESC LIMIT ?",
                    (workspace_id, limit),
                ).fetchall()
        return [self._serialize_decision(row) for row in reversed(rows)]

    def list_decisions_after(self, workspace_id: str, after_id: int = 0, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM decisions WHERE workspace_id=? AND id>? ORDER BY id ASC LIMIT ?",
                (workspace_id, int(after_id), limit),
            ).fetchall()
        return [self._serialize_decision(row) for row in rows]

    @staticmethod
    def _serialize_decision(row) -> dict:
        data = dict(row)
        data["source_verified"] = bool(data.get("source_verified"))
        data["cached"] = bool(data.get("cached"))
        data["is_rescan"] = bool(data.get("is_rescan"))
        data["findings"] = _json_loads(data.pop("findings_json", None), {})
        data["remediation"] = _json_loads(data.pop("remediation_json", None), None)
        data["provenance"] = _json_loads(data.pop("provenance_json", None), {}) or {}
        return data

    # -- inventory --------------------------------------------------------
    def get_inventory_item(self, workspace_id: str, ecosystem: str, name: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM inventory WHERE workspace_id=? AND ecosystem=? AND name=?",
                (workspace_id, ecosystem, name),
            ).fetchone()
        return self._serialize_inventory(row) if row else None

    def list_inventory(self, workspace_id: str | None = None) -> list[dict]:
        with self._lock:
            if workspace_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM inventory ORDER BY workspace_id, name"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM inventory WHERE workspace_id=? ORDER BY name", (workspace_id,)
                ).fetchall()
        return [self._serialize_inventory(row) for row in rows]

    @staticmethod
    def _serialize_inventory(row) -> dict:
        data = dict(row)
        data["advisory_ids"] = _json_loads(data.pop("advisory_ids_json", "[]"), [])
        data["malicious_ids"] = _json_loads(data.pop("malicious_ids_json", "[]"), [])
        data["provenance"] = _json_loads(data.pop("provenance_json", None), {}) or {}
        return data

    def upsert_inventory(
        self,
        *,
        workspace_id: str,
        ecosystem: str,
        name: str,
        version: str,
        artifact_digest: str | None,
        status: str,
        advisory_ids: list[str],
        malicious_ids: list[str],
        last_decision_id: int,
        provenance: dict | None = None,
    ) -> dict:
        now = now_iso()
        provenance_json = (
            canonical_json(provenance) if isinstance(provenance, dict) and provenance else None
        )
        self._execute(
            """
            INSERT INTO inventory(
                workspace_id, ecosystem, name, version, artifact_digest, status,
                advisory_ids_json, malicious_ids_json, last_decision_id, provenance_json,
                installed_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(workspace_id, ecosystem, name) DO UPDATE SET
                version=excluded.version,
                artifact_digest=excluded.artifact_digest,
                status=excluded.status,
                advisory_ids_json=excluded.advisory_ids_json,
                malicious_ids_json=excluded.malicious_ids_json,
                last_decision_id=excluded.last_decision_id,
                provenance_json=COALESCE(excluded.provenance_json, inventory.provenance_json),
                updated_at=excluded.updated_at
            """,
            (
                workspace_id,
                ecosystem,
                name,
                version,
                artifact_digest,
                status,
                canonical_json(sorted(set(advisory_ids))),
                canonical_json(sorted(set(malicious_ids))),
                last_decision_id,
                provenance_json,
                now,
                now,
            ),
        )
        return self.get_inventory_item(workspace_id, ecosystem, name) or {}

    def mark_inventory_malicious(
        self,
        *,
        workspace_id: str,
        ecosystem: str,
        name: str,
        decision_id: int,
        malicious_ids: list[str],
        provenance: dict | None = None,
    ) -> dict | None:
        existing = self.get_inventory_item(workspace_id, ecosystem, name)
        if existing is None:
            return None
        now = now_iso()
        provenance_json = (
            canonical_json(provenance) if isinstance(provenance, dict) and provenance else None
        )
        self._execute(
            """
            UPDATE inventory SET status='malicious', malicious_ids_json=?, last_decision_id=?,
                provenance_json=COALESCE(?, provenance_json), updated_at=?
            WHERE workspace_id=? AND ecosystem=? AND name=?
            """,
            (
                canonical_json(sorted(set(malicious_ids))),
                decision_id,
                provenance_json,
                now,
                workspace_id,
                ecosystem,
                name,
            ),
        )
        return self.get_inventory_item(workspace_id, ecosystem, name)

    # -- append-only events ----------------------------------------------
    def append_event(
        self,
        workspace_id: str,
        *,
        event_type: str = "package",
        actor: str = "workspace-package-gate",
        action: str,
        target: str | None,
        outcome: str,
        rule_id: str | None,
        policy_version: int | None,
        data: dict | None = None,
        occurred_at: str | None = None,
    ) -> dict:
        with self._lock:
            now = occurred_at or now_iso()
            data = data or {}
            row = self._conn.execute(
                "SELECT sequence, hash FROM events WHERE workspace_id=? ORDER BY sequence DESC LIMIT 1",
                (workspace_id,),
            ).fetchone()
            sequence = (int(row["sequence"]) + 1) if row else 1
            prev_hash = row["hash"] if row else GENESIS_HASH
            event_id = generate_id("gw")
            payload = {
                "event_id": event_id,
                "sequence": sequence,
                "occurred_at": now,
                "event_type": event_type,
                "actor": actor,
                "action": action,
                "target": target,
                "outcome": outcome,
                "policy_version": policy_version,
                "rule_id": rule_id,
                "data": data,
                "prev_hash": prev_hash,
            }
            event_hash = sha256_hex(canonical_json(payload))
            self._conn.execute(
                """
                INSERT INTO events(
                    event_id, workspace_id, sequence, occurred_at, event_type, actor, action,
                    target, outcome, rule_id, policy_version, data_json, prev_hash, hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    workspace_id,
                    sequence,
                    now,
                    event_type,
                    actor,
                    action,
                    target,
                    outcome,
                    rule_id,
                    policy_version,
                    canonical_json(data),
                    prev_hash,
                    event_hash,
                ),
            )
            self._conn.commit()
            return {
                "event_id": event_id,
                "workspace_id": workspace_id,
                "sequence": sequence,
                "occurred_at": now,
                "event_type": event_type,
                "actor": actor,
                "action": action,
                "target": target,
                "outcome": outcome,
                "rule_id": rule_id,
                "policy_version": policy_version,
                "data": data,
                "prev_hash": prev_hash,
                "hash": event_hash,
            }

    def list_events(self, workspace_id: str, limit: int = 200) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE workspace_id=? ORDER BY sequence ASC LIMIT ?",
                (workspace_id, limit),
            ).fetchall()
        events = []
        for row in rows:
            data = dict(row)
            data["data"] = _json_loads(data.pop("data_json", None), {})
            events.append(data)
        return events

    # -- cache metadata ---------------------------------------------------
    def upsert_cache_object(self, digest: str, size: int) -> None:
        now = now_iso()
        self._execute(
            """
            INSERT INTO cache_objects(digest, size, created_at, last_accessed_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(digest) DO UPDATE SET size=excluded.size, last_accessed_at=excluded.last_accessed_at
            """,
            (digest, int(size), now, now),
        )

    def touch_cache_object(self, digest: str) -> None:
        self._execute(
            "UPDATE cache_objects SET last_accessed_at=? WHERE digest=?",
            (now_iso(), digest),
        )

    def add_cache_hash(self, algorithm: str, value: str, digest: str) -> None:
        self._execute(
            "INSERT OR IGNORE INTO cache_hashes(algorithm, value, digest) VALUES (?, ?, ?)",
            (algorithm, value, digest),
        )

    def find_digests_by_hash(self, algorithm: str, value: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT digest FROM cache_hashes WHERE algorithm=? AND value=?",
                (algorithm.lower(), value.lower()),
            ).fetchall()
        return [row["digest"] for row in rows]

    def get_cache_object(self, digest: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM cache_objects WHERE digest=?", (digest,)).fetchone()
        return dict(row) if row else None

    def list_cache_objects(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM cache_objects ORDER BY last_accessed_at ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def total_cache_bytes(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(SUM(size), 0) AS total FROM cache_objects").fetchone()
        return int(row["total"])

    def upsert_cache_entry(
        self,
        *,
        digest: str,
        upstream_identity: str,
        policy_version: int,
        advisory_version: str,
        ecosystem: str,
        name: str,
        version: str,
        filename: str,
        verdict: str,
        reason_code: str,
        explanation: str,
        scan_status: str,
        source_verified: bool,
        findings: dict,
        remediation: dict | None,
    ) -> None:
        now = now_iso()
        self._execute(
            """
            INSERT INTO cache_entries(
                digest, upstream_identity, policy_version, advisory_version, ecosystem, name,
                version, filename, verdict, reason_code, explanation, scan_status, source_verified,
                findings_json, remediation_json, created_at, last_accessed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(digest, upstream_identity, policy_version, advisory_version) DO UPDATE SET
                ecosystem=excluded.ecosystem,
                name=excluded.name,
                version=excluded.version,
                filename=excluded.filename,
                verdict=excluded.verdict,
                reason_code=excluded.reason_code,
                explanation=excluded.explanation,
                scan_status=excluded.scan_status,
                source_verified=excluded.source_verified,
                findings_json=excluded.findings_json,
                remediation_json=excluded.remediation_json,
                last_accessed_at=excluded.last_accessed_at
            """,
            (
                digest,
                upstream_identity,
                int(policy_version),
                advisory_version,
                ecosystem,
                name,
                version,
                filename,
                verdict,
                reason_code,
                explanation,
                scan_status,
                1 if source_verified else 0,
                canonical_json(findings or {}),
                json.dumps(remediation, ensure_ascii=False, sort_keys=True) if remediation is not None else None,
                now,
                now,
            ),
        )

    def get_cache_entry(
        self,
        digest: str,
        upstream_identity: str,
        policy_version: int,
        advisory_version: str,
    ) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM cache_entries
                WHERE digest=? AND upstream_identity=? AND policy_version=? AND advisory_version=?
                """,
                (digest, upstream_identity, int(policy_version), advisory_version),
            ).fetchone()
        return self._serialize_cache_entry(row) if row else None

    def get_prior_cached_accepted(
        self,
        digest: str,
        upstream_identity: str,
        *,
        allow_unscanned: bool,
        source_verified: bool | None = None,
    ) -> dict | None:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM cache_entries
                WHERE digest=? AND upstream_identity=? AND verdict IN ('allowed','allowed_with_warning','unscanned')
                ORDER BY last_accessed_at DESC, id DESC LIMIT 5
                """,
                (digest, upstream_identity),
            ).fetchall()
        for row in rows:
            entry = self._serialize_cache_entry(row)
            if source_verified is not None and bool(entry["source_verified"]) != bool(source_verified):
                continue
            if entry["verdict"] == "unscanned" and not allow_unscanned:
                continue
            return entry
        return None

    def list_cache_entries_for_digest(self, digest: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM cache_entries WHERE digest=? ORDER BY id ASC", (digest,)
            ).fetchall()
        return [self._serialize_cache_entry(row) for row in rows]

    def list_cache_entries(self, limit: int = 200) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM cache_entries ORDER BY last_accessed_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._serialize_cache_entry(row) for row in rows]

    @staticmethod
    def _serialize_cache_entry(row) -> dict:
        data = dict(row)
        data["source_verified"] = bool(data.get("source_verified"))
        data["findings"] = _json_loads(data.pop("findings_json", None), {})
        data["remediation"] = _json_loads(data.pop("remediation_json", None), None)
        return data

    def delete_cache_entry(self, entry_id: int) -> None:
        self._execute("DELETE FROM cache_entries WHERE id=?", (int(entry_id),))

    def delete_cache_object_rows(self, digest: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM cache_entries WHERE digest=?", (digest,))
            self._conn.execute("DELETE FROM cache_hashes WHERE digest=?", (digest,))
            self._conn.execute("DELETE FROM cache_objects WHERE digest=?", (digest,))
            self._conn.commit()

    def replace_cache_verdict(
        self,
        digest: str,
        *,
        policy_version: int,
        advisory_version: str,
        verdict: str,
        reason_code: str,
        explanation: str,
        scan_status: str,
        findings: dict,
        remediation: dict | None,
    ) -> None:
        """Update all cache entries for a digested object after a rescan."""

        existing = self.list_cache_entries_for_digest(digest)
        if not existing:
            return
        now = now_iso()
        with self._lock:
            self._conn.execute("DELETE FROM cache_entries WHERE digest=?", (digest,))
            for old in existing:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO cache_entries(
                        digest, upstream_identity, policy_version, advisory_version, ecosystem,
                        name, version, filename, verdict, reason_code, explanation, scan_status,
                        source_verified, findings_json, remediation_json, created_at, last_accessed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        digest,
                        old["upstream_identity"],
                        int(policy_version),
                        advisory_version,
                        old["ecosystem"],
                        old["name"],
                        old["version"],
                        old["filename"],
                        verdict,
                        reason_code,
                        explanation,
                        scan_status,
                        1 if old.get("source_verified") else 0,
                        canonical_json(findings or {}),
                        json.dumps(remediation, ensure_ascii=False, sort_keys=True)
                        if remediation is not None
                        else None,
                        now,
                        now,
                    ),
                )
            self._conn.commit()
