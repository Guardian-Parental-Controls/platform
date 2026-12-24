"""SQLite metadata / append-only audit store and cache directory layout."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import WorkspaceToken
from .util import ensure_data_root, ensure_private_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    outcome TEXT NOT NULL,
    workspace TEXT,
    repository TEXT,
    reference TEXT,
    digest TEXT,
    reason TEXT,
    data TEXT NOT NULL DEFAULT '{}'
);
CREATE TRIGGER IF NOT EXISTS events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;

CREATE TABLE IF NOT EXISTS clients (
    workspace TEXT NOT NULL,
    token_hash TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
    digest TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS manifests (
    digest TEXT PRIMARY KEY,
    media_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    schema_version INTEGER NOT NULL,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS manifest_repositories (
    repository TEXT NOT NULL,
    digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (repository, digest)
);

CREATE TABLE IF NOT EXISTS manifest_tags (
    repository TEXT NOT NULL,
    tag TEXT NOT NULL,
    digest TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repository, tag)
);

CREATE TABLE IF NOT EXISTS provenance_links (
    manifest_digest TEXT NOT NULL,
    repository TEXT NOT NULL,
    provenance_digest TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (manifest_digest, repository)
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Storage:
    """Durable metadata and audit storage rooted at ``data_dir``."""

    def __init__(self, data_dir: Path):
        self.data_dir = ensure_data_root(Path(data_dir))
        self.db_path = self.data_dir / "mirror.sqlite3"
        for rel in (
            ("blobs", "sha256"),
            ("manifests", "sha256"),
            ("provenance", "sha256"),
            ("quarantine",),
        ):
            current = self.data_dir
            for part in rel:
                current = ensure_private_dir(current / part)
        with self._connect() as conn:
            conn.executescript(SCHEMA)
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 15000")
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
        finally:
            conn.close()

    def sync_clients(self, tokens: tuple[WorkspaceToken, ...]) -> None:
        now = _now()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM clients")
                for token in tokens:
                    conn.execute(
                        "INSERT INTO clients(workspace, token_hash, created_at) VALUES (?, ?, ?)",
                        (token.workspace, token.token_hash, now),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def lookup_client(self, token_hash: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT workspace FROM clients WHERE token_hash = ?", (token_hash,)
            ).fetchone()
            return row["workspace"] if row else None

    def record_event(
        self,
        kind: str,
        outcome: str,
        *,
        workspace: str | None = None,
        repository: str | None = None,
        reference: str | None = None,
        digest: str | None = None,
        reason: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> int:
        payload = json.dumps(data or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self._connect() as conn:
            cursor = conn.execute(
                """INSERT INTO events(ts, kind, outcome, workspace, repository, reference, digest, reason, data)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (_now(), kind, outcome, workspace, repository, reference, digest, reason, payload),
            )
            return int(cursor.lastrowid)

    def list_events(self, *, after: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE id > ? ORDER BY id ASC LIMIT ?",
                (after, limit),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["data"] = json.loads(item["data"])
            except ValueError:
                item["data"] = {}
            result.append(item)
        return result

    def event_count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def put_blob(self, digest: str, size: int) -> None:
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO blobs(digest, size, verified_at) VALUES (?, ?, ?)
                   ON CONFLICT(digest) DO UPDATE SET size = excluded.size, verified_at = excluded.verified_at""",
                (digest, size, _now()),
            )

    def get_blob(self, digest: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM blobs WHERE digest = ?", (digest,)).fetchone()
            return dict(row) if row else None

    def delete_blob(self, digest: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM blobs WHERE digest = ?", (digest,))

    def put_manifest(
        self,
        digest: str,
        media_type: str,
        size: int,
        schema_version: int,
        repository: str,
    ) -> None:
        now = _now()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """INSERT INTO manifests(digest, media_type, size, schema_version, verified_at)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(digest) DO UPDATE SET
                           media_type = excluded.media_type,
                           size = excluded.size,
                           schema_version = excluded.schema_version,
                           verified_at = excluded.verified_at""",
                    (digest, media_type, size, schema_version, now),
                )
                conn.execute(
                    """INSERT OR IGNORE INTO manifest_repositories(repository, digest, created_at)
                       VALUES (?, ?, ?)""",
                    (repository, digest, now),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_manifest(self, digest: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM manifests WHERE digest = ?", (digest,)).fetchone()
            return dict(row) if row else None

    def put_tag(self, repository: str, tag: str, digest: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO manifest_tags(repository, tag, digest, updated_at) VALUES (?, ?, ?, ?)
                   ON CONFLICT(repository, tag) DO UPDATE SET digest = excluded.digest, updated_at = excluded.updated_at""",
                (repository, tag, digest, _now()),
            )

    def get_tag(self, repository: str, tag: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT digest FROM manifest_tags WHERE repository = ? AND tag = ?",
                (repository, tag),
            ).fetchone()
            return row["digest"] if row else None

    def put_provenance_link(
        self,
        manifest_digest: str,
        repository: str,
        provenance_digest: str,
        key_id: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO provenance_links(manifest_digest, repository, provenance_digest, key_id, created_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(manifest_digest, repository) DO UPDATE SET
                       provenance_digest = excluded.provenance_digest,
                       key_id = excluded.key_id,
                       created_at = excluded.created_at""",
                (manifest_digest, repository, provenance_digest, key_id, _now()),
            )

    def get_provenance_link(self, manifest_digest: str, repository: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM provenance_links WHERE manifest_digest = ? AND repository = ?",
                (manifest_digest, repository),
            ).fetchone()
            return dict(row) if row else None

    def get_setting(self, key: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else None

    def set_setting(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO settings(key, value) VALUES (?, ?)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
                (key, value),
            )

    def cache_listing(self) -> dict[str, Any]:
        with self._connect() as conn:
            blobs = [dict(r) for r in conn.execute("SELECT * FROM blobs ORDER BY digest").fetchall()]
            manifests = [dict(r) for r in conn.execute("SELECT * FROM manifests ORDER BY digest").fetchall()]
            tags = [dict(r) for r in conn.execute("SELECT * FROM manifest_tags ORDER BY repository, tag").fetchall()]
            provenance = [dict(r) for r in conn.execute("SELECT * FROM provenance_links ORDER BY manifest_digest").fetchall()]
        return {"blobs": blobs, "manifests": manifests, "tags": tags, "provenance": provenance}

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            blob_row = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(size), 0) AS s FROM blobs").fetchone()
            manifest_row = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(size), 0) AS s FROM manifests").fetchone()
            clients = int(conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0])
            events = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            provenance = int(conn.execute("SELECT COUNT(*) FROM provenance_links").fetchone()[0])
        return {
            "blob_count": int(blob_row["c"]),
            "blob_bytes": int(blob_row["s"]),
            "manifest_count": int(manifest_row["c"]),
            "manifest_bytes": int(manifest_row["s"]),
            "provenance_links": provenance,
            "workspace_tokens": clients,
            "events": events,
        }
