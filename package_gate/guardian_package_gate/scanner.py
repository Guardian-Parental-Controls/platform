"""Pluggable scanner and feed-provider seams plus explicit local fixtures.

The core gate never claims that the built-in fixture adapters are real malware
scanners or live advisory feeds. Real scanner adapters live in
:mod:`guardian_package_gate.scanners` (``ClamAVScanner``, ``YaraScanner`` and
``CompositeScanner``); real signed advisory feeds use the TUF verifier in
:mod:`guardian_package_gate.tuf` (``TufFeedProvider``). Deployments can also
inject their own sandboxed adapter implementing these protocols.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Protocol, runtime_checkable

from .errors import FeedUnavailable, ScannerUnavailable
from .models import (
    ArtifactInfo,
    FeedSnapshot,
    MaliciousFinding,
    ScanReport,
    VulnerabilityFinding,
)


@runtime_checkable
class FeedProvider(Protocol):
    def snapshot(self) -> FeedSnapshot:
        """Return the current versioned advisory and malicious-package data."""


@runtime_checkable
class Scanner(Protocol):
    def scan(self, artifact: ArtifactInfo, feed: FeedSnapshot) -> ScanReport:
        """Inspect a quarantined artifact without installing or executing it.

        Adapters should raise ScannerUnavailable when unavailable; the gate
        fails safe by holding new artifacts. Adapters own any sandbox/timeouts.
        """


class EmptyFeedProvider:
    """Fixture adapter representing no advisory data at version 0."""

    def snapshot(self) -> FeedSnapshot:
        return FeedSnapshot(advisory_version="0", malicious_version="0")


class StaticFeedProvider:
    """In-memory fixture feed provider used by tests and local demos."""

    def __init__(self, snapshot: FeedSnapshot | None = None):
        self._lock = threading.Lock()
        self._snapshot = snapshot or FeedSnapshot(advisory_version="0", malicious_version="0")

    def snapshot(self) -> FeedSnapshot:
        with self._lock:
            return self._snapshot

    def set_snapshot(self, snapshot: FeedSnapshot) -> None:
        with self._lock:
            self._snapshot = snapshot

    def set_entries(
        self,
        *,
        advisory_version: str,
        malicious_version: str,
        malicious: list[dict] | None = None,
        advisories: list[dict] | None = None,
    ) -> None:
        self.set_snapshot(
            FeedSnapshot(
                advisory_version=advisory_version,
                malicious_version=malicious_version,
                malicious_packages=tuple(malicious or ()),
                advisories=tuple(advisories or ()),
            )
        )


class JsonFeedProvider:
    """Local JSON fixture feed adapter (simulated feed, not a live service).

    Expected shape::

        {
          "advisory_version": "2026-01",
          "malicious_version": "2026-01",
          "malicious": [{"ecosystem": "pypi", "name": "evil", "versions": ["1.0"],
                         "id": "MAL-1", "summary": "..."}],
          "advisories": [{"ecosystem": "npm", "name": "demo", "versions": ["1.0.0"],
                          "id": "CVE-...", "severity": "high",
                          "fixed_versions": ["1.0.1"], "summary": "..."}]
        }
    """

    def __init__(self, path: Path):
        self.path = Path(path)

    def snapshot(self) -> FeedSnapshot:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise FeedUnavailable("fixture feed could not be loaded") from exc
        if not isinstance(raw, dict):
            raise FeedUnavailable("fixture feed must be an object")
        advisory_version = raw.get("advisory_version")
        malicious_version = raw.get("malicious_version")
        if not isinstance(advisory_version, str) or not isinstance(malicious_version, str):
            raise FeedUnavailable("fixture feed versions are required")
        malicious = raw.get("malicious") or []
        advisories = raw.get("advisories") or []
        if not isinstance(malicious, list) or not isinstance(advisories, list):
            raise FeedUnavailable("fixture feed entries must be lists")
        if len(malicious) > 10_000 or len(advisories) > 10_000:
            raise FeedUnavailable("fixture feed is too large")
        return FeedSnapshot(
            advisory_version=advisory_version[:100],
            malicious_version=malicious_version[:100],
            malicious_packages=tuple(item for item in malicious if isinstance(item, dict)),
            advisories=tuple(item for item in advisories if isinstance(item, dict)),
        )


class FeedBasedScanner:
    """Local fixture scanner that answers known-malicious/advisory lookups.

    It is deterministic and useful for tests and offline demos, but it is only
    a feed lookup: it does not inspect package contents. Real deployments must
    provide a real Scanner adapter.
    """

    def __init__(self, *, engine_name: str = "local-fixture-feed-lookup"):
        self.engine_name = engine_name

    def scan(self, artifact: ArtifactInfo, feed: FeedSnapshot) -> ScanReport:
        malicious = feed.lookup_malicious(artifact.ecosystem, artifact.name, artifact.version)
        vulnerabilities = feed.lookup_vulnerabilities(
            artifact.ecosystem, artifact.name, artifact.version
        )
        return ScanReport(
            status="completed",
            malicious_findings=malicious,
            vulnerabilities=vulnerabilities,
            engine=self.engine_name,
        )


class FailClosedScanner:
    """Fixture scanner that is always unavailable; new artifacts are held."""

    def scan(self, artifact: ArtifactInfo, feed: FeedSnapshot) -> ScanReport:
        raise ScannerUnavailable("no scanning backend is configured")


def findings_from_dicts(raw_malicious, raw_vulnerabilities):
    """Helper for adapters converting normalized JSON findings."""

    malicious = tuple(
        MaliciousFinding(id=str(item.get("id")), summary=str(item.get("summary")))
        for item in (raw_malicious or [])
    )
    vulnerabilities = tuple(
        VulnerabilityFinding(
            id=str(item.get("id")),
            summary=str(item.get("summary")),
            severity=str(item.get("severity") or "unknown"),
            fixed_versions=tuple(str(v) for v in (item.get("fixed_versions") or [])),
        )
        for item in (raw_vulnerabilities or [])
    )
    return malicious, vulnerabilities
