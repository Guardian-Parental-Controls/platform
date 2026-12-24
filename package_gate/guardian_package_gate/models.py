"""Value objects shared by the package gate, policy and adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .util import ExpectedHash


@dataclass(frozen=True)
class MaliciousFinding:
    id: str
    summary: str

    def to_dict(self) -> dict:
        return {"id": self.id, "summary": self.summary}


@dataclass(frozen=True)
class VulnerabilityFinding:
    id: str
    summary: str
    severity: str = "unknown"
    fixed_versions: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "summary": self.summary,
            "severity": self.severity,
            "fixed_versions": sorted(set(self.fixed_versions)),
        }


@dataclass(frozen=True)
class FeedSnapshot:
    """Versioned advisory and malicious-package data from a FeedProvider."""

    advisory_version: str
    malicious_version: str
    malicious_packages: tuple[dict, ...] = ()
    advisories: tuple[dict, ...] = ()
    feed_provenance: dict = field(default_factory=dict)

    @property
    def version(self) -> str:
        return f"{self.advisory_version}+{self.malicious_version}"

    @staticmethod
    def _norm_name(ecosystem: str, name: str) -> tuple[str, str]:
        eco = ecosystem.lower()
        n = name.lower()
        if eco == "pypi":
            import re

            n = re.sub(r"[-_.]+", "-", n)
        return eco, n

    @staticmethod
    def _entry_matches(entry: dict, ecosystem: str, name: str, version: str | None = None) -> bool:
        try:
            e_eco, e_name = FeedSnapshot._norm_name(str(entry["ecosystem"]), str(entry["name"]))
        except (KeyError, TypeError, ValueError):
            return False
        q_eco, q_name = FeedSnapshot._norm_name(ecosystem, name)
        if e_eco != q_eco or e_name != q_name:
            return False
        versions = entry.get("versions", "*")
        if version is None:
            return True
        if versions == "*" or versions == ["*"]:
            return True
        if isinstance(versions, str):
            return versions == version
        if isinstance(versions, (list, tuple, set)):
            return version in {str(item) for item in versions}
        return False

    def lookup_malicious(self, ecosystem: str, name: str, version: str | None = None) -> tuple[MaliciousFinding, ...]:
        findings = []
        for entry in self.malicious_packages:
            if not self._entry_matches(entry, ecosystem, name, version):
                continue
            findings.append(
                MaliciousFinding(
                    id=str(entry.get("id") or "malicious"),
                    summary=str(entry.get("summary") or "known malicious package"),
                )
            )
        return tuple(findings)

    def lookup_vulnerabilities(self, ecosystem: str, name: str, version: str) -> tuple[VulnerabilityFinding, ...]:
        findings = []
        for entry in self.advisories:
            if not self._entry_matches(entry, ecosystem, name, version):
                continue
            fixed = entry.get("fixed_versions") or []
            if isinstance(fixed, str):
                fixed = [fixed]
            findings.append(
                VulnerabilityFinding(
                    id=str(entry.get("id") or "advisory"),
                    summary=str(entry.get("summary") or "known vulnerability"),
                    severity=str(entry.get("severity") or "unknown"),
                    fixed_versions=tuple(str(v) for v in fixed),
                )
            )
        return tuple(findings)


SCAN_STATUSES = ("completed", "failed", "pending", "not_scanned")


@dataclass(frozen=True)
class ScanReport:
    status: str
    malicious_findings: tuple[MaliciousFinding, ...] = ()
    vulnerabilities: tuple[VulnerabilityFinding, ...] = ()
    engine: str | None = None
    error: str | None = None

    def __post_init__(self):
        if self.status not in SCAN_STATUSES:
            raise ValueError(f"invalid scan status: {self.status}")


@dataclass(frozen=True)
class ArtifactInfo:
    """Information about a quarantined artifact handed to a Scanner.

    ``path`` is inside the gate's quarantine directory for the duration of the
    scan call. A scanner must not install or execute it, and must never assume
    the path remains valid after ``scan`` returns.
    """

    path: Path
    ecosystem: str
    name: str
    version: str
    filename: str
    size: int
    sha256: str
    upstream_identity: str
    source_verified: bool
    computed_hashes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Remediation:
    action: str
    current_version: str
    suggested_versions: tuple[str, ...]
    items: tuple[dict, ...]
    message: str
    automatic_substitution: bool = False

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "current_version": self.current_version,
            "suggested_versions": list(self.suggested_versions),
            "items": list(self.items),
            "automatic_substitution": self.automatic_substitution,
            "message": self.message,
        }

    @staticmethod
    def from_dict(data: dict) -> "Remediation":
        return Remediation(
            action=data["action"],
            current_version=data["current_version"],
            suggested_versions=tuple(data.get("suggested_versions", [])),
            items=tuple(data.get("items", [])),
            message=data["message"],
            automatic_substitution=bool(data.get("automatic_substitution", False)),
        )


@dataclass(frozen=True)
class Decision:
    verdict: str
    reason_code: str
    explanation: str
    remediation: Remediation | None = None

    @property
    def runnable(self) -> bool:
        return self.verdict in {"allowed", "allowed_with_warning", "unscanned"}


@dataclass(frozen=True)
class ArtifactRequest:
    ecosystem: str
    name: str
    version: str
    filename: str
    upstream_identity: str
    upstream_url: str
    expected_hashes: tuple[ExpectedHash, ...]
    source: str
    source_verified: bool = True
    # Optional exact byte size from upstream metadata (used by apt Packages).
    expected_size: int | None = None
    # Optional upstream/registry provenance hints (digest, apt metadata, etc.).
    upstream_provenance: dict = field(default_factory=dict)


@dataclass
class ArtifactResult:
    decision: Decision
    decision_id: int
    http_status: int
    path: Path | None = None
    cached: bool = False
    digest: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    findings: dict[str, Any] = field(default_factory=dict)
    remediation: Remediation | None = None
    inventory: dict[str, Any] | None = None
    provenance: dict[str, Any] = field(default_factory=dict)

    @property
    def served(self) -> bool:
        return self.path is not None and self.http_status == 200
