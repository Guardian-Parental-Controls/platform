"""Policy model and strict validation for the Guardian Workspaces gateway.

This module is intentionally free of I/O and networking.  It models the
per-workspace policy snapshot (web lane switch, package mirror routes and
project network grants) and validates every value that can arrive through the
trusted admin API.
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

VALID_LANES = ("web", "package", "project")
VALID_PROTOCOLS = ("http", "https")
DEFAULT_GRANT_RPM = 30
MAX_GRANT_RPM = 6000

DEFAULT_BLOCKED_REGISTRY_HOSTS = frozenset(
    {
        # Python
        "pypi.org",
        "pypi.python.org",
        "files.pythonhosted.org",
        # npm / yarn
        "npmjs.org",
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        # Ruby / Rust / Go
        "rubygems.org",
        "crates.io",
        "static.crates.io",
        "index.crates.io",
        "proxy.golang.org",
        "sum.golang.org",
        # Debian / Ubuntu system packages
        "deb.debian.org",
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "ports.ubuntu.com",
    }
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_LOCAL_BLOCKED_SUFFIXES = (".localhost", ".local")
_BLOCKED_GRANT_NAMES = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)


class PolicyValidationError(ValueError):
    """Raised when a policy snapshot or grant is invalid."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_keys(
    obj: Any,
    *,
    allowed: Iterable[str],
    required: Iterable[str],
    what: str,
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise PolicyValidationError(f"{what} must be a JSON object")
    allowed_set = set(allowed)
    required_set = set(required)
    unknown = sorted(set(obj) - allowed_set)
    if unknown:
        raise PolicyValidationError(f"{what} has unknown field(s): {', '.join(unknown)}")
    missing = sorted(required_set - set(obj))
    if missing:
        raise PolicyValidationError(f"{what} is missing field(s): {', '.join(missing)}")
    return obj


def normalize_host(host: str) -> str:
    """Normalize a hostname for comparisons (lowercase, no trailing dot)."""

    if not isinstance(host, str):
        raise PolicyValidationError("host must be a string")
    if not host or host != host.strip():
        raise PolicyValidationError("host must be non-empty and have no surrounding whitespace")
    if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in host):
        raise PolicyValidationError("host contains invalid characters")
    normalized = host.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized:
        raise PolicyValidationError("host must be non-empty")
    return normalized


def validate_dns_hostname(
    value: Any,
    *,
    what: str = "host",
    require_dot: bool = True,
    allow_local_names: bool = False,
) -> str:
    """Validate a DNS hostname for a grant or package mirror.

    Raw IP addresses, CIDR ranges, wildcards, ports, URLs and local-only names
    are rejected.  The returned hostname is normalized to lowercase without a
    trailing dot.
    """

    if not isinstance(value, str):
        raise PolicyValidationError(f"{what} must be a string")
    if not value or value != value.strip():
        raise PolicyValidationError(f"{what} must be non-empty and have no surrounding whitespace")
    if len(value) > 253:
        raise PolicyValidationError(f"{what} is too long")
    if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in value):
        raise PolicyValidationError(f"{what} contains invalid characters")
    if any(ch in value for ch in "*/:@?#\\"):
        raise PolicyValidationError(
            f"{what} must be a hostname, not a wildcard, CIDR range, URL or IP address"
        )
    normalized = value.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized:
        raise PolicyValidationError(f"{what} must be non-empty")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise PolicyValidationError(
            f"{what} must be a DNS hostname, not a raw IP address"
        )
    labels = normalized.split(".")
    if require_dot and len(labels) < 2:
        raise PolicyValidationError(f"{what} must be a fully-qualified DNS hostname")
    if len(labels) > 127:
        raise PolicyValidationError(f"{what} has too many labels")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise PolicyValidationError(f"{what} has an invalid DNS label: {label!r}")
    if all(label.isdigit() for label in labels):
        raise PolicyValidationError(f"{what} must not be a numeric address")
    if any(label == "0x7f" or label.startswith("0x") for label in labels):
        raise PolicyValidationError(f"{what} must not use hexadecimal address notation")
    if not allow_local_names:
        if normalized in _BLOCKED_GRANT_NAMES or normalized.endswith(_LOCAL_BLOCKED_SUFFIXES):
            raise PolicyValidationError(f"{what} must be a public DNS hostname")
    return normalized


def validate_mirror_host(value: Any) -> str:
    return validate_dns_hostname(
        value,
        what="package_mirrors[].host",
        require_dot=False,
        allow_local_names=False,
    )


def normalize_mirror_prefix(value: Any) -> str:
    if not isinstance(value, str):
        raise PolicyValidationError("package_mirrors[].path_prefix must be a string")
    if not value or not value.startswith("/"):
        raise PolicyValidationError("package_mirrors[].path_prefix must start with '/'")
    if len(value) > 256:
        raise PolicyValidationError("package_mirrors[].path_prefix is too long")
    if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in value):
        raise PolicyValidationError("package_mirrors[].path_prefix contains invalid characters")
    if any(ch in value for ch in "?#\\"):
        raise PolicyValidationError("package_mirrors[].path_prefix must be a path prefix only")
    if "//" in value:
        raise PolicyValidationError("package_mirrors[].path_prefix must not contain empty segments")
    segments = value.split("/")
    if "." in segments or ".." in segments:
        raise PolicyValidationError("package_mirrors[].path_prefix must not contain dot segments")
    if len(value) > 1 and value.endswith("/"):
        value = value.rstrip("/")
    if not value:
        value = "/"
    return value


def path_matches_prefix(path: str, prefix: str) -> bool:
    """Boundary-aware path prefix match used by package mirrors."""

    if not isinstance(path, str) or not path.startswith("/"):
        return False
    if prefix == "/":
        return True
    return path == prefix or path.startswith(prefix + "/")


def _parse_expires_at(value: Any) -> float:
    if isinstance(value, bool):
        raise PolicyValidationError("expires_at must be an ISO-8601 timestamp or epoch seconds")
    if isinstance(value, (int, float)):
        result = float(value)
        if not math.isfinite(result) or result <= 0:
            raise PolicyValidationError("expires_at must be a positive finite timestamp")
        return result
    if isinstance(value, str):
        raw = value.strip()
        if not raw or len(raw) > 64:
            raise PolicyValidationError("expires_at is invalid")
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise PolicyValidationError("expires_at must be an ISO-8601 timestamp") from exc
        if parsed.tzinfo is None:
            raise PolicyValidationError("expires_at must include a timezone")
        result = parsed.astimezone(timezone.utc).timestamp()
        if not math.isfinite(result) or result <= 0:
            raise PolicyValidationError("expires_at is out of range")
        return result
    raise PolicyValidationError("expires_at must be an ISO-8601 timestamp or epoch seconds")


def _format_expires_at(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True)
class GrantDestination:
    host: str
    include_subdomains: bool = False

    def matches(self, host: str) -> bool:
        normalized = normalize_host(host)
        if normalized == self.host:
            return True
        return self.include_subdomains and normalized.endswith("." + self.host)

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "include_subdomains": self.include_subdomains}


@dataclass(frozen=True)
class Grant:
    id: str
    project: str
    destinations: tuple[GrantDestination, ...]
    protocols: tuple[str, ...]
    rpm: int
    expires_at: float

    def matches_host(self, host: str) -> bool:
        return any(destination.matches(host) for destination in self.destinations)

    def allows_protocol(self, protocol: str) -> bool:
        return protocol.lower() in self.protocols

    def is_expired(self, now: float) -> bool:
        return self.expires_at <= now

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "project": self.project,
            "destinations": [destination.to_dict() for destination in self.destinations],
            "protocols": list(self.protocols),
            "rpm": self.rpm,
            "expires_at": _format_expires_at(self.expires_at),
        }


@dataclass(frozen=True)
class PackageMirror:
    host: str
    path_prefix: str
    upstream: str

    def matches(self, host: str, path: str) -> bool:
        return normalize_host(host) == self.host and path_matches_prefix(path, self.path_prefix)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "path_prefix": self.path_prefix,
            "upstream": self.upstream,
        }


@dataclass(frozen=True)
class PackageGateUpstream:
    """A trusted, operator-configured package gate endpoint.

    The admin API can only reference these by name; it cannot supply arbitrary
    upstream URLs or addresses.
    """

    name: str
    host: str
    port: int

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or self.name != self.name.strip():
            raise PolicyValidationError("package gate upstream name must be non-empty")
        if len(self.name) > 64 or any(ord(ch) < 33 or ord(ch) >= 127 for ch in self.name):
            raise PolicyValidationError("package gate upstream name contains invalid characters")
        if not isinstance(self.host, str) or not self.host or self.host != self.host.strip():
            raise PolicyValidationError("package gate upstream host must be non-empty")
        if any(ord(ch) < 33 or ord(ch) >= 127 for ch in self.host):
            raise PolicyValidationError("package gate upstream host contains invalid characters")
        if any(ch in self.host for ch in "/@?#\\") or "://" in self.host:
            raise PolicyValidationError(
                "package gate upstream must be configured as host and port, not a URL"
            )
        if not _is_int(self.port) or not (1 <= self.port <= 65535):
            raise PolicyValidationError("package gate upstream port must be between 1 and 65535")


@dataclass(frozen=True)
class PolicySnapshot:
    web_enabled: bool = False
    package_mirrors: tuple[PackageMirror, ...] = field(default_factory=tuple)
    grants: tuple[Grant, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "web_enabled": self.web_enabled,
            "package_mirrors": [mirror.to_dict() for mirror in self.package_mirrors],
            "grants": [grant.to_dict() for grant in self.grants],
        }


def parse_grant(obj: Any, *, default_rpm: int = DEFAULT_GRANT_RPM) -> Grant:
    data = _validate_keys(
        obj,
        allowed={"id", "project", "destinations", "protocols", "rpm", "expires_at"},
        required={"id", "project", "destinations", "protocols", "expires_at"},
        what="grant",
    )
    grant_id = data["id"]
    if not isinstance(grant_id, str) or not _ID_RE.fullmatch(grant_id):
        raise PolicyValidationError(
            "grant.id must be 1-64 characters of letters, digits, '.', '_' or '-'"
        )

    project = data["project"]
    if not isinstance(project, str) or not project or project != project.strip():
        raise PolicyValidationError("grant.project must be a non-empty string")
    if len(project) > 128 or any(ord(ch) < 32 or ord(ch) >= 127 for ch in project):
        raise PolicyValidationError("grant.project contains invalid characters")

    raw_destinations = data["destinations"]
    if not isinstance(raw_destinations, list) or not raw_destinations:
        raise PolicyValidationError("grant.destinations must be a non-empty list")
    if len(raw_destinations) > 32:
        raise PolicyValidationError("grant.destinations has too many entries")
    destinations: list[GrantDestination] = []
    seen_destinations: set[tuple[str, bool]] = set()
    for entry in raw_destinations:
        dest_data = _validate_keys(
            entry,
            allowed={"host", "include_subdomains"},
            required={"host"},
            what="grant.destinations[]",
        )
        host = validate_dns_hostname(
            dest_data["host"],
            what="grant.destinations[].host",
            require_dot=True,
            allow_local_names=False,
        )
        include_subdomains = dest_data.get("include_subdomains", False)
        if not isinstance(include_subdomains, bool):
            raise PolicyValidationError("grant.destinations[].include_subdomains must be a boolean")
        key = (host, include_subdomains)
        if key in seen_destinations:
            raise PolicyValidationError("grant.destinations contains duplicates")
        seen_destinations.add(key)
        destinations.append(
            GrantDestination(host=host, include_subdomains=include_subdomains)
        )

    raw_protocols = data["protocols"]
    if not isinstance(raw_protocols, list) or not raw_protocols:
        raise PolicyValidationError("grant.protocols must be a non-empty list")
    protocols: list[str] = []
    for protocol in raw_protocols:
        if not isinstance(protocol, str) or protocol not in VALID_PROTOCOLS:
            raise PolicyValidationError(
                "grant.protocols may only contain 'http' and 'https'"
            )
        if protocol in protocols:
            raise PolicyValidationError("grant.protocols contains duplicates")
        protocols.append(protocol)

    rpm = data.get("rpm", default_rpm)
    if not _is_int(rpm) or not (1 <= rpm <= MAX_GRANT_RPM):
        raise PolicyValidationError(
            f"grant.rpm must be an integer between 1 and {MAX_GRANT_RPM}"
        )

    expires_at = _parse_expires_at(data["expires_at"])
    return Grant(
        id=grant_id,
        project=project,
        destinations=tuple(destinations),
        protocols=tuple(protocols),
        rpm=rpm,
        expires_at=expires_at,
    )


def parse_package_mirror(obj: Any, upstream_names: Iterable[str]) -> PackageMirror:
    data = _validate_keys(
        obj,
        allowed={"host", "path_prefix", "upstream"},
        required={"host", "path_prefix", "upstream"},
        what="package_mirrors[]",
    )
    host = validate_mirror_host(data["host"])
    path_prefix = normalize_mirror_prefix(data["path_prefix"])
    upstream = data["upstream"]
    if not isinstance(upstream, str) or upstream not in set(upstream_names):
        raise PolicyValidationError(
            "package_mirrors[].upstream must reference a configured package gate upstream"
        )
    return PackageMirror(host=host, path_prefix=path_prefix, upstream=upstream)


def parse_policy(obj: Any, upstream_names: Iterable[str]) -> PolicySnapshot:
    data = _validate_keys(
        obj,
        allowed={"web_enabled", "package_mirrors", "grants"},
        required={"web_enabled"},
        what="policy",
    )
    web_enabled = data["web_enabled"]
    if not isinstance(web_enabled, bool):
        raise PolicyValidationError("policy.web_enabled must be a boolean")

    raw_mirrors = data.get("package_mirrors", [])
    if not isinstance(raw_mirrors, list):
        raise PolicyValidationError("policy.package_mirrors must be a list")
    if len(raw_mirrors) > 32:
        raise PolicyValidationError("policy.package_mirrors has too many entries")
    upstreams = set(upstream_names)
    mirrors: list[PackageMirror] = []
    seen_mirrors: set[tuple[str, str]] = set()
    for entry in raw_mirrors:
        mirror = parse_package_mirror(entry, upstreams)
        key = (mirror.host, mirror.path_prefix)
        if key in seen_mirrors:
            raise PolicyValidationError("policy.package_mirrors contains duplicates")
        seen_mirrors.add(key)
        mirrors.append(mirror)

    raw_grants = data.get("grants", [])
    if not isinstance(raw_grants, list):
        raise PolicyValidationError("policy.grants must be a list")
    if len(raw_grants) > 128:
        raise PolicyValidationError("policy.grants has too many entries")
    grants: list[Grant] = []
    seen_ids: set[str] = set()
    for entry in raw_grants:
        grant = parse_grant(entry)
        if grant.id in seen_ids:
            raise PolicyValidationError(f"duplicate grant id: {grant.id}")
        seen_ids.add(grant.id)
        grants.append(grant)

    return PolicySnapshot(
        web_enabled=web_enabled,
        package_mirrors=tuple(mirrors),
        grants=tuple(grants),
    )


def normalize_policy_snapshot(
    policy: PolicySnapshot, upstream_names: Iterable[str]
) -> PolicySnapshot:
    """Validate and normalize a programmatically constructed snapshot."""

    if not isinstance(policy, PolicySnapshot):
        raise PolicyValidationError("policy must be a PolicySnapshot")
    raw = {
        "web_enabled": policy.web_enabled,
        "package_mirrors": [
            mirror.to_dict() if isinstance(mirror, PackageMirror) else mirror
            for mirror in policy.package_mirrors
        ],
        "grants": [
            grant.to_dict() if isinstance(grant, Grant) else grant
            for grant in policy.grants
        ],
    }
    return parse_policy(raw, upstream_names)


def host_matches_registry(
    host: str, blocked_registry_hosts: Iterable[str]
) -> bool:
    normalized = normalize_host(host)
    for blocked in blocked_registry_hosts:
        candidate = normalize_host(blocked)
        if normalized == candidate or normalized.endswith("." + candidate):
            return True
    return False
