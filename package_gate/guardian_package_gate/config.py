"""Guardian package gate configuration.

Upstream URLs are configured by the operator at startup. Client requests never
supply an arbitrary URL to fetch; rewritten ecosystem links carry signed tokens
whose URL is still checked against this configured origin allowlist.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .errors import ConfigError

DEFAULT_PYPI_SIMPLE_URL = "https://pypi.org/simple"
DEFAULT_NPM_REGISTRY_URL = "https://registry.npmjs.org"
DEFAULT_PYPI_FILES_ORIGIN = "https://files.pythonhosted.org"
_APT_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_APT_ARCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,31}$")
_APT_COMPONENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def origin_of(url: str) -> str:
    """Return a normalized ``scheme://host[:port]`` origin, rejecting userinfo."""

    if not isinstance(url, str) or not url or len(url) > 2048:
        raise ConfigError("invalid URL")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url) or "\\" in url:
        raise ConfigError("URL contains control characters")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ConfigError("URL scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("URL credentials are not allowed")
    hostname = parsed.hostname
    if not hostname:
        raise ConfigError("URL hostname is required")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError("URL port is out of range")
    host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    if port is not None and port != default_port:
        host = f"{host}:{port}"
    return f"{parsed.scheme.lower()}://{host.lower()}"


def normalize_base_url(url: str) -> str:
    origin_of(url)
    parsed = urlsplit(url)
    path = parsed.path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{origin_of(url)}{path}{query}"


def _validate_positive_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ConfigError(f"{name} must be a positive integer")


@dataclass
class GateConfig:
    """Runtime configuration. Test deployments point at a local fake upstream
    and set ``allow_private_upstreams=True`` explicitly."""

    data_dir: Path
    pypi_simple_url: str = DEFAULT_PYPI_SIMPLE_URL
    npm_registry_url: str = DEFAULT_NPM_REGISTRY_URL
    # Optional Debian-style apt pull-through repository. Disabled by default.
    apt_upstream_url: str | None = None
    apt_distributions: tuple[str, ...] = ()
    apt_architectures: tuple[str, ...] = ("amd64",)
    apt_components: tuple[str, ...] = ("main",)
    # Map "<suite>" or "<suite>/<Release|InRelease>" -> lowercase sha256 hex of
    # the exact upstream Release/InRelease bytes. This is an operator-provided
    # trust anchor; the gate does not verify OpenPGP signatures itself.
    apt_trusted_release_sha256: dict[str, str] = field(default_factory=dict)
    apt_require_trusted_release: bool = False
    extra_artifact_origins: tuple[str, ...] = ()
    allow_private_upstreams: bool = False
    timeout_seconds: float = 15.0
    max_metadata_bytes: int = 5 * 1024 * 1024
    max_artifact_bytes: int = 100 * 1024 * 1024
    max_cache_bytes: int = 1024 * 1024 * 1024
    max_archive_entries: int = 10_000
    max_archive_uncompressed_bytes: int = 250 * 1024 * 1024
    max_redirects: int = 3
    allow_unscanned: bool = True
    policy_version: int = 1
    upstream_source_verified: bool = True
    auto_rescan_on_request: bool = True
    admin_token: str | None = None
    allowed_workspaces: frozenset[str] | None = None
    public_base_url: str | None = None
    token_secret: bytes | None = None
    host: str = "127.0.0.1"
    port: int = 0

    pypi_identity: str = field(init=False)
    npm_identity: str = field(init=False)
    apt_identity: str | None = field(init=False, default=None)
    allowed_origins: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.pypi_simple_url = normalize_base_url(self.pypi_simple_url)
        self.npm_registry_url = normalize_base_url(self.npm_registry_url)
        if self.apt_upstream_url is not None:
            if not isinstance(self.apt_upstream_url, str) or not self.apt_upstream_url:
                raise ConfigError("apt_upstream_url must be a URL string or None")
            self.apt_upstream_url = normalize_base_url(self.apt_upstream_url)

        def _normalize_labels(name: str, values, pattern, *, max_items: int = 64):
            if isinstance(values, str) or not isinstance(values, (list, tuple, set, frozenset)):
                raise ConfigError(f"{name} must be a sequence of strings")
            labels = []
            for value in values:
                if not isinstance(value, str) or not pattern.match(value):
                    raise ConfigError(f"{name} contains an invalid value")
                if value in {".", ".."}:
                    raise ConfigError(f"{name} contains an invalid value")
                if value not in labels:
                    labels.append(value)
            if len(labels) > max_items:
                raise ConfigError(f"{name} has too many entries")
            return tuple(labels)

        self.apt_distributions = _normalize_labels(
            "apt_distributions", self.apt_distributions, _APT_LABEL_RE
        )
        self.apt_architectures = _normalize_labels(
            "apt_architectures", self.apt_architectures, _APT_ARCH_RE
        )
        self.apt_components = _normalize_labels(
            "apt_components", self.apt_components, _APT_COMPONENT_RE
        )
        if self.apt_upstream_url is not None:
            if not self.apt_distributions:
                raise ConfigError("apt_distributions is required when apt_upstream_url is set")
            if not self.apt_architectures:
                raise ConfigError("apt_architectures must not be empty")
            if not self.apt_components:
                raise ConfigError("apt_components must not be empty")
        if not isinstance(self.apt_trusted_release_sha256, dict):
            raise ConfigError("apt_trusted_release_sha256 must be a mapping")
        trusted_releases: dict[str, str] = {}
        for key, value in self.apt_trusted_release_sha256.items():
            if not isinstance(key, str) or not key or len(key) > 200:
                raise ConfigError("invalid apt trusted release key")
            parts = key.split("/")
            if (
                key.startswith("/")
                or "\\" in key
                or "\x00" in key
                or len(parts) not in {1, 2}
                or not _APT_LABEL_RE.match(parts[0])
                or (len(parts) == 2 and parts[1] not in {"Release", "InRelease"})
            ):
                raise ConfigError("invalid apt trusted release key")
            if self.apt_distributions and parts[0] not in self.apt_distributions:
                raise ConfigError("apt trusted release key is not a configured distribution")
            if not isinstance(value, str) or not _SHA256_RE.match(value):
                raise ConfigError("apt trusted release hashes must be lowercase sha256 hex")
            trusted_releases[key] = value
        self.apt_trusted_release_sha256 = trusted_releases
        if not isinstance(self.apt_require_trusted_release, bool):
            raise ConfigError("apt_require_trusted_release must be true or false")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise ConfigError("timeout_seconds must be a positive number")
        for name in (
            "max_metadata_bytes",
            "max_artifact_bytes",
            "max_cache_bytes",
            "max_archive_entries",
            "max_archive_uncompressed_bytes",
            "max_redirects",
            "policy_version",
        ):
            value = getattr(self, name)
            _validate_positive_int(name, value)
        if not isinstance(self.allow_unscanned, bool):
            raise ConfigError("allow_unscanned must be true or false")
        if not isinstance(self.upstream_source_verified, bool):
            raise ConfigError("upstream_source_verified must be true or false")
        if not isinstance(self.allow_private_upstreams, bool):
            raise ConfigError("allow_private_upstreams must be true or false")
        if self.allowed_workspaces is not None:
            workspaces = frozenset(self.allowed_workspaces)
            if not workspaces or any(not isinstance(w, str) or not w for w in workspaces):
                raise ConfigError("allowed_workspaces must contain non-empty strings")
            self.allowed_workspaces = workspaces
        if self.public_base_url is not None:
            origin_of(self.public_base_url)
            self.public_base_url = self.public_base_url.rstrip("/")
        if self.token_secret is not None and (
            not isinstance(self.token_secret, bytes) or len(self.token_secret) < 16
        ):
            raise ConfigError("token_secret must be at least 16 bytes")
        if self.admin_token is not None and (
            not isinstance(self.admin_token, str) or len(self.admin_token) < 8
        ):
            raise ConfigError("admin_token must be a string of at least 8 characters")
        if not isinstance(self.host, str) or not self.host:
            raise ConfigError("host is required")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (0 <= self.port <= 65535):
            raise ConfigError("port must be between 0 and 65535")

        pypi_origin = origin_of(self.pypi_simple_url)
        npm_origin = origin_of(self.npm_registry_url)
        origins = {pypi_origin, npm_origin}
        apt_origin = origin_of(self.apt_upstream_url) if self.apt_upstream_url else None
        if apt_origin is not None:
            origins.add(apt_origin)
        for origin in self.extra_artifact_origins:
            origins.add(origin_of(origin))

        # Official defaults need their sibling artifact CDN origins.
        if pypi_origin == "https://pypi.org":
            origins.add(DEFAULT_PYPI_FILES_ORIGIN)
        if npm_origin == "https://registry.npmjs.org":
            origins.add("https://registry.npmjs.org")

        self.allowed_origins = frozenset(origins)
        self.pypi_identity = f"pypi:{self.pypi_simple_url}"
        self.npm_identity = f"npm:{self.npm_registry_url}"
        self.apt_identity = f"apt:{self.apt_upstream_url}" if self.apt_upstream_url else None

        if not self.allow_private_upstreams:
            for origin in self.allowed_origins:
                host = urlsplit(origin).hostname or ""
                if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost"):
                    raise ConfigError(
                        "loopback upstreams require allow_private_upstreams=True (for tests/fixtures)"
                    )
                if urlsplit(origin).scheme != "https":
                    raise ConfigError("public upstreams must use https")
