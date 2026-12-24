"""Configuration validation and JSON loading for the registry mirror."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from .errors import ConfigError, ValidationError
from .provenance import (
    TrustedKey,
    load_trusted_keys,
    parse_trusted_key_entries,
)
from .util import strict_json_loads, validate_repo_pattern

_WORKSPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_UPSTREAMS = 8
_LOOPBACK_BIND_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def hash_client_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class WorkspaceToken:
    workspace: str
    token_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.workspace, str) or not _WORKSPACE_RE.fullmatch(self.workspace):
            raise ConfigError("workspace token workspace name is invalid")
        if not isinstance(self.token_hash, str) or not _HASH_RE.fullmatch(self.token_hash):
            raise ConfigError("workspace token hash must be 64 lowercase hex characters")


def make_workspace_token(workspace: str, token: str) -> WorkspaceToken:
    if not isinstance(token, str) or not token:
        raise ConfigError("workspace token must be non-empty")
    return WorkspaceToken(workspace=workspace, token_hash=hash_client_token(token))


def _is_loopback_or_private(host: str) -> bool:
    lowered = host.lower().rstrip(".")
    if lowered in {"localhost", "127.0.0.1", "::1", "0.0.0.0", "::"} or lowered.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(lowered)
    except ValueError:
        return False
    return not addr.is_global


def normalize_registry_url(url: str, *, what: str = "upstream URL") -> str:
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise ConfigError(f"{what} is invalid")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url) or any(ch.isspace() for ch in url):
        raise ConfigError(f"{what} contains control or whitespace characters")
    if "\\" in url:
        raise ConfigError(f"{what} contains a backslash")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ConfigError(f"{what} scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{what} must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ConfigError(f"{what} must not contain a query or fragment")
    hostname = parsed.hostname
    if not hostname:
        raise ConfigError(f"{what} hostname is required")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{what} port is invalid") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"{what} port is out of range")
    path = parsed.path or ""
    if path:
        if not path.startswith("/") or "//" in path:
            raise ConfigError(f"{what} path is invalid")
        segments = path.rstrip("/").split("/")
        if any(seg in {".", ".."} for seg in segments):
            raise ConfigError(f"{what} path must not contain dot segments")
        path = path.rstrip("/")
    host = f"[{hostname}]" if ":" in hostname else hostname.lower()
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        host = f"{host}:{port}"
    return f"{scheme}://{host}{path}"


def validate_upstream_privacy(url: str, allow_private_upstreams: bool, *, what: str = "upstream URL") -> None:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if not allow_private_upstreams:
        if _is_loopback_or_private(host):
            raise ConfigError(
                f"{what}: loopback/private upstreams require allow_private_upstreams=True "
                "(for tests/local fixtures only)"
            )
        if parsed.scheme != "https":
            raise ConfigError(f"{what}: public upstreams must use https")
    else:
        if parsed.scheme not in {"http", "https"}:
            raise ConfigError(f"{what}: scheme must be http or https")
        if parsed.scheme == "http" and not _is_loopback_or_private(host):
            raise ConfigError(f"{what}: public upstreams must use https")


@dataclass(frozen=True)
class Upstream:
    url: str
    bearer_token: str | None = field(default=None, repr=False)
    basic_username: str | None = None
    basic_password: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        normalized = normalize_registry_url(self.url)
        object.__setattr__(self, "url", normalized)
        if self.bearer_token is not None:
            if not isinstance(self.bearer_token, str) or not (1 <= len(self.bearer_token) <= 1024):
                raise ConfigError("upstream bearer_token is invalid")
            if any(ord(ch) < 33 or ord(ch) >= 127 for ch in self.bearer_token):
                raise ConfigError("upstream bearer_token contains invalid characters")
        if (self.basic_username is None) != (self.basic_password is None):
            raise ConfigError("upstream basic auth requires both username and password")
        if self.basic_username is not None:
            if not isinstance(self.basic_username, str) or not self.basic_username:
                raise ConfigError("upstream basic username is invalid")
            if not isinstance(self.basic_password, str) or not self.basic_password:
                raise ConfigError("upstream basic password is invalid")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in self.basic_username + self.basic_password):
                raise ConfigError("upstream basic credentials contain control characters")
        if self.bearer_token is not None and self.basic_username is not None:
            raise ConfigError("configure either upstream bearer_token or basic auth, not both")


@dataclass
class MirrorConfig:
    data_dir: Path
    upstreams: tuple[Upstream, ...]
    allowed_repositories: tuple[str, ...] = ()
    allow_private_upstreams: bool = False
    timeout_seconds: float = 15.0
    max_manifest_bytes: int = 2 * 1024 * 1024
    max_blob_bytes: int = 256 * 1024 * 1024
    max_redirects: int = 0
    max_json_depth: int = 32
    max_json_nodes: int = 100_000
    provenance_required: bool = True
    trusted_keys_file: Path | None = None
    trusted_keys: tuple[TrustedKey, ...] = ()
    require_client_auth: bool = True
    workspace_tokens: tuple[WorkspaceToken, ...] = ()
    admin_token: str | None = None
    host: str = "127.0.0.1"
    port: int = 0

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        if not isinstance(self.upstreams, (tuple, list)) or not self.upstreams:
            raise ConfigError("at least one upstream registry URL is required")
        if len(self.upstreams) > _MAX_UPSTREAMS:
            raise ConfigError("too many upstream registries")
        upstreams: list[Upstream] = []
        for item in self.upstreams:
            if not isinstance(item, Upstream):
                raise ConfigError("upstreams must contain Upstream values")
            validate_upstream_privacy(item.url, self.allow_private_upstreams)
            upstreams.append(item)
        self.upstreams = tuple(upstreams)

        for name in ("allow_private_upstreams", "provenance_required", "require_client_auth"):
            if not isinstance(getattr(self, name), bool):
                raise ConfigError(f"{name} must be true or false")

        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(self.timeout_seconds)
            or not (0 < self.timeout_seconds <= 120)
        ):
            raise ConfigError("timeout_seconds must be a number between 0 and 120")

        def _bounded_int(name: str, low: int, high: int) -> None:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not (low <= value <= high):
                raise ConfigError(f"{name} must be an integer between {low} and {high}")

        _bounded_int("max_manifest_bytes", 16, 64 * 1024 * 1024)
        _bounded_int("max_blob_bytes", 1, 4 * 1024 * 1024 * 1024)
        _bounded_int("max_redirects", 0, 5)
        _bounded_int("max_json_depth", 2, 128)
        _bounded_int("max_json_nodes", 1, 1_000_000)

        patterns: list[str] = []
        if not isinstance(self.allowed_repositories, (tuple, list)):
            raise ConfigError("allowed_repositories must be a list of patterns")
        if len(self.allowed_repositories) > 256:
            raise ConfigError("too many allowed_repositories patterns")
        for pattern in self.allowed_repositories:
            try:
                patterns.append(validate_repo_pattern(pattern))
            except ValidationError as exc:
                raise ConfigError(f"allowed_repositories: {exc.message}") from exc
        self.allowed_repositories = tuple(patterns)

        if self.trusted_keys_file is not None:
            self.trusted_keys_file = Path(self.trusted_keys_file)
            try:
                file_keys = load_trusted_keys(self.trusted_keys_file)
            except ConfigError:
                raise
        else:
            file_keys = {}

        if not isinstance(self.trusted_keys, (tuple, list)):
            raise ConfigError("trusted_keys must be a list of TrustedKey values")
        inline_keys: dict[str, TrustedKey] = {}
        for key in self.trusted_keys:
            if isinstance(key, dict):
                parsed = parse_trusted_key_entries([key])
                key = parsed[0]
            if not isinstance(key, TrustedKey):
                raise ConfigError("trusted_keys must contain TrustedKey values")
            if key.key_id in inline_keys:
                raise ConfigError(f"duplicate trusted key_id: {key.key_id}")
            inline_keys[key.key_id] = key
        for key_id in inline_keys:
            if key_id in file_keys:
                raise ConfigError(f"duplicate trusted key_id across file and inline keys: {key_id}")
        self.trusted_keys = tuple(inline_keys[k] for k in sorted(inline_keys))

        if self.provenance_required and not file_keys and not inline_keys:
            raise ConfigError("trusted provenance keys are required when provenance_required is true")

        tokens: list[WorkspaceToken] = []
        if not isinstance(self.workspace_tokens, (tuple, list)):
            raise ConfigError("workspace_tokens must be a list")
        seen_workspaces: set[str] = set()
        seen_hashes: set[str] = set()
        for token in self.workspace_tokens:
            if isinstance(token, dict):
                if set(token) != {"workspace", "sha256"}:
                    raise ConfigError("workspace token objects require workspace and sha256")
                token = WorkspaceToken(workspace=token["workspace"], token_hash=token["sha256"])
            if not isinstance(token, WorkspaceToken):
                raise ConfigError("workspace_tokens must contain WorkspaceToken values")
            if token.workspace in seen_workspaces:
                raise ConfigError(f"duplicate workspace token for workspace: {token.workspace}")
            if token.token_hash in seen_hashes:
                raise ConfigError("duplicate workspace token hash")
            seen_workspaces.add(token.workspace)
            seen_hashes.add(token.token_hash)
            tokens.append(token)
        self.workspace_tokens = tuple(tokens)
        if self.require_client_auth and not self.workspace_tokens:
            raise ConfigError("workspace client tokens are required when require_client_auth is true")

        if self.admin_token is not None:
            if not isinstance(self.admin_token, str) or not (8 <= len(self.admin_token) <= 512):
                raise ConfigError("admin_token must be a string of 8-512 characters")
            if any(ord(ch) < 33 or ord(ch) >= 127 for ch in self.admin_token):
                raise ConfigError("admin_token contains invalid characters")

        if self.host not in _LOOPBACK_BIND_HOSTS:
            raise ConfigError("host must be a loopback host (127.0.0.1, ::1 or localhost)")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (0 <= self.port <= 65535):
            raise ConfigError("port must be an integer between 0 and 65535")

    def load_all_trusted_keys(self) -> dict[str, TrustedKey]:
        keys: dict[str, TrustedKey] = {}
        if self.trusted_keys_file is not None:
            keys.update(load_trusted_keys(self.trusted_keys_file))
        for key in self.trusted_keys:
            keys[key.key_id] = key
        return keys


_ALLOWED_CONFIG_KEYS = {
    "data_dir",
    "upstreams",
    "allowed_repositories",
    "allow_private_upstreams",
    "timeout_seconds",
    "max_manifest_bytes",
    "max_blob_bytes",
    "max_redirects",
    "max_json_depth",
    "max_json_nodes",
    "provenance_required",
    "trusted_keys_file",
    "trusted_keys",
    "require_client_auth",
    "workspace_tokens",
    "admin_token",
    "host",
    "port",
}


def config_from_dict(raw: Any, *, base_dir: Path | None = None) -> MirrorConfig:
    if not isinstance(raw, dict):
        raise ConfigError("mirror config must be a JSON object")
    unknown = set(raw) - _ALLOWED_CONFIG_KEYS
    if unknown:
        raise ConfigError(f"mirror config has unknown fields: {sorted(unknown)}")
    if "data_dir" not in raw:
        raise ConfigError("mirror config requires data_dir")
    if "upstreams" not in raw:
        raise ConfigError("mirror config requires upstreams")
    base = Path(base_dir) if base_dir is not None else Path.cwd()

    def _path(value: Any, what: str) -> Path:
        if not isinstance(value, str) or not value or len(value) > 4096:
            raise ConfigError(f"{what} must be a non-empty path string")
        if "\x00" in value:
            raise ConfigError(f"{what} contains a null byte")
        return Path(os.path.abspath(base / value))

    data_dir = _path(raw["data_dir"], "data_dir")
    raw_upstreams = raw["upstreams"]
    if not isinstance(raw_upstreams, list):
        raise ConfigError("upstreams must be a list")
    upstreams: list[Upstream] = []
    for item in raw_upstreams:
        if not isinstance(item, dict):
            raise ConfigError("upstream entries must be objects")
        allowed = {"url", "bearer_token", "basic_username", "basic_password"}
        unknown = set(item) - allowed
        if unknown or "url" not in item:
            raise ConfigError("upstream entry requires url and has no unknown fields")
        upstreams.append(
            Upstream(
                url=item["url"],
                bearer_token=item.get("bearer_token"),
                basic_username=item.get("basic_username"),
                basic_password=item.get("basic_password"),
            )
        )

    allowed_repos = raw.get("allowed_repositories", [])
    if not isinstance(allowed_repos, list):
        raise ConfigError("allowed_repositories must be a list")

    raw_tokens = raw.get("workspace_tokens", [])
    tokens: list[WorkspaceToken] = []
    if isinstance(raw_tokens, dict):
        for workspace, token_hash in raw_tokens.items():
            tokens.append(WorkspaceToken(workspace=workspace, token_hash=token_hash))
    elif isinstance(raw_tokens, list):
        for item in raw_tokens:
            if not isinstance(item, dict) or set(item) != {"workspace", "sha256"}:
                raise ConfigError("workspace_tokens entries require workspace and sha256")
            tokens.append(WorkspaceToken(workspace=item["workspace"], token_hash=item["sha256"]))
    else:
        raise ConfigError("workspace_tokens must be a list or object")

    raw_trusted = raw.get("trusted_keys")
    trusted_keys: tuple[TrustedKey, ...] = ()
    if raw_trusted is not None:
        trusted_keys = parse_trusted_key_entries(raw_trusted)

    trusted_keys_file = raw.get("trusted_keys_file")
    if trusted_keys_file is not None:
        trusted_keys_file = _path(trusted_keys_file, "trusted_keys_file")

    kwargs: dict[str, Any] = {
        "data_dir": data_dir,
        "upstreams": tuple(upstreams),
        "allowed_repositories": tuple(allowed_repos),
        "trusted_keys_file": trusted_keys_file,
        "trusted_keys": trusted_keys,
        "workspace_tokens": tuple(tokens),
    }
    for key in (
        "allow_private_upstreams",
        "timeout_seconds",
        "max_manifest_bytes",
        "max_blob_bytes",
        "max_redirects",
        "max_json_depth",
        "max_json_nodes",
        "provenance_required",
        "require_client_auth",
        "admin_token",
        "host",
        "port",
    ):
        if key in raw:
            kwargs[key] = raw[key]
    try:
        return MirrorConfig(**kwargs)
    except ConfigError:
        raise
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"invalid mirror config value: {exc}") from exc


def load_config(path: str | os.PathLike[str]) -> MirrorConfig:
    path = Path(path)
    try:
        with open(path, "rb") as handle:
            data = handle.read(4 * 1024 * 1024 + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config file: {exc.strerror or exc}") from exc
    try:
        raw = strict_json_loads(data, max_bytes=4 * 1024 * 1024, max_depth=32, what="mirror config")
    except ValidationError as exc:
        raise ConfigError(exc.message) from exc
    return config_from_dict(raw, base_dir=path.parent)
