"""Gateway orchestration: policy, lanes, auth, rate limits and audit."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

from .audit import AuditLog
from .netguard import (
    DestinationBlocked,
    default_resolver,
    resolve_destination,
)
from .policy import (
    DEFAULT_BLOCKED_REGISTRY_HOSTS,
    VALID_LANES,
    Grant,
    PackageGateUpstream,
    PolicySnapshot,
    PolicyValidationError,
    host_matches_registry,
    normalize_host,
    normalize_policy_snapshot,
    parse_grant,
    path_matches_prefix,
)
from .ratelimit import TokenBucket


class GrantConflictError(ValueError):
    """A grant with this id already exists."""


class GrantNotFoundError(KeyError):
    """No active grant with this id exists."""


def generate_token() -> str:
    """Generate a strong random token suitable for gateway or admin use."""

    return secrets.token_urlsafe(32)


@dataclass
class GatewayConfig:
    gateway_token: str
    admin_token: str
    workspace_id: str = "workspace"
    audit_db_path: str | Path = ":memory:"
    initial_policy: PolicySnapshot = field(default_factory=PolicySnapshot)
    package_gate_upstreams: Mapping[str, PackageGateUpstream] = field(default_factory=dict)
    allowed_destination_ports: frozenset[int] = frozenset({80, 443})
    allowed_http_methods: frozenset[str] = frozenset(
        {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
    )
    max_request_header_bytes: int = 32 * 1024
    max_request_body_bytes: int = 1024 * 1024
    max_response_header_bytes: int = 64 * 1024
    max_response_body_bytes: int = 8 * 1024 * 1024
    connect_timeout: float = 5.0
    io_timeout: float = 15.0
    tunnel_idle_timeout: float = 30.0
    web_rpm: int = 120
    package_rpm: int = 120
    flood_suspend_threshold: int = 5
    flood_suspend_seconds: float = 60.0
    allow_loopback_destinations_for_tests: bool = False
    trust_loopback_clients: bool = False
    blocked_registry_hosts: frozenset[str] = DEFAULT_BLOCKED_REGISTRY_HOSTS
    admin_max_header_bytes: int = 16 * 1024
    admin_max_body_bytes: int = 64 * 1024
    resolver: Optional[Callable[[str, int], Sequence[str]]] = None
    clock: Callable[[], float] = time.time


@dataclass(frozen=True)
class ProxyDecision:
    allowed: bool
    reason: Optional[str] = None
    message: str = ""
    status: Optional[int] = None
    connect_host: Optional[str] = None
    connect_port: Optional[int] = None
    route: Optional[str] = None
    grant_id: Optional[str] = None
    policy_version: int = 1
    retry_after: Optional[float] = None
    resolved_addresses: tuple[str, ...] = ()


def _sha256_token(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def _token_matches(token: str, expected_hash: bytes) -> bool:
    if not isinstance(token, str) or not token:
        return False
    return hmac.compare_digest(_sha256_token(token), expected_hash)


def _deny(
    reason: str,
    message: str,
    status: int,
    *,
    version: int,
    grant_id: Optional[str] = None,
    retry_after: Optional[float] = None,
) -> ProxyDecision:
    return ProxyDecision(
        allowed=False,
        reason=reason,
        message=message,
        status=status,
        grant_id=grant_id,
        policy_version=version,
        retry_after=retry_after,
    )


def _allow(
    *,
    version: int,
    route: str,
    connect_host: str,
    connect_port: int,
    grant_id: Optional[str] = None,
    resolved_addresses: Sequence[str] = (),
) -> ProxyDecision:
    return ProxyDecision(
        allowed=True,
        connect_host=connect_host,
        connect_port=connect_port,
        route=route,
        grant_id=grant_id,
        policy_version=version,
        resolved_addresses=tuple(resolved_addresses),
    )


def _unsafe_mirror_path(path: str) -> bool:
    if not isinstance(path, str) or not path.startswith("/"):
        return True
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in path):
        return True
    if "\\" in path:
        return True
    lowered = path.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered or "%00" in lowered:
        return True
    decoded = urllib.parse.unquote(path)
    if "\x00" in decoded or "\\" in decoded:
        return True
    segments = decoded.split("/")
    if "." in segments or ".." in segments:
        return True
    return False


class Gateway:
    """Single-workspace gateway policy/audit core.

    This object is transport-agnostic enough to unit test, and creates the
    forward proxy and admin HTTP servers via :meth:`create_proxy_server` and
    :meth:`create_admin_server`.
    """

    def __init__(self, config: GatewayConfig) -> None:
        if not isinstance(config.gateway_token, str) or not config.gateway_token:
            raise ValueError("gateway_token must be a non-empty string")
        if not isinstance(config.admin_token, str) or not config.admin_token:
            raise ValueError("admin_token must be a non-empty string")
        if config.gateway_token == config.admin_token:
            raise ValueError("gateway_token and admin_token must be different")
        if not isinstance(config.workspace_id, str) or not config.workspace_id.strip():
            raise ValueError("workspace_id must be a non-empty string")

        ports = frozenset(config.allowed_destination_ports)
        if not ports:
            raise ValueError("allowed_destination_ports must not be empty")
        for port in ports:
            if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
                raise ValueError("allowed_destination_ports contains an invalid port")
        methods = frozenset(config.allowed_http_methods)
        if not methods or any(not isinstance(m, str) or not m for m in methods):
            raise ValueError("allowed_http_methods must be a non-empty set of method names")

        for name in (
            "max_request_header_bytes",
            "max_request_body_bytes",
            "max_response_header_bytes",
            "max_response_body_bytes",
            "web_rpm",
            "package_rpm",
            "flood_suspend_threshold",
            "admin_max_header_bytes",
            "admin_max_body_bytes",
        ):
            value = getattr(config, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        for name in (
            "connect_timeout",
            "io_timeout",
            "tunnel_idle_timeout",
            "flood_suspend_seconds",
        ):
            value = getattr(config, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"{name} must be a positive number")

        upstreams: dict[str, PackageGateUpstream] = {}
        for key, upstream in dict(config.package_gate_upstreams).items():
            if not isinstance(upstream, PackageGateUpstream):
                raise PolicyValidationError(
                    "package_gate_upstreams values must be PackageGateUpstream instances"
                )
            if upstream.name != key:
                raise PolicyValidationError(
                    "package_gate_upstreams key must match PackageGateUpstream.name"
                )
            upstreams[key] = upstream

        normalized_policy = normalize_policy_snapshot(config.initial_policy, upstreams.keys())
        blocked = frozenset(
            normalize_host(host) for host in config.blocked_registry_hosts
        )

        self._gateway_token_hash = _sha256_token(config.gateway_token)
        self._admin_token_hash = _sha256_token(config.admin_token)
        self.workspace_id = config.workspace_id
        self._resolver = config.resolver or default_resolver
        self._clock = config.clock
        self._upstreams = upstreams
        self.config = dataclasses.replace(
            config,
            gateway_token="",
            admin_token="",
            initial_policy=normalized_policy,
            package_gate_upstreams=upstreams,
            allowed_destination_ports=ports,
            allowed_http_methods=methods,
            blocked_registry_hosts=blocked,
            resolver=None,
        )
        self.audit = AuditLog(config.audit_db_path)

        self._lock = threading.RLock()
        self._policy = normalized_policy
        self._policy_version = 1
        self._expired_grants: dict[str, Grant] = {}
        self._started_at = self._clock()
        self._web_bucket: TokenBucket = TokenBucket.from_rpm(self.config.web_rpm, self._started_at)
        self._package_bucket: TokenBucket = TokenBucket.from_rpm(
            self.config.package_rpm, self._started_at
        )
        self._grant_buckets: dict[str, TokenBucket] = {}
        self._grant_violations: dict[str, int] = {}
        self._suspended_grants: dict[str, float] = {}
        self._net_total = 0
        self._net_allowed = 0
        self._net_blocked = 0
        self._lane_counts: dict[str, int] = {}
        self._reason_counts: dict[str, int] = {}

    # ------------------------------------------------------------------
    # Token auth
    # ------------------------------------------------------------------
    def authenticate_gateway_token(self, token: str) -> bool:
        return _token_matches(token, self._gateway_token_hash)

    def authenticate_admin_token(self, token: str) -> bool:
        return _token_matches(token, self._admin_token_hash)

    def authenticate_proxy_header(self, header_value: Optional[str]) -> tuple[bool, str]:
        if not header_value or not header_value.strip():
            return False, "proxy_auth_required"
        parts = header_value.strip().split(None, 1)
        if len(parts) != 2:
            return False, "proxy_auth_invalid"
        scheme = parts[0].lower()
        credential = parts[1].strip()
        if scheme == "basic":
            try:
                decoded = base64.b64decode(credential, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return False, "proxy_auth_invalid"
            if ":" not in decoded:
                return False, "proxy_auth_invalid"
            _username, password = decoded.split(":", 1)
            if _token_matches(password, self._gateway_token_hash):
                return True, ""
            return False, "proxy_auth_invalid"
        if scheme == "bearer":
            if _token_matches(credential, self._gateway_token_hash):
                return True, ""
            return False, "proxy_auth_invalid"
        return False, "proxy_auth_invalid"

    def authenticate_admin_authorization(self, header_value: Optional[str]) -> bool:
        if not header_value:
            return False
        parts = header_value.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        return self.authenticate_admin_token(parts[1].strip())

    # ------------------------------------------------------------------
    # Policy mutations
    # ------------------------------------------------------------------
    def _append_grant_event_locked(
        self,
        *,
        event_type: str,
        action: str,
        grant_id: Optional[str] = None,
        detail: Optional[dict[str, Any]] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        self.audit.append(
            timestamp=self._clock() if timestamp is None else timestamp,
            event_type=event_type,
            action=action,
            workspace_id=self.workspace_id,
            lane="control",
            bytes=0,
            grant_id=grant_id,
            policy_version=self._policy_version,
            detail=detail or {},
        )

    def _reset_rate_state_locked(self, now: float) -> None:
        self._web_bucket = TokenBucket.from_rpm(self.config.web_rpm, now)
        self._package_bucket = TokenBucket.from_rpm(self.config.package_rpm, now)
        self._grant_buckets.clear()
        self._grant_violations.clear()
        self._suspended_grants.clear()

    def _cleanup_grant_state_locked(self, grant_id: str) -> None:
        self._grant_buckets.pop(grant_id, None)
        self._grant_violations.pop(grant_id, None)
        self._suspended_grants.pop(grant_id, None)

    def _sweep_expired_locked(self, now: float) -> list[Grant]:
        active: list[Grant] = []
        expired: list[Grant] = []
        for grant in self._policy.grants:
            if grant.expires_at <= now:
                expired.append(grant)
            else:
                active.append(grant)
        if not expired:
            return []
        self._policy = dataclasses.replace(self._policy, grants=tuple(active))
        self._policy_version += 1
        for grant in expired:
            self._expired_grants[grant.id] = grant
            self._cleanup_grant_state_locked(grant.id)
            self._append_grant_event_locked(
                event_type="grant_expired",
                action="expire",
                grant_id=grant.id,
                detail={"grant": grant.to_dict(), "expired_at": now},
                timestamp=now,
            )
        return expired

    def sweep_expired_grants(self, now: Optional[float] = None) -> list[Grant]:
        at = self._clock() if now is None else float(now)
        with self._lock:
            return self._sweep_expired_locked(at)

    def replace_policy(self, policy: PolicySnapshot) -> PolicySnapshot:
        normalized = normalize_policy_snapshot(policy, self._upstreams.keys())
        now = self._clock()
        with self._lock:
            self._sweep_expired_locked(now)
            old_map = {grant.id: grant for grant in self._policy.grants}
            new_map = {grant.id: grant for grant in normalized.grants}
            self._policy = normalized
            self._policy_version += 1
            self._expired_grants.clear()
            self._reset_rate_state_locked(now)

            for grant_id, old_grant in old_map.items():
                new_grant = new_map.get(grant_id)
                if new_grant is None:
                    self._append_grant_event_locked(
                        event_type="grant_revoked",
                        action="revoke",
                        grant_id=grant_id,
                        detail={"grant": old_grant.to_dict(), "reason": "policy_replaced"},
                    )
                elif new_grant != old_grant:
                    self._append_grant_event_locked(
                        event_type="grant_revoked",
                        action="revoke",
                        grant_id=grant_id,
                        detail={"grant": old_grant.to_dict(), "reason": "policy_replaced"},
                    )
                    self._append_grant_event_locked(
                        event_type="grant_installed",
                        action="install",
                        grant_id=grant_id,
                        detail={"grant": new_grant.to_dict()},
                    )
            for grant_id, new_grant in new_map.items():
                if grant_id not in old_map:
                    self._append_grant_event_locked(
                        event_type="grant_installed",
                        action="install",
                        grant_id=grant_id,
                        detail={"grant": new_grant.to_dict()},
                    )
            self._append_grant_event_locked(
                event_type="policy_updated",
                action="update",
                detail={
                    "web_enabled": normalized.web_enabled,
                    "package_mirror_count": len(normalized.package_mirrors),
                    "grant_count": len(normalized.grants),
                },
            )
        return normalized

    def install_grant(self, grant: Grant | dict[str, Any]) -> Grant:
        if isinstance(grant, Grant):
            normalized = parse_grant(grant.to_dict())
        else:
            normalized = parse_grant(grant)
        now = self._clock()
        with self._lock:
            self._sweep_expired_locked(now)
            if any(existing.id == normalized.id for existing in self._policy.grants):
                raise GrantConflictError(f"grant {normalized.id!r} already exists")
            self._expired_grants.pop(normalized.id, None)
            self._policy = dataclasses.replace(
                self._policy, grants=self._policy.grants + (normalized,)
            )
            self._policy_version += 1
            self._cleanup_grant_state_locked(normalized.id)
            self._append_grant_event_locked(
                event_type="grant_installed",
                action="install",
                grant_id=normalized.id,
                detail={"grant": normalized.to_dict()},
            )
        return normalized

    def revoke_grant(self, grant_id: str) -> Grant:
        if not isinstance(grant_id, str) or not grant_id:
            raise GrantNotFoundError("grant not found")
        now = self._clock()
        with self._lock:
            self._sweep_expired_locked(now)
            target: Optional[Grant] = None
            remaining: list[Grant] = []
            for grant in self._policy.grants:
                if grant.id == grant_id:
                    target = grant
                else:
                    remaining.append(grant)
            if target is None:
                raise GrantNotFoundError(f"grant {grant_id!r} not found")
            self._policy = dataclasses.replace(self._policy, grants=tuple(remaining))
            self._policy_version += 1
            self._cleanup_grant_state_locked(grant_id)
            self._append_grant_event_locked(
                event_type="grant_revoked",
                action="revoke",
                grant_id=grant_id,
                detail={"grant": target.to_dict(), "reason": "admin_revoke"},
            )
        return target

    def _reconcile_suspensions_locked(self, now: float) -> None:
        expired_suspensions = [
            grant_id
            for grant_id, until in self._suspended_grants.items()
            if now >= until
        ]
        for grant_id in expired_suspensions:
            self._suspended_grants.pop(grant_id, None)
            self._grant_buckets.pop(grant_id, None)
            self._grant_violations[grant_id] = 0

    def policy_dict(self) -> dict[str, Any]:
        self.sweep_expired_grants()
        with self._lock:
            return {
                "workspace_id": self.workspace_id,
                "policy_version": self._policy_version,
                "web_enabled": self._policy.web_enabled,
                "package_mirrors": [
                    mirror.to_dict() for mirror in self._policy.package_mirrors
                ],
                "grants": [grant.to_dict() for grant in self._policy.grants],
            }

    @property
    def policy_version(self) -> int:
        with self._lock:
            return self._policy_version

    # ------------------------------------------------------------------
    # Authorization
    # ------------------------------------------------------------------
    def _find_package_mirror(
        self, policy: PolicySnapshot, host: str, path: str
    ) -> Optional[Any]:
        candidates = [
            mirror
            for mirror in policy.package_mirrors
            if mirror.host == host and path_matches_prefix(path, mirror.path_prefix)
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda mirror: len(mirror.path_prefix))

    def _select_project_grant_locked(
        self,
        policy: PolicySnapshot,
        host: str,
        protocol: str,
        now: float,
        version: int,
        *,
        expired_candidates: Sequence[Grant] = (),
    ) -> tuple[Optional[Grant], Optional[ProxyDecision]]:
        matching = [grant for grant in policy.grants if grant.matches_host(host)]
        if not matching:
            if any(grant.matches_host(host) for grant in expired_candidates):
                return None, _deny(
                    "grant_expired",
                    "the project network grant for this destination has expired",
                    403,
                    version=version,
                )
            return None, _deny(
                "project_grant_required",
                "project code has no network grant for this destination",
                403,
                version=version,
            )
        protocol_matching = [
            grant for grant in matching if grant.allows_protocol(protocol)
        ]
        if not protocol_matching:
            return None, _deny(
                "grant_protocol_not_allowed",
                "the matching project grant does not allow this protocol",
                403,
                version=version,
            )

        suspended_until: Optional[float] = None
        rate_limited_retry: Optional[float] = None
        threshold = self.config.flood_suspend_threshold
        suspend_seconds = self.config.flood_suspend_seconds

        for grant in protocol_matching:
            until = self._suspended_grants.get(grant.id)
            if until is not None:
                if now < until:
                    suspended_until = until if suspended_until is None else max(suspended_until, until)
                    continue
                self._suspended_grants.pop(grant.id, None)
                self._grant_buckets.pop(grant.id, None)
                self._grant_violations[grant.id] = 0

            bucket = self._grant_buckets.get(grant.id)
            if bucket is None:
                bucket = TokenBucket.from_rpm(grant.rpm, now)
                self._grant_buckets[grant.id] = bucket
            allowed, retry_after = bucket.try_acquire(now)
            if allowed:
                self._grant_violations[grant.id] = 0
                return grant, None

            violations = self._grant_violations.get(grant.id, 0) + 1
            self._grant_violations[grant.id] = violations
            if violations >= threshold:
                suspended_until_time = now + suspend_seconds
                self._suspended_grants[grant.id] = suspended_until_time
                self._grant_buckets.pop(grant.id, None)
                self._append_grant_event_locked(
                    event_type="grant_suspended",
                    action="suspend",
                    grant_id=grant.id,
                    detail={
                        "until": suspended_until_time,
                        "violations": violations,
                        "rpm": grant.rpm,
                    },
                    timestamp=now,
                )
                suspended_until = (
                    suspended_until_time
                    if suspended_until is None
                    else max(suspended_until, suspended_until_time)
                )
            else:
                if rate_limited_retry is None:
                    rate_limited_retry = retry_after
                else:
                    rate_limited_retry = min(rate_limited_retry, retry_after)

        if suspended_until is not None:
            return None, _deny(
                "grant_suspended",
                "the project network grant is temporarily suspended after a request flood",
                429,
                version=version,
                retry_after=max(0.0, suspended_until - now),
            )
        if rate_limited_retry is not None:
            return None, _deny(
                "grant_rate_limited",
                "the project network grant request rate limit was exceeded",
                429,
                version=version,
                retry_after=rate_limited_retry,
            )
        return None, _deny(
            "grant_rate_limited",
            "the project network grant request rate limit was exceeded",
            429,
            version=version,
        )

    def authorize(
        self,
        *,
        lane: str,
        protocol: str,
        host: str,
        port: int,
        method: str = "GET",
        path: str = "/",
    ) -> ProxyDecision:
        """Evaluate policy for one request.

        DNS resolution happens outside the state lock and is performed once;
        the returned ``connect_host`` is the validated IP literal for direct
        web/project destinations (or the configured package gate upstream for a
        package mirror route).
        """

        if lane not in VALID_LANES:
            raise ValueError(f"unknown lane: {lane!r}")
        now = self._clock()
        cfg = self.config
        protocol = protocol.lower()

        with self._lock:
            self._sweep_expired_locked(now)
            policy = self._policy
            version = self._policy_version
            expired_snapshot = tuple(self._expired_grants.values())
            self._reconcile_suspensions_locked(now)

            if protocol not in ("http", "https"):
                return _deny(
                    "protocol_not_allowed",
                    "only http and https are supported",
                    403,
                    version=version,
                )
            if (
                isinstance(port, bool)
                or not isinstance(port, int)
                or not (1 <= port <= 65535)
                or port not in cfg.allowed_destination_ports
            ):
                return _deny(
                    "port_not_allowed",
                    "destination port is not allowed",
                    403,
                    version=version,
                )
            if not isinstance(host, str) or not host or host != host.strip():
                return _deny("invalid_host", "invalid destination host", 400, version=version)
            if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in host):
                return _deny("invalid_host", "invalid destination host", 400, version=version)
            normalized_host = normalize_host(host)
            if protocol == "http" and method not in cfg.allowed_http_methods:
                return _deny(
                    "method_not_allowed",
                    "HTTP method is not allowed",
                    405,
                    version=version,
                )

            selected_grant: Optional[Grant] = None
            connect_upstream: Optional[PackageGateUpstream] = None

            if lane == "web":
                if not policy.web_enabled:
                    return _deny(
                        "web_disabled",
                        "web access is disabled for this workspace",
                        403,
                        version=version,
                    )
                if host_matches_registry(normalized_host, cfg.blocked_registry_hosts):
                    return _deny(
                        "direct_registry_blocked",
                        "direct public package registry access is blocked; use the package mirror",
                        403,
                        version=version,
                    )
                allowed, retry_after = self._web_bucket.try_acquire(now)
                if not allowed:
                    return _deny(
                        "web_rate_limited",
                        "web request rate limit exceeded",
                        429,
                        version=version,
                        retry_after=retry_after,
                    )

            elif lane == "package":
                if protocol == "http" and _unsafe_mirror_path(path):
                    return _deny(
                        "invalid_package_path",
                        "package mirror request path is invalid",
                        403,
                        version=version,
                    )
                mirror = self._find_package_mirror(policy, normalized_host, path)
                if mirror is None:
                    if host_matches_registry(normalized_host, cfg.blocked_registry_hosts):
                        return _deny(
                            "direct_registry_blocked",
                            "direct public package registry access is blocked; use the package mirror",
                            403,
                            version=version,
                        )
                    return _deny(
                        "package_mirror_not_configured",
                        "no package mirror is configured for this destination",
                        403,
                        version=version,
                    )
                upstream = self._upstreams.get(mirror.upstream)
                if upstream is None:  # defensive; policy validation prevents this
                    return _deny(
                        "package_upstream_unavailable",
                        "configured package gate upstream is not available",
                        502,
                        version=version,
                    )
                allowed, retry_after = self._package_bucket.try_acquire(now)
                if not allowed:
                    return _deny(
                        "package_rate_limited",
                        "package mirror request rate limit exceeded",
                        429,
                        version=version,
                        retry_after=retry_after,
                    )
                connect_upstream = upstream

            else:  # project
                if host_matches_registry(normalized_host, cfg.blocked_registry_hosts):
                    return _deny(
                        "direct_registry_blocked",
                        "direct public package registry access is blocked; use the package mirror",
                        403,
                        version=version,
                    )
                selected_grant, denial = self._select_project_grant_locked(
                    policy,
                    normalized_host,
                    protocol,
                    now,
                    version,
                    expired_candidates=expired_snapshot,
                )
                if denial is not None:
                    return denial

        # Package mirror routes to trusted configured upstream, no public DNS.
        if lane == "package" and connect_upstream is not None:
            return _allow(
                version=version,
                route="package_mirror",
                connect_host=connect_upstream.host,
                connect_port=connect_upstream.port,
            )

        grant_id = selected_grant.id if selected_grant is not None else None
        try:
            resolved = resolve_destination(
                normalized_host,
                port,
                self._resolver,
                allow_loopback_for_tests=cfg.allow_loopback_destinations_for_tests,
            )
        except DestinationBlocked as exc:
            return _deny(
                exc.reason,
                exc.message,
                exc.status,
                version=version,
                grant_id=grant_id,
            )
        return _allow(
            version=version,
            route="direct",
            connect_host=resolved.ip,
            connect_port=port,
            grant_id=grant_id,
            resolved_addresses=resolved.addresses,
        )

    # ------------------------------------------------------------------
    # Audit and stats
    # ------------------------------------------------------------------
    def record_network(
        self,
        *,
        lane: str,
        action: str,
        reason: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
        method: Optional[str] = None,
        status: Optional[int] = None,
        bytes: int = 0,
        grant_id: Optional[str] = None,
        detail: Optional[dict[str, Any]] = None,
        policy_version: Optional[int] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        if action not in ("allow", "block"):
            raise ValueError("network audit action must be 'allow' or 'block'")
        safe_host = host[:253] if isinstance(host, str) else None
        safe_method = method[:32] if isinstance(method, str) else None
        safe_reason = reason[:128] if isinstance(reason, str) else reason
        safe_detail: dict[str, Any] = {}
        if detail:
            for key, value in detail.items():
                if isinstance(value, str) and len(value) > 512:
                    safe_detail[str(key)[:64]] = value[:512]
                else:
                    safe_detail[str(key)[:64]] = value
        with self._lock:
            version = self._policy_version if policy_version is None else policy_version
            self._net_total += 1
            if action == "allow":
                self._net_allowed += 1
            else:
                self._net_blocked += 1
            self._lane_counts[lane] = self._lane_counts.get(lane, 0) + 1
            if action == "block" and safe_reason:
                self._reason_counts[safe_reason] = (
                    self._reason_counts.get(safe_reason, 0) + 1
                )
            self.audit.append(
                timestamp=self._clock() if timestamp is None else timestamp,
                event_type="network",
                action=action,
                block_reason=safe_reason if action == "block" else None,
                workspace_id=self.workspace_id,
                lane=lane,
                host=safe_host,
                port=port,
                protocol=protocol,
                method=safe_method,
                status=status,
                bytes=max(0, int(bytes)),
                grant_id=grant_id,
                policy_version=version,
                detail=safe_detail,
            )

    def health(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": "ok",
                "workspace_id": self.workspace_id,
                "policy_version": self._policy_version,
            }

    def stats(self) -> dict[str, Any]:
        self.sweep_expired_grants()
        now = self._clock()
        with self._lock:
            self._reconcile_suspensions_locked(now)
            suspended = {
                grant_id: until
                for grant_id, until in self._suspended_grants.items()
                if until > now
            }
            return {
                "workspace_id": self.workspace_id,
                "uptime_seconds": max(0.0, now - self._started_at),
                "requests": {
                    "total": self._net_total,
                    "allowed": self._net_allowed,
                    "blocked": self._net_blocked,
                    "by_lane": dict(self._lane_counts),
                    "block_reasons": dict(self._reason_counts),
                },
                "policy": {
                    "version": self._policy_version,
                    "web_enabled": self._policy.web_enabled,
                    "package_mirror_count": len(self._policy.package_mirrors),
                    "active_grants": [grant.id for grant in self._policy.grants],
                    "expired_grants": sorted(self._expired_grants),
                    "suspended_grants": suspended,
                },
                "audit_events": self.audit.count(),
            }

    def tail_audit(self, after_seq: int = 0, limit: int = 100) -> dict[str, Any]:
        self.sweep_expired_grants()
        events = self.audit.tail(after_seq=after_seq, limit=limit)
        latest = self.audit.latest_seq()
        return {
            "events": [event.to_dict() for event in events],
            "next_after": events[-1].seq if events else max(0, after_seq),
            "latest_seq": latest,
        }

    # ------------------------------------------------------------------
    # Servers and lifecycle
    # ------------------------------------------------------------------
    def create_proxy_server(self, lane: str, host: str = "127.0.0.1", port: int = 0):
        if lane not in VALID_LANES:
            raise ValueError(f"unknown lane: {lane!r}")
        from .proxy import ProxyHTTPServer

        return ProxyHTTPServer((host, port), self, lane)

    def create_admin_server(self, host: str = "127.0.0.1", port: int = 0):
        import ipaddress
        import socket

        from .admin import AdminHTTPServer

        bind_host = host
        if bind_host == "localhost":
            bind_host = "127.0.0.1"
        try:
            ip = ipaddress.ip_address(bind_host)
        except ValueError as exc:
            raise ValueError(
                "admin server must bind to a loopback IP literal, 'localhost', or a unix socket"
            ) from exc
        if not ip.is_loopback:
            raise ValueError(
                "admin server may only bind to loopback addresses (use a unix socket for local IPC)"
            )
        if ip.version == 6:
            v6_cls = type(
                "AdminHTTPServerV6",
                (AdminHTTPServer,),
                {"address_family": socket.AF_INET6},
            )
            return v6_cls((bind_host, port), self)
        return AdminHTTPServer((bind_host, port), self)

    def create_admin_unix_server(self, path: str | Path):
        from .admin import AdminUnixHTTPServer

        return AdminUnixHTTPServer(path, self)

    def close(self) -> None:
        self.audit.close()


def wait_for_background_server(server) -> "object":
    """Start an HTTP server in a daemon thread and return the thread."""

    import threading

    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()
    return thread
