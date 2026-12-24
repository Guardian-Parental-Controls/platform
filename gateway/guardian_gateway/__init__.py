"""Guardian Workspaces per-workspace network gateway core.

This package implements the single-workspace HTTP(S) forward proxy, lane
policy, durable append-only SQLite audit log and local admin API.  It does not
implement OS-level egress containment or TLS interception; see README.md.
"""

from .audit import AuditEvent, AuditLog
from .gateway import (
    Gateway,
    GatewayConfig,
    GrantConflictError,
    GrantNotFoundError,
    ProxyDecision,
    generate_token,
    wait_for_background_server,
)
from .netguard import (
    DestinationBlocked,
    ResolvedDestination,
    connect_tcp,
    default_resolver,
    resolve_destination,
    validate_ip_address,
)
from .policy import (
    DEFAULT_BLOCKED_REGISTRY_HOSTS,
    VALID_LANES,
    Grant,
    GrantDestination,
    PackageGateUpstream,
    PackageMirror,
    PolicySnapshot,
    PolicyValidationError,
    parse_grant,
    parse_policy,
)
from .ratelimit import TokenBucket

__all__ = [
    "AuditEvent",
    "AuditLog",
    "DEFAULT_BLOCKED_REGISTRY_HOSTS",
    "DestinationBlocked",
    "Gateway",
    "GatewayConfig",
    "Grant",
    "GrantConflictError",
    "GrantDestination",
    "GrantNotFoundError",
    "PackageGateUpstream",
    "PackageMirror",
    "PolicySnapshot",
    "PolicyValidationError",
    "ProxyDecision",
    "ResolvedDestination",
    "TokenBucket",
    "VALID_LANES",
    "connect_tcp",
    "default_resolver",
    "generate_token",
    "parse_grant",
    "parse_policy",
    "resolve_destination",
    "validate_ip_address",
    "wait_for_background_server",
]
