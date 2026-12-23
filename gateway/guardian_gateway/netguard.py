"""Destination resolution and public-address validation.

The gateway resolves a hostname once through an injectable resolver, validates
every returned address, and then connects to the validated IP literal.  This
avoids a second DNS lookup between validation and connection (DNS rebinding).
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence

Resolver = Callable[[str, int], Sequence[str]]

METADATA_ADDRESSES = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
BROADCAST_V4 = ipaddress.ip_address("255.255.255.255")


class DestinationBlocked(Exception):
    """A destination failed policy or address validation."""

    def __init__(self, reason: str, message: str, status: int = 403) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.status = status


@dataclass(frozen=True)
class ResolvedDestination:
    requested_host: str
    ip: str
    family: int
    addresses: tuple[str, ...]


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve via the OS resolver, returning unique address strings."""

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    seen: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        address = sockaddr[0]
        if address not in seen:
            seen.add(address)
            addresses.append(address)
    return addresses


def validate_ip_address(
    raw: str, *, allow_loopback_for_tests: bool = False
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate a single address, rejecting anything not globally routable.

    ``allow_loopback_for_tests`` is a deliberately named test-only escape hatch
    used to point requests at a loopback fake upstream.  It only permits
    loopback (127.0.0.0/8 and ::1); private, metadata, link-local, multicast,
    unspecified, broadcast, IPv4-mapped IPv6 and every other non-global address
    remain rejected.
    """

    if not isinstance(raw, str) or not raw.strip():
        raise DestinationBlocked(
            "destination_invalid",
            "resolver returned an invalid address",
            status=502,
        )
    candidate = raw.strip()
    # Scope identifiers on IPv6 link-local addresses are not globally routable.
    if "%" in candidate:
        raise DestinationBlocked(
            "destination_non_global",
            "scoped IPv6 addresses are not allowed",
        )
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise DestinationBlocked(
            "destination_invalid",
            "resolver returned an invalid address",
            status=502,
        ) from exc

    # IPv4-mapped IPv6 is rejected unconditionally, including the loopback
    # test override, because it is a classic filter-bypass shape.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise DestinationBlocked(
            "destination_ipv4_mapped",
            "IPv4-mapped IPv6 addresses are not allowed",
        )

    if ip in METADATA_ADDRESSES:
        raise DestinationBlocked(
            "destination_metadata",
            "cloud metadata addresses are not allowed",
        )

    if ip.is_loopback:
        if allow_loopback_for_tests:
            return ip
        raise DestinationBlocked(
            "destination_loopback",
            "loopback destinations are not allowed",
        )

    if ip.is_unspecified:
        raise DestinationBlocked(
            "destination_unspecified",
            "unspecified addresses are not allowed",
        )

    if ip.is_multicast:
        raise DestinationBlocked(
            "destination_multicast",
            "multicast addresses are not allowed",
        )

    if ip == BROADCAST_V4:
        raise DestinationBlocked(
            "destination_broadcast",
            "broadcast addresses are not allowed",
        )

    if ip.is_link_local:
        raise DestinationBlocked(
            "destination_link_local",
            "link-local addresses are not allowed",
        )

    if ip.is_private:
        raise DestinationBlocked(
            "destination_private",
            "private addresses are not allowed",
        )

    if not ip.is_global:
        raise DestinationBlocked(
            "destination_non_global",
            "destination is not globally routable",
        )

    # This core is IPv4-only for proxied destination traffic.  IPv6 is not
    # proxied by the workspace network architecture.
    if isinstance(ip, ipaddress.IPv6Address):
        raise DestinationBlocked(
            "destination_ipv6_unsupported",
            "IPv6 destinations are not proxied by this gateway",
        )

    return ip


def resolve_destination(
    host: str,
    port: int,
    resolver: Optional[Resolver] = None,
    *,
    allow_loopback_for_tests: bool = False,
) -> ResolvedDestination:
    """Resolve and validate a destination, returning the IP to connect to."""

    if not isinstance(host, str) or not host or host != host.strip():
        raise DestinationBlocked("destination_invalid", "invalid destination host")
    if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in host):
        raise DestinationBlocked("destination_invalid", "invalid destination host")
    normalized = host.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized:
        raise DestinationBlocked("destination_invalid", "invalid destination host")

    # Local-only names are rejected without touching DNS in production.  The
    # test override permits "localhost" to reach the loopback fake upstream.
    if normalized == "localhost" or normalized.endswith(".localhost"):
        if not allow_loopback_for_tests:
            raise DestinationBlocked(
                "destination_loopback",
                "loopback destinations are not allowed",
            )
    if normalized.endswith(".local"):
        raise DestinationBlocked(
            "destination_local",
            "mDNS/local-domain destinations are not allowed",
        )
    if normalized in METADATA_HOSTNAMES or normalized.endswith(".metadata.google.internal"):
        raise DestinationBlocked(
            "destination_metadata",
            "cloud metadata hostnames are not allowed",
        )

    literal_ip: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
    try:
        literal_ip = ipaddress.ip_address(normalized)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        raw_addresses = [str(literal_ip)]
    else:
        active_resolver: Resolver = resolver or default_resolver
        try:
            raw_addresses = list(active_resolver(normalized, port))
        except (OSError, UnicodeError) as exc:
            raise DestinationBlocked(
                "dns_failure",
                f"could not resolve destination: {exc}",
                status=502,
            ) from exc
        if not raw_addresses:
            raise DestinationBlocked(
                "dns_failure",
                "resolver returned no addresses",
                status=502,
            )

    validated: list[str] = []
    for raw in raw_addresses:
        ip = validate_ip_address(
            raw, allow_loopback_for_tests=allow_loopback_for_tests
        )
        validated.append(str(ip))
    chosen = validated[0]
    family = socket.AF_INET6 if ":" in chosen else socket.AF_INET
    return ResolvedDestination(
        requested_host=normalized,
        ip=chosen,
        family=family,
        addresses=tuple(validated),
    )


def _parse_ip_literal(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def connect_tcp(
    host: str,
    port: int,
    connect_timeout: float,
    io_timeout: Optional[float] = None,
) -> socket.socket:
    """Open a TCP socket.

    IP literals (the validated addresses from :func:`resolve_destination`) are
    connected directly without any resolver call.  Hostnames are only used for
    operator-configured package gate upstreams.
    """

    ip = _parse_ip_literal(host)
    if ip is not None:
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(connect_timeout)
        try:
            if family == socket.AF_INET6:
                sock.connect((str(ip), port, 0, 0))
            else:
                sock.connect((str(ip), port))
        except BaseException:
            sock.close()
            raise
        if io_timeout is not None:
            sock.settimeout(io_timeout)
        return sock

    sock = socket.create_connection((host, port), timeout=connect_timeout)
    if io_timeout is not None:
        sock.settimeout(io_timeout)
    return sock


def unique_addresses(addresses: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for address in addresses:
        if address not in seen:
            seen.add(address)
            result.append(address)
    return result
