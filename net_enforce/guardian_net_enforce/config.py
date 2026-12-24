"""Configuration and input validation for guardian_net_enforce."""

from __future__ import annotations

import ipaddress
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .errors import NetworkEnforceError
from .fs import ensure_private_dir

PUBLIC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

DEFAULT_GATEWAY_PORTS = (80, 443, 8080)
DEFAULT_GATEWAY_HOST = "10.0.2.2"
DEFAULT_UNSHARE_PATH = "/usr/bin/unshare"
DEFAULT_PASTA_PATH = "/usr/bin/pasta"
DEFAULT_NFT_PATH = "/usr/bin/nft"
DEFAULT_NSENTER_PATH = "/usr/bin/nsenter"


def validate_public_id(public_id: object) -> str:
    if not isinstance(public_id, str) or not PUBLIC_ID_RE.match(public_id):
        raise NetworkEnforceError(
            "Workspace public_id must be 1-128 characters of [A-Za-z0-9._-] "
            "and start with an alphanumeric character."
        )
    if public_id in {".", ".."} or ".." in public_id:
        raise NetworkEnforceError("Workspace public_id must not contain path traversal segments.")
    return public_id


def validate_ipv4(value: object, *, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise NetworkEnforceError(f"{field} must be a plain IPv4 address, not a hostname.")
    try:
        address = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise NetworkEnforceError(f"{field} must be an IPv4 address: {value!r}") from exc
    if address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
        raise NetworkEnforceError(f"{field} must be a usable unicast IPv4 address: {value!r}")
    return str(address)


def validate_ports(ports: object, *, field: str = "gateway_ports") -> tuple[int, ...]:
    if isinstance(ports, (str, bytes)) or ports is None:
        raise NetworkEnforceError(f"{field} must be a non-empty iterable of TCP ports.")
    try:
        items = list(ports)  # type: ignore[arg-type]
    except TypeError as exc:
        raise NetworkEnforceError(f"{field} must be a non-empty iterable of TCP ports.") from exc
    if not items:
        raise NetworkEnforceError(f"{field} must contain at least one TCP port.")
    result: list[int] = []
    for port in items:
        if isinstance(port, bool) or not isinstance(port, int):
            raise NetworkEnforceError(f"{field} entries must be integers in 1..65535.")
        if not 1 <= port <= 65535:
            raise NetworkEnforceError(f"{field} entries must be in 1..65535: {port}")
        if port not in result:
            result.append(port)
    return tuple(result)


def validate_dns_servers(servers: object) -> tuple[str, ...]:
    if isinstance(servers, (str, bytes)) or servers is None:
        raise NetworkEnforceError("dns_servers must be an iterable of IPv4 addresses.")
    try:
        items = list(servers)  # type: ignore[arg-type]
    except TypeError as exc:
        raise NetworkEnforceError("dns_servers must be an iterable of IPv4 addresses.") from exc
    result: list[str] = []
    for index, server in enumerate(items):
        canonical = validate_ipv4(server, field=f"dns_servers[{index}]")
        if canonical not in result:
            result.append(canonical)
    return tuple(result)


def _validate_executable(value: object, *, field: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise NetworkEnforceError(f"{field} must be an absolute executable path.")
    path = Path(value)
    if not path.is_absolute():
        raise NetworkEnforceError(f"{field} must be an absolute path: {path}")
    try:
        exists = path.exists()
        is_file = path.is_file()
    except OSError as exc:
        raise NetworkEnforceError(f"{field} could not be inspected: {path}: {exc}") from exc
    if not exists or not is_file:
        raise NetworkEnforceError(f"{field} must be an existing executable file: {path}")
    if not os.access(path, os.X_OK):
        raise NetworkEnforceError(f"{field} is not executable: {path}")
    return path


@dataclass(frozen=True)
class NetEnforceConfig:
    """Explicit configuration for rootless per-workspace network enforcement.

    ``gateway_host`` is the IPv4 address that pasta assigns to the guest-facing
    gateway and translates to the host loopback interface. It is never a
    hostname. ``dns_servers`` is an optional tuple of IPv4 resolvers; the
    gateway address itself is always permitted for DNS so pasta's built-in
    forwarder can be used.
    """

    state_dir: Path
    gateway_ports: tuple[int, ...] = DEFAULT_GATEWAY_PORTS
    gateway_host: str = DEFAULT_GATEWAY_HOST
    dns_servers: tuple[str, ...] = ()
    unshare_path: Path = Path(DEFAULT_UNSHARE_PATH)
    pasta_path: Path = Path(DEFAULT_PASTA_PATH)
    nft_path: Path = Path(DEFAULT_NFT_PATH)
    nsenter_path: Path = Path(DEFAULT_NSENTER_PATH)
    allow_icmp: bool = False
    command_timeout: float = 15.0

    def __post_init__(self) -> None:
        if not isinstance(self.state_dir, (str, os.PathLike)) or not os.fspath(self.state_dir):
            raise NetworkEnforceError("state_dir must be a directory path.")
        raw_state = Path(self.state_dir).expanduser()
        if not raw_state.is_absolute():
            raw_state = Path(os.path.abspath(raw_state))
        state_dir = ensure_private_dir(raw_state, create=True, parents=True)
        object.__setattr__(self, "state_dir", state_dir)

        object.__setattr__(self, "gateway_ports", validate_ports(self.gateway_ports))
        object.__setattr__(
            self,
            "gateway_host",
            validate_ipv4(self.gateway_host, field="gateway_host"),
        )
        object.__setattr__(self, "dns_servers", validate_dns_servers(self.dns_servers))
        object.__setattr__(
            self,
            "unshare_path",
            _validate_executable(self.unshare_path, field="unshare_path"),
        )
        object.__setattr__(
            self,
            "pasta_path",
            _validate_executable(self.pasta_path, field="pasta_path"),
        )
        object.__setattr__(
            self,
            "nft_path",
            _validate_executable(self.nft_path, field="nft_path"),
        )
        object.__setattr__(
            self,
            "nsenter_path",
            _validate_executable(self.nsenter_path, field="nsenter_path"),
        )
        if not isinstance(self.allow_icmp, bool):
            raise NetworkEnforceError("allow_icmp must be a boolean.")
        if (
            isinstance(self.command_timeout, bool)
            or not isinstance(self.command_timeout, (int, float))
            or not math.isfinite(self.command_timeout)
            or self.command_timeout <= 0
        ):
            raise NetworkEnforceError("command_timeout must be a positive finite number.")
        object.__setattr__(self, "command_timeout", float(self.command_timeout))
