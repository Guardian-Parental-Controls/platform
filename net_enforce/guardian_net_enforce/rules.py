"""Pure nftables ruleset generation and syntax validation."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .config import validate_dns_servers, validate_ipv4, validate_ports
from .errors import NetworkEnforceError

TABLE_NAME = "guardian_net"


def _address_expr(addresses: list[str], suffix: str) -> str:
    if len(addresses) == 1:
        daddr = addresses[0]
    else:
        daddr = "{ " + ", ".join(addresses) + " }"
    return f"ip daddr {daddr} {suffix}"


def _port_expr(protocol: str, ports: tuple[int, ...]) -> str:
    if len(ports) == 1:
        return f"{protocol} dport {ports[0]}"
    joined = ", ".join(str(port) for port in ports)
    return f"{protocol} dport {{ {joined} }}"


def network_rules(
    gateway_host: str,
    gateway_ports: tuple[int, ...] = (80, 443, 8080),
    dns_servers: tuple[str, ...] = (),
    allow_icmp: bool = False,
) -> str:
    """Return a complete atomic nftables script for the gateway-only policy.

    This function is pure: it only renders validated values into nft syntax and
    never executes anything. The script atomically replaces the dedicated
    ``inet guardian_net`` table (add/delete/recreate in one netlink batch) and
    leaves unrelated tables untouched. Every hook has a default drop policy.
    """

    gateway = validate_ipv4(gateway_host, field="gateway_host")
    ports = validate_ports(gateway_ports)
    dns = validate_dns_servers(dns_servers)
    if not isinstance(allow_icmp, bool):
        raise NetworkEnforceError("allow_icmp must be a boolean.")

    dns_targets: list[str] = [gateway]
    for server in dns:
        if server not in dns_targets:
            dns_targets.append(server)

    lines: list[str] = [
        f"add table inet {TABLE_NAME}",
        f"delete table inet {TABLE_NAME}",
        f"table inet {TABLE_NAME} {{",
        "    chain input {",
        "        type filter hook input priority filter; policy drop;",
        '        iifname "lo" accept',
        "        ct state established,related accept",
        "        counter drop",
        "    }",
        "    chain output {",
        "        type filter hook output priority filter; policy drop;",
        '        oifname "lo" accept',
        "        ct state established,related accept",
        f"        {_address_expr([gateway], _port_expr('tcp', ports))} accept",
        f"        {_address_expr(dns_targets, 'udp dport 53')} accept",
        f"        {_address_expr(dns_targets, 'tcp dport 53')} accept",
    ]
    if allow_icmp:
        lines.append(f"        ip daddr {gateway} ip protocol icmp accept")
    lines.extend(
        [
            "        counter drop",
            "    }",
            "    chain forward {",
            "        type filter hook forward priority filter; policy drop;",
            "        counter drop",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def validate_nft_syntax(
    rules: str,
    nft_path: Path | str,
    *,
    nsenter_path: Path | str | None = None,
    holder_pid: int | None = None,
    timeout: float = 15.0,
) -> None:
    """Validate an nftables script with ``nft -c -f -`` without committing it.

    When ``holder_pid`` is given the check is executed inside that workspace
    namespace through ``nsenter --target PID --user --net
    --preserve-credentials``. The script is fed on stdin and no shell is used.
    """

    if not isinstance(rules, str) or not rules.strip():
        raise NetworkEnforceError("nftables rules must be a non-empty string.")
    if not isinstance(nft_path, (str, os.PathLike)):
        raise NetworkEnforceError("nft_path must be a path.")
    nft = str(Path(nft_path))
    if not Path(nft).is_absolute() or not Path(nft).is_file():
        raise NetworkEnforceError(f"nft_path must be an existing absolute file: {nft}")
    if holder_pid is not None:
        if isinstance(holder_pid, bool) or not isinstance(holder_pid, int) or holder_pid <= 0:
            raise NetworkEnforceError("holder_pid must be a positive integer.")
        if nsenter_path is None:
            raise NetworkEnforceError("nsenter_path is required when holder_pid is set.")
        nsenter = str(Path(nsenter_path))
        if not Path(nsenter).is_absolute() or not Path(nsenter).is_file():
            raise NetworkEnforceError(f"nsenter_path must be an existing absolute file: {nsenter}")
        argv = [
            nsenter,
            "--target",
            str(holder_pid),
            "--user",
            "--net",
            "--preserve-credentials",
            nft,
            "-c",
            "-f",
            "-",
        ]
    else:
        argv = [nft, "-c", "-f", "-"]

    try:
        completed = subprocess.run(
            argv,
            input=rules.encode("utf-8"),
            capture_output=True,
            timeout=float(timeout),
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise NetworkEnforceError("nft syntax validation timed out.") from exc
    except OSError as exc:
        raise NetworkEnforceError(f"Could not execute nft validation: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or b"").decode("utf-8", "replace").strip()
        if len(detail) > 500:
            detail = detail[-500:]
        raise NetworkEnforceError(f"nftables syntax validation failed: {detail or 'unknown error'}")
