"""Pure-data helpers for wiring this mirror behind a Guardian Workspaces gateway.

These helpers do not import the gateway package (the packages are deployed
independently); they return plain dictionaries matching
``guardian_gateway.GatewayConfig`` inputs and Docker/containerd snippets.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_mirror_host(host: str) -> bool:
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    normalized = host.lower().rstrip(".")
    if normalized in {"localhost"} or normalized.endswith((".localhost", ".local")):
        return False
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        return False
    labels = normalized.split(".")
    if not labels or len(labels) > 127:
        return False
    if any(label.isdigit() for label in labels) and all(label.isdigit() for label in labels):
        return False
    return all(_LABEL_RE.fullmatch(label) for label in labels)


def gateway_integration_config(
    *,
    mirror_host: str = "mirror.workspace.test",
    path_prefix: str = "/v2",
    upstream_name: str = "registry-mirror",
    upstream_host: str = "127.0.0.1",
    upstream_port: int = 8800,
) -> dict[str, Any]:
    """Return the package mirror route and PackageGateUpstream values to use."""

    if not _valid_mirror_host(mirror_host):
        raise ValueError("mirror_host must be a DNS hostname, not an IP, URL or wildcard")
    if not isinstance(path_prefix, str) or not path_prefix.startswith("/") or "?" in path_prefix or ".." in path_prefix.split("/"):
        raise ValueError("path_prefix must be an absolute path prefix")
    if not isinstance(upstream_name, str) or not upstream_name:
        raise ValueError("upstream_name must be non-empty")
    if not isinstance(upstream_host, str) or not upstream_host:
        raise ValueError("upstream_host must be non-empty")
    if isinstance(upstream_port, bool) or not isinstance(upstream_port, int) or not (1 <= upstream_port <= 65535):
        raise ValueError("upstream_port must be between 1 and 65535")
    return {
        "package_gate_upstream": {
            "name": upstream_name,
            "host": upstream_host,
            "port": upstream_port,
        },
        "package_mirrors": [
            {
                "host": mirror_host,
                "path_prefix": path_prefix,
                "upstream": upstream_name,
            }
        ],
    }


def docker_registry_mirror_config(mirror_url: str = "http://127.0.0.1:8800") -> dict[str, Any]:
    if not isinstance(mirror_url, str) or not mirror_url.startswith(("http://", "https://")):
        raise ValueError("mirror_url must be an http(s) URL")
    return {
        "registry-mirrors": [mirror_url],
        "insecure-registries": [mirror_url.split("://", 1)[1].rstrip("/")],
    }


def containerd_registry_mirror_config(
    mirror_url: str = "http://127.0.0.1:8800", *, registry: str = "docker.io"
) -> str:
    if not isinstance(mirror_url, str) or not mirror_url.startswith(("http://", "https://")):
        raise ValueError("mirror_url must be an http(s) URL")
    if not isinstance(registry, str) or not registry:
        raise ValueError("registry must be non-empty")
    return (
        "version = 2\n"
        "[plugins.\"io.containerd.grpc.v1.cri\".registry.mirrors]\n"
        f"  [plugins.\"io.containerd.grpc.v1.cri\".registry.mirrors.\"{registry}\"]\n"
        f"    endpoint = [\"{mirror_url}\"]\n"
    )
