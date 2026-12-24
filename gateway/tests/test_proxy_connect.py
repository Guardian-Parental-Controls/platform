"""CONNECT tunnel tests: auth, policy deny, port allowlist and opaque relay."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

import pytest

from guardian_gateway import PolicySnapshot
from tests.helpers import (
    FakeClock,
    audit_events,
    connect_request,
    make_gateway,
    recv_exact,
    running_proxy,
    running_tunnel_server,
    wait_for_events,
)


@dataclass
class ConnectEnv:
    gateway: Any
    clock: FakeClock
    tunnel: Any
    tunnel_port: int
    proxy_port: int


@contextlib.contextmanager
def connect_env(
    tmp_path: Path,
    *,
    web_enabled: bool = True,
    resolver: Optional[Callable[[str, int], list[str]]] = None,
    gateway_kwargs: Optional[dict[str, Any]] = None,
) -> Iterator[ConnectEnv]:
    gw_kwargs = dict(gateway_kwargs or {})
    with running_tunnel_server() as (tunnel, tunnel_port, _thread):
        policy = gw_kwargs.pop("policy", PolicySnapshot(web_enabled=web_enabled))
        clock = gw_kwargs.pop("clock", FakeClock())
        active_resolver = resolver or (lambda host, port: ["127.0.0.1"])
        params: dict[str, Any] = {
            "resolver": active_resolver,
            "allow_loopback_destinations_for_tests": True,
            "allowed_destination_ports": frozenset({443, tunnel_port}),
        }
        params.update(gw_kwargs)
        gateway = make_gateway(tmp_path, policy=policy, clock=clock, **params)
        try:
            with running_proxy(gateway, "web") as (_server, proxy_port, _thread2):
                yield ConnectEnv(
                    gateway=gateway,
                    clock=clock,
                    tunnel=tunnel,
                    tunnel_port=tunnel_port,
                    proxy_port=proxy_port,
                )
        finally:
            gateway.close()


def test_connect_denied_when_web_disabled(tmp_path: Path) -> None:
    with connect_env(tmp_path, web_enabled=False) as env:
        sock, status, _headers, _leftover = connect_request(
            env.proxy_port, f"public.example:{env.tunnel_port}"
        )
        sock.close()
        assert status == 403
        assert env.tunnel.received == []
        event = audit_events(env.gateway)[-1]
        assert event["event_type"] == "network"
        assert event["action"] == "block"
        assert event["block_reason"] == "web_disabled"
        assert event["lane"] == "web"
        assert event["protocol"] == "https"
        assert event["method"] == "CONNECT"
        assert event["status"] == 403
        assert event["bytes"] == 0


def test_connect_port_not_in_allowlist(tmp_path: Path) -> None:
    with connect_env(
        tmp_path, gateway_kwargs={"allowed_destination_ports": frozenset({443})}
    ) as env:
        sock, status, _headers, _leftover = connect_request(
            env.proxy_port, f"public.example:{env.tunnel_port}"
        )
        sock.close()
        assert status == 403
        assert env.tunnel.received == []
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "port_not_allowed"
        assert event["status"] == 403


def test_connect_happy_path_opaque_tunnel(tmp_path: Path) -> None:
    with connect_env(tmp_path) as env:
        sock, status, _headers, leftover = connect_request(
            env.proxy_port, f"public.example:{env.tunnel_port}"
        )
        assert status == 200
        assert leftover == b""

        first = b"fake-tls-clienthello\x00\x01\x02"
        sock.sendall(first)
        assert recv_exact(sock, len(first)) == first

        second = b"application-bytes-after-handshake"
        sock.sendall(second)
        assert recv_exact(sock, len(second)) == second
        sock.close()

        events = wait_for_events(
            env.gateway,
            lambda items: any(
                e["event_type"] == "network"
                and e["action"] == "allow"
                and e["method"] == "CONNECT"
                for e in items
            ),
        )
        allow = [
            e
            for e in events
            if e["event_type"] == "network" and e["method"] == "CONNECT"
        ]
        assert len(allow) == 1
        event = allow[0]
        assert event["action"] == "allow"
        assert event["block_reason"] is None
        assert event["lane"] == "web"
        assert event["protocol"] == "https"
        assert event["host"] == "public.example"
        assert event["port"] == env.tunnel_port
        assert event["status"] == 200
        assert event["bytes"] >= len(first) + len(second)

        # Tunnel bytes are opaque and unchanged in both directions.
        assert first in b"".join(env.tunnel.received)
        assert second in b"".join(env.tunnel.received)


def test_connect_requires_proxy_auth(tmp_path: Path) -> None:
    with connect_env(tmp_path) as env:
        sock, status, headers, _leftover = connect_request(
            env.proxy_port, f"public.example:{env.tunnel_port}", token=None
        )
        sock.close()
        assert status == 407
        assert "Basic" in headers.get("proxy-authenticate", "")
        assert env.tunnel.received == []
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "proxy_auth_required"
        assert event["protocol"] == "https"
        assert event["method"] == "CONNECT"


def test_connect_rejects_private_destination(tmp_path: Path) -> None:
    with connect_env(
        tmp_path,
        resolver=lambda host, port: ["10.0.0.7"],
        gateway_kwargs={"allow_loopback_destinations_for_tests": False},
    ) as env:
        sock, status, _headers, _leftover = connect_request(
            env.proxy_port, f"secret.example:{env.tunnel_port}"
        )
        sock.close()
        assert status == 403
        assert env.tunnel.received == []
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "destination_private"


def test_connect_rejects_metadata_and_mapped_addresses(tmp_path: Path) -> None:
    with connect_env(
        tmp_path,
        resolver=lambda host, port: (
            ["169.254.169.254"] if host == "meta.example" else ["::ffff:127.0.0.1"]
        ),
        gateway_kwargs={"allow_loopback_destinations_for_tests": False},
    ) as env:
        for host, expected in (
            ("meta.example", "destination_metadata"),
            ("mapped.example", "destination_ipv4_mapped"),
        ):
            sock, status, _headers, _leftover = connect_request(
                env.proxy_port, f"{host}:{env.tunnel_port}"
            )
            sock.close()
            assert status == 403
            event = audit_events(env.gateway)[-1]
            assert event["block_reason"] == expected


def test_connect_rejects_malformed_authority(tmp_path: Path) -> None:
    with connect_env(tmp_path) as env:
        for authority in ("public.example", "public.example:", "http://public.example:443"):
            sock, status, _headers, _leftover = connect_request(env.proxy_port, authority)
            sock.close()
            assert status == 400
            event = audit_events(env.gateway)[-1]
            assert event["action"] == "block"
            assert event["block_reason"] == "invalid_target"
        assert env.tunnel.received == []
