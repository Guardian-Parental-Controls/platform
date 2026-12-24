"""Package lane tests: mirror routing, direct registry deny and bounded rate."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

from guardian_gateway import (
    PackageGateUpstream,
    PackageMirror,
    PolicySnapshot,
)
from tests.helpers import (
    FakeClock,
    audit_events,
    connect_request,
    header_value,
    make_gateway,
    proxy_http_request,
    recv_exact,
    running_http_upstream,
    running_proxy,
    running_tunnel_server,
    wait_for_events,
)


@dataclass
class PackageEnv:
    gateway: Any
    clock: FakeClock
    gate: Any
    gate_port: int
    proxy_port: int


@contextlib.contextmanager
def package_env(
    tmp_path: Path,
    *,
    gateway_kwargs: Optional[dict[str, Any]] = None,
    mirrors: Optional[tuple[PackageMirror, ...]] = None,
    gate_body: bytes = b"gate-response",
) -> Iterator[PackageEnv]:
    gw_kwargs = dict(gateway_kwargs or {})
    with running_http_upstream() as (gate, gate_port, _thread):
        gate.response_body = gate_body
        policy = gw_kwargs.pop(
            "policy",
            PolicySnapshot(
                web_enabled=True,
                package_mirrors=mirrors
                or (
                    PackageMirror(
                        host="mirror.workspace.test",
                        path_prefix="/simple",
                        upstream="gate",
                    ),
                ),
            ),
        )
        clock = gw_kwargs.pop("clock", FakeClock())

        def no_resolver(host: str, port: int) -> list[str]:
            raise AssertionError("package mirror routing must not call the public resolver")

        params: dict[str, Any] = {
            "package_gate_upstreams": {
                "gate": PackageGateUpstream(name="gate", host="127.0.0.1", port=gate_port)
            },
            "resolver": no_resolver,
        }
        params.update(gw_kwargs)
        gateway = make_gateway(tmp_path, policy=policy, clock=clock, **params)
        try:
            with running_proxy(gateway, "package") as (_server, proxy_port, _thread2):
                yield PackageEnv(
                    gateway=gateway,
                    clock=clock,
                    gate=gate,
                    gate_port=gate_port,
                    proxy_port=proxy_port,
                )
        finally:
            gateway.close()


def test_package_mirror_routes_to_configured_gate(tmp_path: Path) -> None:
    with package_env(tmp_path) as env:
        status, headers, body = proxy_http_request(
            env.proxy_port,
            "GET",
            "http://mirror.workspace.test/simple/requests/?q=1",
        )
        assert status == 200
        assert body == b"gate-response"
        assert headers.get("connection") == "close"
        assert len(env.gate.records) == 1
        record = env.gate.records[0]
        assert record["method"] == "GET"
        assert record["path"] == "/simple/requests/?q=1"
        assert header_value(record, "Host") == "mirror.workspace.test"
        assert header_value(record, "Proxy-Authorization") is None

        event = audit_events(env.gateway)[-1]
        assert event["event_type"] == "network"
        assert event["action"] == "allow"
        assert event["lane"] == "package"
        assert event["protocol"] == "http"
        assert event["host"] == "mirror.workspace.test"
        assert event["status"] == 200
        assert event["bytes"] == len(b"gate-response")
        assert event["detail"]["route"] == "package_mirror"


def test_package_lane_blocks_direct_registry_and_unconfigured_hosts(tmp_path: Path) -> None:
    with package_env(tmp_path) as env:
        cases = [
            ("http://pypi.org/simple/requests/", "direct_registry_blocked"),
            ("http://files.pythonhosted.org/packages/ab/cd/pkg.whl", "direct_registry_blocked"),
            ("http://registry.npmjs.org/lodash", "direct_registry_blocked"),
            ("http://example.com/simple/requests/", "package_mirror_not_configured"),
            ("http://mirror.workspace.test/other/requests/", "package_mirror_not_configured"),
            ("http://mirror.workspace.test/simplex/requests/", "package_mirror_not_configured"),
        ]
        for target, reason in cases:
            status, _headers, _body = proxy_http_request(env.proxy_port, "GET", target)
            assert status == 403, target
            event = audit_events(env.gateway)[-1]
            assert event["action"] == "block"
            assert event["block_reason"] == reason
            assert event["lane"] == "package"
            assert event["status"] == 403
        assert env.gate.records == []

        # CONNECT to a public registry is blocked too.
        sock, status, _headers, _leftover = connect_request(env.proxy_port, "pypi.org:443")
        sock.close()
        assert status == 403
        assert audit_events(env.gateway)[-1]["block_reason"] == "direct_registry_blocked"


def test_package_mirror_path_traversal_rejected(tmp_path: Path) -> None:
    with package_env(tmp_path) as env:
        for target in (
            "http://mirror.workspace.test/simple/../admin",
            "http://mirror.workspace.test/simple/%2e%2e/admin",
            "http://mirror.workspace.test/simple/a%2fb",
        ):
            status, _headers, _body = proxy_http_request(env.proxy_port, "GET", target)
            assert status == 403, target
            event = audit_events(env.gateway)[-1]
            assert event["action"] == "block"
            assert event["block_reason"] == "invalid_package_path"
        assert env.gate.records == []


def test_package_lane_rate_limit_bounded_and_refills(tmp_path: Path) -> None:
    with package_env(tmp_path, gateway_kwargs={"package_rpm": 1}) as env:
        target = "http://mirror.workspace.test/simple/pkg/"
        status, _headers, _body = proxy_http_request(env.proxy_port, "GET", target)
        assert status == 200
        status, headers, _body = proxy_http_request(env.proxy_port, "GET", target)
        assert status == 429
        assert int(headers.get("retry-after", "0")) >= 1
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "package_rate_limited"
        assert event["status"] == 429

        env.clock.advance(60.0)
        status, _headers, _body = proxy_http_request(env.proxy_port, "GET", target)
        assert status == 200


def test_package_mirror_connect_routes_to_gate_upstream(tmp_path: Path) -> None:
    with running_tunnel_server() as (tunnel, tunnel_port, _thread):
        gateway = make_gateway(
            tmp_path,
            policy=PolicySnapshot(
                web_enabled=True,
                package_mirrors=(
                    PackageMirror(
                        host="mirror.workspace.test", path_prefix="/", upstream="gate"
                    ),
                ),
            ),
            package_gate_upstreams={
                "gate": PackageGateUpstream(
                    name="gate", host="127.0.0.1", port=tunnel_port
                )
            },
            resolver=lambda host, port: (_ for _ in ()).throw(
                AssertionError("mirror CONNECT must not resolve public DNS")
            ),
        )
        try:
            with running_proxy(gateway, "package") as (_server, proxy_port, _thread2):
                sock, status, _headers, _leftover = connect_request(
                    proxy_port, "mirror.workspace.test:443"
                )
                assert status == 200
                payload = b"opaque-tls-to-package-gate"
                sock.sendall(payload)
                assert recv_exact(sock, len(payload)) == payload
                sock.close()
                events = wait_for_events(
                    gateway,
                    lambda items: any(
                        e["action"] == "allow" and e["method"] == "CONNECT"
                        for e in items
                    ),
                )
                allow = [e for e in events if e["action"] == "allow"]
                assert allow and allow[0]["lane"] == "package"
                assert allow[0]["protocol"] == "https"
                assert allow[0]["status"] == 200
                assert allow[0]["bytes"] >= len(payload)
                assert payload in b"".join(tunnel.received)
        finally:
            gateway.close()
