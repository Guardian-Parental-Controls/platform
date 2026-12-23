"""Web lane proxy tests: forwarding, auth, headers, limits and rate limits."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

import pytest

from guardian_gateway import PolicySnapshot
from tests.helpers import (
    ADMIN_TOKEN,
    GATEWAY_TOKEN,
    FakeClock,
    FakeUpstreamHTTPServer,
    audit_events,
    make_gateway,
    proxy_http_request,
    running_http_upstream,
    running_proxy,
)


@dataclass
class WebEnv:
    gateway: Any
    clock: FakeClock
    upstream: Any
    upstream_port: int
    proxy_port: int


@contextlib.contextmanager
def web_env(
    tmp_path: Path,
    *,
    web_enabled: bool = True,
    gateway_kwargs: Optional[dict[str, Any]] = None,
    upstream_body: bytes = b"upstream-ok",
) -> Iterator[WebEnv]:
    gw_kwargs = dict(gateway_kwargs or {})
    with running_http_upstream() as (upstream, upstream_port, _thread):
        upstream.response_body = upstream_body
        policy = gw_kwargs.pop("policy", PolicySnapshot(web_enabled=web_enabled))
        clock = gw_kwargs.pop("clock", FakeClock())
        resolver = gw_kwargs.pop("resolver", lambda host, port: ["127.0.0.1"])
        params: dict[str, Any] = {
            "resolver": resolver,
            "allow_loopback_destinations_for_tests": True,
            "allowed_destination_ports": frozenset({80, 443, upstream_port}),
        }
        params.update(gw_kwargs)
        gateway = make_gateway(tmp_path, policy=policy, clock=clock, **params)
        try:
            with running_proxy(gateway, "web") as (_server, proxy_port, _thread):
                yield WebEnv(
                    gateway=gateway,
                    clock=clock,
                    upstream=upstream,
                    upstream_port=upstream_port,
                    proxy_port=proxy_port,
                )
        finally:
            gateway.close()


def test_http_forward_success_strips_hop_by_hop_and_proxy_auth(tmp_path: Path) -> None:
    with web_env(tmp_path, upstream_body=b"hello from upstream") as env:
        env.upstream.response_headers = [
            ("X-Upstream-Hop", "remove-me"),
            ("Connection", "keep-alive, X-Upstream-Hop"),
            ("Keep-Alive", "timeout=5"),
            ("X-Upstream-Keep", "yes"),
        ]
        target = f"http://public.example:{env.upstream_port}/hello/world?x=1"
        status, headers, body = proxy_http_request(
            env.proxy_port,
            "GET",
            target,
            headers={
                "X-Custom": "keep-me",
                "Connection": "keep-alive, X-Client-Hop",
                "X-Client-Hop": "drop-me",
                "Proxy-Connection": "keep-alive",
            },
        )
        assert status == 200
        assert body == b"hello from upstream"
        assert headers.get("x-upstream-keep") == "yes"
        assert headers.get("x-upstream-hop") is None
        assert headers.get("keep-alive") is None
        assert headers.get("connection") == "close"

        assert len(env.upstream.records) == 1
        record = env.upstream.records[0]
        assert record["method"] == "GET"
        assert record["path"] == "/hello/world?x=1"
        assert record["body"] == b""
        from tests.helpers import header_value, header_values

        assert header_value(record, "Host") == f"public.example:{env.upstream_port}"
        assert header_value(record, "X-Custom") == "keep-me"
        assert header_value(record, "X-Client-Hop") is None
        assert header_value(record, "Proxy-Connection") is None
        assert header_value(record, "Proxy-Authorization") is None
        # The only Connection header upstream sees is the proxy's explicit close.
        assert header_values(record, "Connection") == ["close"]

        events = audit_events(env.gateway)
        allow = [e for e in events if e["event_type"] == "network" and e["action"] == "allow"]
        assert len(allow) == 1
        event = allow[0]
        assert event["lane"] == "web"
        assert event["host"] == "public.example"
        assert event["port"] == env.upstream_port
        assert event["protocol"] == "http"
        assert event["method"] == "GET"
        assert event["status"] == 200
        assert event["block_reason"] is None
        assert event["bytes"] == len(b"hello from upstream")


def test_http_post_body_forwarded_and_audited(tmp_path: Path) -> None:
    with web_env(tmp_path, upstream_body=b"created") as env:
        env.upstream.response_status = 201
        body = b"field=value"
        status, _headers, response_body = proxy_http_request(
            env.proxy_port,
            "POST",
            f"http://public.example:{env.upstream_port}/submit",
            body=body,
        )
        assert status == 201
        assert response_body == b"created"
        record = env.upstream.records[0]
        assert record["method"] == "POST"
        assert record["path"] == "/submit"
        assert record["body"] == body
        event = [e for e in audit_events(env.gateway) if e["event_type"] == "network"][-1]
        assert event["action"] == "allow"
        assert event["status"] == 201
        assert event["bytes"] == len(body) + len(b"created")


def test_proxy_auth_required_and_invalid_token_no_leak(tmp_path: Path) -> None:
    with web_env(tmp_path) as env:
        target = f"http://public.example:{env.upstream_port}/secret"
        status, headers, body = proxy_http_request(
            env.proxy_port, "GET", target, token=None
        )
        assert status == 407
        assert "Basic" in headers.get("proxy-authenticate", "")
        assert GATEWAY_TOKEN.encode() not in body
        assert env.upstream.records == []

        status, headers, body = proxy_http_request(
            env.proxy_port, "GET", target, token="wrong-token"
        )
        assert status == 407
        assert GATEWAY_TOKEN.encode() not in body
        assert env.upstream.records == []

        # Admin token must not work as the workspace proxy token.
        status, _headers, body = proxy_http_request(
            env.proxy_port, "GET", target, token=ADMIN_TOKEN
        )
        assert status == 407
        assert ADMIN_TOKEN.encode() not in body

        events = audit_events(env.gateway)
        reasons = [e["block_reason"] for e in events if e["event_type"] == "network"]
        assert reasons == ["proxy_auth_required", "proxy_auth_invalid", "proxy_auth_invalid"]
        for event in events:
            if event["event_type"] == "network":
                assert event["action"] == "block"
                assert event["status"] == 407
                assert event["lane"] == "web"
                assert event["host"] == "public.example"


def test_trust_loopback_clients_option_allows_internal_requests(tmp_path: Path) -> None:
    with web_env(tmp_path, gateway_kwargs={"trust_loopback_clients": True}) as env:
        status, _headers, body = proxy_http_request(
            env.proxy_port,
            "GET",
            f"http://public.example:{env.upstream_port}/ok",
            token=None,
        )
        assert status == 200
        assert body == b"upstream-ok"


def test_method_allowlist_and_target_validation(tmp_path: Path) -> None:
    with web_env(tmp_path) as env:
        port = env_upstream = env.upstream_port
        target = f"http://public.example:{port}/x"

        status, _headers, _body = proxy_http_request(env.proxy_port, "TRACE", target)
        assert status == 405

        status, _headers, _body = proxy_http_request(
            env.proxy_port, "GET", "/origin/path", host_header="public.example"
        )
        assert status == 400

        status, _headers, _body = proxy_http_request(
            env.proxy_port,
            "GET",
            target,
            host_header=f"other.example:{port}",
        )
        assert status == 400

        status, _headers, _body = proxy_http_request(
            env.proxy_port,
            "GET",
            f"http://user:pass@public.example:{port}/x",
        )
        assert status == 400

        status, _headers, _body = proxy_http_request(
            env.proxy_port, "GET", f"https://public.example:{port}/x"
        )
        assert status == 400

        status, _headers, _body = proxy_http_request(
            env.proxy_port, "GET", f"http://public.example:{port}/x", token=None
        )
        assert status == 407

        events = audit_events(env.gateway)
        reasons = [e["block_reason"] for e in events if e["event_type"] == "network"]
        assert "method_not_allowed" in reasons
        assert "origin_form_not_allowed" in reasons
        assert "host_header_mismatch" in reasons
        assert "userinfo_not_allowed" in reasons
        assert "scheme_not_supported" in reasons
        assert env.upstream.records == []


@pytest.mark.parametrize(
    "resolved,reason",
    [
        (["10.0.0.5"], "destination_private"),
        (["169.254.169.254"], "destination_metadata"),
        (["::ffff:127.0.0.1"], "destination_ipv4_mapped"),
        (["127.0.0.1"], "destination_loopback"),
        (["0.0.0.0"], "destination_unspecified"),
        (["224.0.0.1"], "destination_multicast"),
        (["93.184.216.34", "10.0.0.1"], "destination_private"),
        ([], "dns_failure"),
    ],
)
def test_destination_validation_blocks_via_proxy(
    tmp_path: Path, resolved: list[str], reason: str
) -> None:
    with web_env(
        tmp_path,
        gateway_kwargs={
            "resolver": lambda host, port, answers=resolved: answers,
            "allow_loopback_destinations_for_tests": False,
        },
    ) as env:
        status, _headers, _body = proxy_http_request(
            env.proxy_port,
            "GET",
            f"http://public.example:{env.upstream_port}/x",
        )
        assert status == (502 if reason == "dns_failure" else 403)
        assert env.upstream.records == []
        events = audit_events(env.gateway)
        blocks = [e for e in events if e["event_type"] == "network"]
        assert len(blocks) == 1
        assert blocks[0]["action"] == "block"
        assert blocks[0]["block_reason"] == reason
        assert blocks[0]["status"] == (502 if reason == "dns_failure" else 403)
        assert blocks[0]["bytes"] == 0


def test_dns_rebinding_shape_uses_single_validated_answer(tmp_path: Path) -> None:
    answers = iter([["127.0.0.1"], ["10.0.0.1"]])
    calls: list[tuple[str, int]] = []

    def resolver(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return next(answers)

    with web_env(tmp_path, gateway_kwargs={"resolver": resolver}) as env:
        target = f"http://rebind.example:{env.upstream_port}/first"
        status, _headers, body = proxy_http_request(env.proxy_port, "GET", target)
        assert status == 200
        assert body == b"upstream-ok"
        assert len(calls) == 1

        # A later request resolves again and now receives a private answer,
        # which must be blocked (no cached stale validation).
        status, _headers, _body = proxy_http_request(env.proxy_port, "GET", target)
        assert status == 403
        assert len(calls) == 2
        assert audit_events(env.gateway)[-1]["block_reason"] == "destination_private"


def test_web_disabled_blocks_http(tmp_path: Path) -> None:
    with web_env(tmp_path, web_enabled=False) as env:
        status, _headers, _body = proxy_http_request(
            env.proxy_port,
            "GET",
            f"http://public.example:{env.upstream_port}/x",
        )
        assert status == 403
        assert env.upstream.records == []
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "web_disabled"
        assert event["status"] == 403


def test_web_rate_limit_and_refill(tmp_path: Path) -> None:
    with web_env(tmp_path, gateway_kwargs={"web_rpm": 2}) as env:
        target = f"http://public.example:{env.upstream_port}/rate"
        for _ in range(2):
            status, _headers, _body = proxy_http_request(env.proxy_port, "GET", target)
            assert status == 200
        status, headers, _body = proxy_http_request(env.proxy_port, "GET", target)
        assert status == 429
        assert int(headers.get("retry-after", "0")) >= 1
        events = audit_events(env.gateway)
        last = events[-1]
        assert last["action"] == "block"
        assert last["block_reason"] == "web_rate_limited"
        assert last["status"] == 429

        env.clock.advance(30.0)  # 1 token at 2 rpm
        status, _headers, _body = proxy_http_request(env.proxy_port, "GET", target)
        assert status == 200


def test_header_and_body_size_limits(tmp_path: Path) -> None:
    with web_env(
        tmp_path,
        gateway_kwargs={
            "max_request_body_bytes": 5,
            "max_request_header_bytes": 512,
        },
    ) as env:
        target = f"http://public.example:{env.upstream_port}/limit"
        status, _headers, _body = proxy_http_request(
            env.proxy_port, "POST", target, body=b"123456"
        )
        assert status == 413
        assert audit_events(env.gateway)[-1]["block_reason"] == "body_too_large"

        status, _headers, _body = proxy_http_request(
            env.proxy_port, "GET", target, headers={"X-Big": "a" * 600}
        )
        assert status == 431
        assert audit_events(env.gateway)[-1]["block_reason"] == "header_too_large"

        status, _headers, _body = proxy_http_request(
            env.proxy_port,
            "POST",
            target,
            headers={"Transfer-Encoding": "chunked"},
        )
        assert status == 400
        assert (
            audit_events(env.gateway)[-1]["block_reason"]
            == "transfer_encoding_not_supported"
        )
        assert env.upstream.records == []


def test_response_body_limit_and_upstream_failure(tmp_path: Path) -> None:
    with web_env(
        tmp_path,
        gateway_kwargs={"max_response_body_bytes": 4},
        upstream_body=b"too-long-body",
    ) as env:
        status, _headers, _body = proxy_http_request(
            env.proxy_port,
            "GET",
            f"http://public.example:{env.upstream_port}/large",
        )
        assert status == 502
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "upstream_response_too_large"
        assert event["status"] == 502

    # Closed upstream port -> 502 upstream_error.
    dead = FakeUpstreamHTTPServer()
    dead_port = int(dead.server_address[1])
    dead.server_close()
    gateway = make_gateway(
        tmp_path,
        policy=PolicySnapshot(web_enabled=True),
        resolver=lambda host, port: ["127.0.0.1"],
        allow_loopback_destinations_for_tests=True,
        allowed_destination_ports=frozenset({80, 443, dead_port}),
        connect_timeout=1.0,
        io_timeout=1.0,
    )
    try:
        with running_proxy(gateway, "web") as (_server, proxy_port, _thread):
            status, _headers, _body = proxy_http_request(
                proxy_port, "GET", f"http://public.example:{dead_port}/x"
            )
            assert status == 502
            event = audit_events(gateway)[-1]
            assert event["action"] == "block"
            assert event["block_reason"] == "upstream_error"
            assert event["status"] == 502
    finally:
        gateway.close()


def test_direct_public_registry_blocked_in_web_lane_without_dns(tmp_path: Path) -> None:
    calls = 0

    def resolver(host: str, port: int) -> list[str]:
        nonlocal calls
        calls += 1
        return ["93.184.216.34"]

    with web_env(tmp_path, gateway_kwargs={"resolver": resolver}) as env:
        status, _headers, _body = proxy_http_request(
            env.proxy_port, "GET", "http://pypi.org/simple/requests/"
        )
        assert status == 403
        assert calls == 0
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "direct_registry_blocked"
        assert event["status"] == 403


def test_authorize_returns_validated_ip_literal_for_public_destination(tmp_path: Path) -> None:
    gateway = make_gateway(
        tmp_path,
        policy=PolicySnapshot(web_enabled=True),
        resolver=lambda host, port: ["93.184.216.34"],
        allow_loopback_destinations_for_tests=False,
    )
    try:
        decision = gateway.authorize(
            lane="web", protocol="http", host="public.example", port=80, method="GET"
        )
        assert decision.allowed is True
        assert decision.connect_host == "93.184.216.34"
        assert decision.connect_port == 80
        assert decision.route == "direct"
        assert decision.resolved_addresses == ("93.184.216.34",)
    finally:
        gateway.close()
