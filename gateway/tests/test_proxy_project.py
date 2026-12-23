"""Project-code lane tests: default deny, grants, expiry, RPM, revoke."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

import pytest

from guardian_gateway import PolicySnapshot
from tests.helpers import (
    FakeClock,
    admin_json,
    admin_request,
    audit_events,
    connect_request,
    make_gateway,
    proxy_http_request,
    recv_exact,
    running_admin,
    running_http_upstream,
    running_proxy,
    running_tunnel_server,
    wait_for_events,
)


@dataclass
class ProjectEnv:
    gateway: Any
    clock: FakeClock
    upstream: Any
    upstream_port: int
    project_port: int
    admin_port: int


@contextlib.contextmanager
def project_env(
    tmp_path: Path,
    *,
    resolver: Optional[Callable[[str, int], list[str]]] = None,
    gateway_kwargs: Optional[dict[str, Any]] = None,
    upstream_body: bytes = b"project-ok",
) -> Iterator[ProjectEnv]:
    gw_kwargs = dict(gateway_kwargs or {})
    with running_http_upstream() as (upstream, upstream_port, _thread):
        upstream.response_body = upstream_body
        policy = gw_kwargs.pop("policy", PolicySnapshot(web_enabled=False))
        clock = gw_kwargs.pop("clock", FakeClock())
        active_resolver = resolver or (lambda host, port: ["127.0.0.1"])
        params: dict[str, Any] = {
            "resolver": active_resolver,
            "allow_loopback_destinations_for_tests": True,
            "allowed_destination_ports": frozenset({80, 443, upstream_port}),
        }
        params.update(gw_kwargs)
        gateway = make_gateway(tmp_path, policy=policy, clock=clock, **params)
        try:
            with running_proxy(gateway, "project") as (_server, project_port, _thread2):
                with running_admin(gateway) as (_aserver, admin_port, _thread3):
                    yield ProjectEnv(
                        gateway=gateway,
                        clock=clock,
                        upstream=upstream,
                        upstream_port=upstream_port,
                        project_port=project_port,
                        admin_port=admin_port,
                    )
        finally:
            gateway.close()


def _grant_body(
    grant_id: str,
    *,
    host: str,
    include_subdomains: bool = False,
    protocols: list[str] | None = None,
    rpm: int = 100,
    expires_at: float = 2_000_000.0,
    project: str = "project-a",
) -> dict[str, Any]:
    return {
        "id": grant_id,
        "project": project,
        "destinations": [{"host": host, "include_subdomains": include_subdomains}],
        "protocols": protocols or ["http"],
        "rpm": rpm,
        "expires_at": expires_at,
    }


def _install(env: ProjectEnv, body: dict[str, Any]) -> dict[str, Any]:
    response = admin_request(env.admin_port, "POST", "/grants", json_body=body)
    assert response[0] == 201, response[2]
    return admin_json(response)


def test_project_lane_default_deny(tmp_path: Path) -> None:
    with project_env(tmp_path) as env:
        status, _headers, _body = proxy_http_request(
            env.project_port,
            "GET",
            f"http://api.example.com:{env.upstream_port}/x",
        )
        assert status == 403
        assert env.upstream.records == []
        event = audit_events(env.gateway)[-1]
        assert event["event_type"] == "network"
        assert event["action"] == "block"
        assert event["block_reason"] == "project_grant_required"
        assert event["lane"] == "project"
        assert event["host"] == "api.example.com"
        assert event["status"] == 403
        assert event["bytes"] == 0


def test_grant_host_subdomain_and_protocol_enforcement(tmp_path: Path) -> None:
    with project_env(tmp_path) as env:
        _install(
            env,
            _grant_body(
                "g1",
                host="api.example.com",
                include_subdomains=True,
                protocols=["http"],
                expires_at=env.clock.now + 1000,
            ),
        )
        target_api = f"http://api.example.com:{env.upstream_port}/api"
        target_sub = f"http://sub.api.example.com:{env.upstream_port}/sub"
        for target in (target_api, target_sub):
            status, _headers, body = proxy_http_request(env.project_port, "GET", target)
            assert status == 200
            assert body == b"project-ok"
        assert len(env.upstream.records) == 2
        allow_events = [
            e
            for e in audit_events(env.gateway)
            if e["event_type"] == "network" and e["action"] == "allow"
        ]
        assert len(allow_events) == 2
        assert all(e["grant_id"] == "g1" and e["lane"] == "project" for e in allow_events)

        # Subdomain boundary and unrelated host remain denied.
        for host in ("badapi.example.com", "other.example.com", "example.com"):
            status, _headers, _body = proxy_http_request(
                env.project_port, "GET", f"http://{host}:{env.upstream_port}/x"
            )
            assert status == 403, host
            assert audit_events(env.gateway)[-1]["block_reason"] == "project_grant_required"
        records_before = len(env.upstream.records)

        # Grant allows http only, so HTTPS CONNECT is rejected for protocol.
        sock, status, _headers, _leftover = connect_request(
            env.project_port, f"api.example.com:{env.upstream_port}"
        )
        sock.close()
        assert status == 403
        assert audit_events(env.gateway)[-1]["block_reason"] == "grant_protocol_not_allowed"
        assert len(env.upstream.records) == records_before

        # Exact-host grant does not cover subdomains.
        _install(
            env,
            _grant_body(
                "g2",
                host="exact.example.com",
                include_subdomains=False,
                protocols=["http"],
                expires_at=env.clock.now + 1000,
            ),
        )
        status, _headers, _body = proxy_http_request(
            env.project_port,
            "GET",
            f"http://exact.example.com:{env.upstream_port}/ok",
        )
        assert status == 200
        status, _headers, _body = proxy_http_request(
            env.project_port,
            "GET",
            f"http://sub.exact.example.com:{env.upstream_port}/no",
        )
        assert status == 403
        assert audit_events(env.gateway)[-1]["block_reason"] == "project_grant_required"


def test_grant_expiry_blocks_and_emits_single_audit_event(tmp_path: Path) -> None:
    with project_env(tmp_path) as env:
        expires = env.clock.now + 10
        _install(
            env,
            _grant_body("g-exp", host="api.example.com", expires_at=expires),
        )
        target = f"http://api.example.com:{env.upstream_port}/x"
        status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 200

        env.clock.advance(11)
        status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 403
        assert audit_events(env.gateway)[-1]["block_reason"] == "grant_expired"
        status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 403
        assert audit_events(env.gateway)[-1]["block_reason"] == "grant_expired"

        events = audit_events(env.gateway)
        expired_events = [e for e in events if e["event_type"] == "grant_expired"]
        assert len(expired_events) == 1
        expired_event = expired_events[0]
        assert expired_event["action"] == "expire"
        assert expired_event["grant_id"] == "g-exp"
        assert expired_event["detail"]["grant"]["id"] == "g-exp"

        policy_response = admin_request(env.admin_port, "GET", "/policy")
        assert policy_response[0] == 200
        policy = admin_json(policy_response)
        assert policy["grants"] == []
        stats = admin_json(admin_request(env.admin_port, "GET", "/stats"))
        assert "g-exp" in stats["policy"]["expired_grants"]
        assert stats["policy"]["active_grants"] == []


def test_grant_rpm_rate_limit_and_flood_suspension(tmp_path: Path) -> None:
    with project_env(
        tmp_path,
        gateway_kwargs={
            "flood_suspend_threshold": 2,
            "flood_suspend_seconds": 30.0,
        },
    ) as env:
        _install(
            env,
            _grant_body(
                "g-rpm",
                host="api.example.com",
                rpm=2,
                expires_at=env.clock.now + 1000,
            ),
        )
        target = f"http://api.example.com:{env.upstream_port}/rate"
        for _ in range(2):
            status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
            assert status == 200
        status, headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 429
        assert int(headers.get("retry-after", "0")) >= 1
        assert audit_events(env.gateway)[-1]["block_reason"] == "grant_rate_limited"

        status, headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 429
        assert audit_events(env.gateway)[-1]["block_reason"] == "grant_suspended"
        assert int(headers.get("retry-after", "0")) >= 1

        status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 429
        assert audit_events(env.gateway)[-1]["block_reason"] == "grant_suspended"

        events = audit_events(env.gateway)
        suspensions = [e for e in events if e["event_type"] == "grant_suspended"]
        assert len(suspensions) == 1
        assert suspensions[0]["action"] == "suspend"
        assert suspensions[0]["grant_id"] == "g-rpm"
        stats = admin_json(admin_request(env.admin_port, "GET", "/stats"))
        assert "g-rpm" in stats["policy"]["suspended_grants"]

        env.clock.advance(31.0)
        status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 200
        stats = admin_json(admin_request(env.admin_port, "GET", "/stats"))
        assert stats["policy"]["suspended_grants"] == {}


def test_grant_revoke_and_install_events(tmp_path: Path) -> None:
    with project_env(tmp_path) as env:
        _install(
            env,
            _grant_body("g-rev", host="api.example.com", expires_at=env.clock.now + 1000),
        )
        target = f"http://api.example.com:{env.upstream_port}/revoke"
        status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 200
        records_before = len(env.upstream.records)

        delete_response = admin_request(env.admin_port, "DELETE", "/grants/g-rev")
        assert delete_response[0] == 200
        payload = admin_json(delete_response)
        assert payload["revoked"]["id"] == "g-rev"

        status, _headers, _body = proxy_http_request(env.project_port, "GET", target)
        assert status == 403
        assert audit_events(env.gateway)[-1]["block_reason"] == "project_grant_required"
        assert len(env.upstream.records) == records_before

        events = audit_events(env.gateway)
        assert any(
            e["event_type"] == "grant_installed"
            and e["action"] == "install"
            and e["grant_id"] == "g-rev"
            for e in events
        )
        assert any(
            e["event_type"] == "grant_revoked"
            and e["action"] == "revoke"
            and e["grant_id"] == "g-rev"
            for e in events
        )

        # Revoking again or installing the same id again is rejected.
        assert admin_request(env.admin_port, "DELETE", "/grants/g-rev")[0] == 404
        duplicate = admin_request(
            env.admin_port,
            "POST",
            "/grants",
            json_body=_grant_body(
                "g-rev", host="api.example.com", expires_at=env.clock.now + 1000
            ),
        )
        assert duplicate[0] == 201  # previous grant was revoked, id may be reused now
        duplicate2 = admin_request(
            env.admin_port,
            "POST",
            "/grants",
            json_body=_grant_body(
                "g-rev", host="api.example.com", expires_at=env.clock.now + 1000
            ),
        )
        assert duplicate2[0] == 409


def test_project_grant_cannot_bypass_direct_registry_block(tmp_path: Path) -> None:
    with project_env(tmp_path) as env:
        _install(
            env,
            _grant_body("g-reg", host="pypi.org", expires_at=env.clock.now + 1000),
        )
        status, _headers, _body = proxy_http_request(
            env.project_port,
            "GET",
            f"http://pypi.org:{env.upstream_port}/simple/",
        )
        assert status == 403
        assert audit_events(env.gateway)[-1]["block_reason"] == "direct_registry_blocked"
        assert env.upstream.records == []


def test_granted_destination_still_must_be_public(tmp_path: Path) -> None:
    def resolver(host: str, port: int) -> list[str]:
        if host == "private.example.com":
            return ["10.0.0.5"]
        return ["127.0.0.1"]

    with project_env(tmp_path, resolver=resolver) as env:
        _install(
            env,
            _grant_body(
                "g-priv",
                host="private.example.com",
                expires_at=env.clock.now + 1000,
            ),
        )
        status, _headers, _body = proxy_http_request(
            env.project_port,
            "GET",
            f"http://private.example.com:{env.upstream_port}/x",
        )
        assert status == 403
        event = audit_events(env.gateway)[-1]
        assert event["action"] == "block"
        assert event["block_reason"] == "destination_private"
        assert event["grant_id"] == "g-priv"
        assert env.upstream.records == []


def test_project_connect_grant_with_https(tmp_path: Path) -> None:
    with running_tunnel_server() as (tunnel, tunnel_port, _thread):
        gateway = make_gateway(
            tmp_path,
            policy=PolicySnapshot(web_enabled=False),
            clock=FakeClock(1_000_000.0),
            resolver=lambda host, port: ["127.0.0.1"],
            allow_loopback_destinations_for_tests=True,
            allowed_destination_ports=frozenset({80, 443, tunnel_port}),
        )
        try:
            with running_proxy(gateway, "project") as (_pserver, project_port, _pt):
                with running_admin(gateway) as (_aserver, admin_port, _at):
                    response = admin_request(
                        admin_port,
                        "POST",
                        "/grants",
                        json_body={
                            "id": "g-https",
                            "project": "project-a",
                            "destinations": [{"host": "api.example.com"}],
                            "protocols": ["https"],
                            "rpm": 100,
                            "expires_at": 2_000_000.0,
                        },
                    )
                    assert response[0] == 201

                    sock, status, _headers, _leftover = connect_request(
                        project_port, f"api.example.com:{tunnel_port}"
                    )
                    assert status == 200
                    payload = b"tls-payload"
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
                    assert allow
                    assert allow[0]["lane"] == "project"
                    assert allow[0]["grant_id"] == "g-https"
                    assert allow[0]["protocol"] == "https"
                    assert allow[0]["status"] == 200
                    assert payload in b"".join(tunnel.received)

                    # Same grant rejects plain HTTP.
                    status, _headers, _body = proxy_http_request(
                        project_port,
                        "GET",
                        f"http://api.example.com:{tunnel_port}/x",
                    )
                    assert status == 403
                    assert (
                        audit_events(gateway)[-1]["block_reason"]
                        == "grant_protocol_not_allowed"
                    )
        finally:
            gateway.close()
