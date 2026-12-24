"""Admin API tests: auth, bind restrictions, validation, grants, audit tail."""

from __future__ import annotations

import contextlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

import pytest

from guardian_gateway import PackageGateUpstream, PolicySnapshot
from tests.helpers import (
    ADMIN_TOKEN,
    GATEWAY_TOKEN,
    FakeClock,
    admin_json,
    admin_request,
    audit_events,
    make_gateway,
    parse_http_response,
    raw_http_request,
    raw_unix_http_request,
    running_admin,
    wait_for_background_server,
)


@dataclass
class AdminEnv:
    gateway: Any
    clock: FakeClock
    admin_port: int


@contextlib.contextmanager
def admin_env(
    tmp_path: Path,
    *,
    gateway_kwargs: Optional[dict[str, Any]] = None,
) -> Iterator[AdminEnv]:
    gw_kwargs = dict(gateway_kwargs or {})
    policy = gw_kwargs.pop("policy", PolicySnapshot(web_enabled=False))
    clock = gw_kwargs.pop("clock", FakeClock())
    upstreams = gw_kwargs.pop(
        "package_gate_upstreams",
        {"gate": PackageGateUpstream(name="gate", host="127.0.0.1", port=9)},
    )
    gateway = make_gateway(
        tmp_path,
        policy=policy,
        clock=clock,
        package_gate_upstreams=upstreams,
        **gw_kwargs,
    )
    try:
        with running_admin(gateway) as (_server, admin_port, _thread):
            yield AdminEnv(gateway=gateway, clock=clock, admin_port=admin_port)
    finally:
        gateway.close()


def _valid_grant(grant_id: str = "g1") -> dict[str, Any]:
    return {
        "id": grant_id,
        "project": "project-a",
        "destinations": [{"host": "api.example.com", "include_subdomains": True}],
        "protocols": ["http", "https"],
        "rpm": 30,
        "expires_at": "2030-01-01T00:00:00Z",
    }


def _valid_policy() -> dict[str, Any]:
    return {
        "web_enabled": True,
        "package_mirrors": [
            {"host": "mirror.workspace.test", "path_prefix": "/simple", "upstream": "gate"}
        ],
        "grants": [_valid_grant()],
    }


def test_admin_auth_required_on_all_endpoints(tmp_path: Path) -> None:
    with admin_env(tmp_path) as env:
        port = env.admin_port
        for method, path in (
            ("GET", "/health"),
            ("GET", "/stats"),
            ("GET", "/policy"),
            ("GET", "/grants"),
            ("GET", "/audit"),
            ("PUT", "/policy"),
            ("POST", "/grants"),
            ("DELETE", "/grants/g1"),
        ):
            for token in (None, "wrong-admin-token", GATEWAY_TOKEN):
                status, headers, _body = admin_request(
                    port, method, path, token=token, json_body={} if method in ("PUT", "POST") else None
                )
                assert status == 401, (method, path, token)
                assert "Bearer" in headers.get("www-authenticate", "")
                payload = admin_json((status, headers, _body))
                assert payload["error"] == "unauthorized"

        # Valid token styles.
        for style in ("bearer", "x-token"):
            status, _headers, body = admin_request(
                port, "GET", "/health", token=ADMIN_TOKEN, auth_style=style
            )
            assert status == 200
            payload = admin_json((status, _headers, body))
            assert payload["status"] == "ok"
            assert payload["workspace_id"] == "ws-test"


def test_admin_bind_restrictions_and_unix_socket(tmp_path: Path) -> None:
    gateway = make_gateway(tmp_path)
    try:
        for host in ("0.0.0.0", "192.168.1.5", "::", "example.com"):
            with pytest.raises(ValueError):
                gateway.create_admin_server(host, 0)
        loopback = gateway.create_admin_server("localhost", 0)
        loopback.server_close()

        socket_path = tmp_path / "admin.sock"
        unix_server = gateway.create_admin_unix_server(socket_path)
        thread = wait_for_background_server(unix_server)
        try:
            payload = (
                b"GET /health HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                + f"Authorization: Bearer {ADMIN_TOKEN}\r\n".encode()
                + b"Connection: close\r\n\r\n"
            )
            raw = raw_unix_http_request(socket_path, payload)
            status, _headers, body = parse_http_response(raw)
            assert status == 200
            assert json.loads(body.decode())["status"] == "ok"
        finally:
            unix_server.shutdown()
            unix_server.server_close()
            thread.join(timeout=3)
        assert not socket_path.exists()
    finally:
        gateway.close()


def test_policy_snapshot_roundtrip_and_grant_diff_events(tmp_path: Path) -> None:
    with admin_env(tmp_path) as env:
        response = admin_request(env.admin_port, "PUT", "/policy", json_body=_valid_policy())
        assert response[0] == 200, response[2]
        policy = admin_json(response)
        assert policy["workspace_id"] == "ws-test"
        assert policy["policy_version"] == 2
        assert policy["web_enabled"] is True
        assert policy["package_mirrors"] == [
            {"host": "mirror.workspace.test", "path_prefix": "/simple", "upstream": "gate"}
        ]
        assert policy["grants"][0]["id"] == "g1"
        assert policy["grants"][0]["protocols"] == ["http", "https"]

        get_response = admin_request(env.admin_port, "GET", "/policy")
        assert get_response[0] == 200
        assert admin_json(get_response) == policy

        events = audit_events(env.gateway)
        assert any(
            e["event_type"] == "grant_installed"
            and e["action"] == "install"
            and e["grant_id"] == "g1"
            for e in events
        )
        assert any(e["event_type"] == "policy_updated" for e in events)

        # Replacing the snapshot removes g1 and installs g2.
        updated = _valid_policy()
        updated["grants"] = [_valid_grant("g2")]
        put2 = admin_request(env.admin_port, "PUT", "/policy", json_body=updated)
        assert put2[0] == 200
        assert admin_json(put2)["policy_version"] == 3
        events = audit_events(env.gateway)
        assert any(
            e["event_type"] == "grant_revoked" and e["grant_id"] == "g1" for e in events
        )
        assert any(
            e["event_type"] == "grant_installed" and e["grant_id"] == "g2" for e in events
        )

        # Same snapshot again emits no duplicate grant install/revoke events.
        before = len(audit_events(env.gateway))
        put3 = admin_request(env.admin_port, "PUT", "/policy", json_body=updated)
        assert put3[0] == 200
        after_events = audit_events(env.gateway)
        new_events = after_events[before:]
        assert [e["event_type"] for e in new_events] == ["policy_updated"]


@pytest.mark.parametrize(
    "mutator",
    [
        lambda p: p.pop("web_enabled"),
        lambda p: p.__setitem__("web_enabled", "yes"),
        lambda p: p.__setitem__("web_enabled", 1),
        lambda p: p.__setitem__("unknown", True),
        lambda p: p.__setitem__("package_mirrors", "not-a-list"),
        lambda p: p["package_mirrors"][0].__setitem__("upstream", "unknown"),
        lambda p: p["package_mirrors"][0].__setitem__("upstream", "http://127.0.0.1:9000"),
        lambda p: p["package_mirrors"][0].__setitem__("host", "127.0.0.1"),
        lambda p: p["package_mirrors"][0].__setitem__("host", "10.0.0.0/8"),
        lambda p: p["package_mirrors"][0].__setitem__("host", "*.example.com"),
        lambda p: p["package_mirrors"][0].__setitem__("upstream_url", "http://evil.example"),
        lambda p: p["package_mirrors"][0].__setitem__("path_prefix", "simple"),
        lambda p: p.__setitem__("grants", [_valid_grant(), _valid_grant()]),
        lambda p: p["grants"][0].__setitem__("destinations", [{"host": "127.0.0.1"}]),
        lambda p: p["grants"][0].__setitem__("destinations", [{"host": "10.0.0.0/8"}]),
        lambda p: p["grants"][0].__setitem__("destinations", [{"host": "*.example.com"}]),
        lambda p: p["grants"][0].__setitem__("protocols", ["udp"]),
    ],
)
def test_policy_validation_errors(tmp_path: Path, mutator) -> None:
    with admin_env(tmp_path) as env:
        payload = _valid_policy()
        mutator(payload)
        response = admin_request(env.admin_port, "PUT", "/policy", json_body=payload)
        assert response[0] == 422, response[2]
        error = admin_json(response)
        assert error["error"] == "validation_error"


def test_admin_body_and_json_validation(tmp_path: Path) -> None:
    with admin_env(tmp_path) as env:
        port = env.admin_port

        response = admin_request(port, "PUT", "/policy", raw_body=b"{bad")
        assert response[0] == 400
        assert admin_json(response)["error"] == "invalid_json"

        response = admin_request(
            port,
            "PUT",
            "/policy",
            raw_body=b'{"web_enabled":true,"web_enabled":false}',
        )
        assert response[0] == 400
        assert admin_json(response)["error"] == "invalid_json"

        response = admin_request(port, "PUT", "/policy", raw_body=b"[]")
        assert response[0] == 422
        assert admin_json(response)["error"] == "validation_error"

        response = admin_request(
            port, "PUT", "/policy", json_body=_valid_policy(), content_type="text/plain"
        )
        assert response[0] == 415
        assert admin_json(response)["error"] == "unsupported_media_type"

        response = admin_request(
            port, "PUT", "/policy", json_body=_valid_policy(), content_type=None
        )
        assert response[0] == 415

        # Missing Content-Length on a JSON POST is rejected.
        raw = (
            b"POST /grants HTTP/1.1\r\nHost: localhost\r\n"
            + f"Authorization: Bearer {ADMIN_TOKEN}\r\n".encode()
            + b"Content-Type: application/json\r\nConnection: close\r\n\r\n"
        )
        status, _headers, body = parse_http_response(raw_http_request(port, raw))
        assert status == 400
        assert json.loads(body.decode())["error"] == "invalid_content_length"

        response = admin_request(port, "GET", "/nope")
        assert response[0] == 404
        assert admin_json(response)["error"] == "not_found"

        response = admin_request(port, "POST", "/health")
        assert response[0] == 405
        assert admin_json(response)["error"] == "method_not_allowed"
        assert "GET" in response[1].get("allow", "")

        for query in ("after=-1", "limit=0", "limit=501", "limit=abc", "bogus=1", "after=1&after=2"):
            response = admin_request(port, "GET", f"/audit?{query}")
            assert response[0] == 422, query
            assert admin_json(response)["error"] == "validation_error"


def test_admin_body_and_header_limits(tmp_path: Path) -> None:
    with admin_env(tmp_path, gateway_kwargs={"admin_max_body_bytes": 128}) as env:
        padding = "x" * 200
        response = admin_request(
            env.admin_port,
            "PUT",
            "/policy",
            raw_body=json.dumps({"web_enabled": True, "pad": padding}).encode(),
        )
        assert response[0] == 413
        assert admin_json(response)["error"] == "payload_too_large"

    with admin_env(tmp_path, gateway_kwargs={"admin_max_header_bytes": 256}) as env:
        response = admin_request(
            env.admin_port, "GET", "/health", headers={"X-Big": "a" * 512}
        )
        assert response[0] == 431
        assert admin_json(response)["error"] == "header_too_large"


@pytest.mark.parametrize(
    "overrides",
    [
        {"destinations": [{"host": "127.0.0.1"}]},
        {"destinations": [{"host": "10.0.0.1"}]},
        {"destinations": [{"host": "::1"}]},
        {"destinations": [{"host": "10.0.0.0/8"}]},
        {"destinations": [{"host": "*.example.com"}]},
        {"destinations": [{"host": "example.com*"}]},
        {"destinations": [{"host": "localhost"}]},
        {"destinations": [{"host": "printer.local"}]},
        {"destinations": [{"host": "intranet"}]},
        {"destinations": [{"host": "api.example.com:443"}]},
        {"destinations": [{"host": "https://api.example.com"}]},
        {"destinations": [{"host": "api.example.com", "include_subdomains": "yes"}]},
        {"destinations": []},
        {"protocols": ["udp"]},
        {"protocols": ["http", "ws"]},
        {"protocols": []},
        {"rpm": 0},
        {"rpm": 6001},
        {"rpm": True},
        {"rpm": "30"},
        {"expires_at": "2030-01-01T00:00:00"},
        {"expires_at": "not-a-timestamp"},
        {"expires_at": None},
        {"id": "bad id"},
        {"id": ""},
        {"project": ""},
        {"unknown": "field"},
    ],
)
def test_grant_install_strict_validation(tmp_path: Path, overrides: dict[str, Any]) -> None:
    with admin_env(tmp_path) as env:
        payload = _valid_grant()
        payload.update(overrides)
        response = admin_request(env.admin_port, "POST", "/grants", json_body=payload)
        assert response[0] == 422, response[2]
        assert admin_json(response)["error"] == "validation_error"


def test_grant_install_list_revoke_and_conflicts(tmp_path: Path) -> None:
    with admin_env(tmp_path) as env:
        install = admin_request(env.admin_port, "POST", "/grants", json_body=_valid_grant("g-api"))
        assert install[0] == 201
        data = admin_json(install)
        assert data["grant"]["id"] == "g-api"
        assert data["policy_version"] == 2

        duplicate = admin_request(env.admin_port, "POST", "/grants", json_body=_valid_grant("g-api"))
        assert duplicate[0] == 409
        assert admin_json(duplicate)["error"] == "grant_exists"

        listing = admin_request(env.admin_port, "GET", "/grants")
        assert listing[0] == 200
        assert [grant["id"] for grant in admin_json(listing)["grants"]] == ["g-api"]

        delete = admin_request(env.admin_port, "DELETE", "/grants/g-api")
        assert delete[0] == 200
        assert admin_json(delete)["revoked"]["id"] == "g-api"
        assert admin_request(env.admin_port, "GET", "/grants")[0] == 200
        assert admin_json(admin_request(env.admin_port, "GET", "/grants"))["grants"] == []

        missing = admin_request(env.admin_port, "DELETE", "/grants/g-api")
        assert missing[0] == 404
        assert admin_json(missing)["error"] == "grant_not_found"

        events = audit_events(env.gateway)
        assert [e["event_type"] for e in events].count("grant_installed") == 1
        assert [e["event_type"] for e in events].count("grant_revoked") == 1


def test_audit_tail_pagination_stats_and_health(tmp_path: Path) -> None:
    with admin_env(tmp_path) as env:
        env.gateway.record_network(
            lane="web",
            action="block",
            reason="web_disabled",
            host="example.com",
            port=80,
            protocol="http",
            method="GET",
            status=403,
        )
        admin_request(env.admin_port, "POST", "/grants", json_body=_valid_grant("g-audit"))
        env.gateway.record_network(
            lane="project",
            action="allow",
            reason=None,
            host="api.example.com",
            port=443,
            protocol="https",
            method="CONNECT",
            status=200,
            bytes=42,
            grant_id="g-audit",
        )

        first = admin_request(env.admin_port, "GET", "/audit?after=0&limit=1")
        assert first[0] == 200
        page1 = admin_json(first)
        assert len(page1["events"]) == 1
        assert page1["next_after"] == 1
        assert page1["latest_seq"] >= 3
        event = page1["events"][0]
        assert set(event) == {
            "seq",
            "timestamp",
            "event_type",
            "action",
            "block_reason",
            "workspace_id",
            "lane",
            "host",
            "port",
            "protocol",
            "method",
            "status",
            "bytes",
            "grant_id",
            "policy_version",
            "detail",
        }
        assert event["event_type"] == "network"
        assert event["action"] == "block"
        assert event["block_reason"] == "web_disabled"
        assert event["host"] == "example.com"
        assert event["lane"] == "web"
        assert event["bytes"] == 0
        assert event["status"] == 403

        rest = admin_request(env.admin_port, "GET", f"/audit?after={page1['next_after']}&limit=50")
        assert rest[0] == 200
        page2 = admin_json(rest)
        seqs = [e["seq"] for e in page1["events"] + page2["events"]]
        assert seqs == sorted(seqs)
        assert len(set(seqs)) == len(seqs)
        allow = [e for e in page2["events"] if e["action"] == "allow"]
        assert allow and allow[0]["bytes"] == 42 and allow[0]["grant_id"] == "g-audit"
        assert any(e["event_type"] == "grant_installed" for e in page2["events"])

        stats = admin_json(admin_request(env.admin_port, "GET", "/stats"))
        assert stats["workspace_id"] == "ws-test"
        assert stats["requests"]["total"] == 2
        assert stats["requests"]["allowed"] == 1
        assert stats["requests"]["blocked"] == 1
        assert stats["requests"]["by_lane"] == {"web": 1, "project": 1}
        assert stats["requests"]["block_reasons"] == {"web_disabled": 1}
        assert stats["policy"]["active_grants"] == ["g-audit"]
        assert stats["audit_events"] >= 3
        assert stats["uptime_seconds"] >= 0

        health = admin_json(admin_request(env.admin_port, "GET", "/health"))
        assert health == {"status": "ok", "workspace_id": "ws-test", "policy_version": 2}
