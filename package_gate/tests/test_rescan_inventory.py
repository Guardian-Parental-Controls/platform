from __future__ import annotations

import json
import sqlite3

import pytest

from conftest import (
    StaticFeedProvider,
    http_request,
    install_pypi_project,
    make_gate,
    make_zip,
    service_for,
    sha256_hex,
)


def _wheel_link(service_url: str, filename: str) -> str:
    import html
    import re

    status, _, body = http_request(service_url + "/pypi/simple/demo/")
    assert status == 200
    for href in re.findall(r'href="([^"]+)"', body.decode()):
        href = html.unescape(href)
        if href.split("?", 1)[0].endswith(filename):
            return href
    raise AssertionError("wheel link not found")


def test_rescan_advisory_updates_inventory_warning_and_never_uninstalls(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VERSION = '1.0.0'\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    feed = StaticFeedProvider()
    feed.set_entries(advisory_version="adv-1", malicious_version="mal-1")
    gate = make_gate(tmp_path, upstream, feed_provider=feed)
    service = service_for(gate)
    try:
        link = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
        status, headers, body = http_request(link)
        assert status == 200 and body == wheel
        assert headers["X-Guardian-Package-Verdict"] == "allowed"
        item = gate.storage.get_inventory_item("default", "pypi", "demo")
        assert item["status"] == "checked"
        assert item["version"] == "1.0.0"
        assert item["artifact_digest"] == sha256_hex(wheel)
        first_decision_id = item["last_decision_id"]

        feed.set_entries(
            advisory_version="adv-2",
            malicious_version="mal-1",
            advisories=[
                {
                    "ecosystem": "pypi",
                    "name": "demo",
                    "versions": ["1.0.0"],
                    "id": "CVE-2026-4242",
                    "severity": "medium",
                    "summary": "later advisory fixture",
                    "fixed_versions": ["1.0.1"],
                }
            ],
        )
        status, _, body = http_request(
            service.url + "/admin/v1/rescan", method="POST", json_body={"workspace_id": "default"}
        )
        assert status == 200
        result = json.loads(body)
        assert result["ran"] is True
        assert result["uninstalled"] == 0
        assert result["auto_uninstall"] is False
        assert len(result["updated"]) == 1
        update = result["updated"][0]
        assert update["verdict"] == "allowed_with_warning"
        assert update["status"] == "vulnerable"
        assert update["advisory_ids"] == ["CVE-2026-4242"]
        assert update["suggested_versions"] == ["1.0.1"]
        assert update["uninstalled"] is False

        item = gate.storage.get_inventory_item("default", "pypi", "demo")
        assert item["status"] == "vulnerable"
        assert item["version"] == "1.0.0"
        assert item["advisory_ids"] == ["CVE-2026-4242"]
        assert item["last_decision_id"] != first_decision_id
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["is_rescan"] is True
        assert decision["verdict"] == "allowed_with_warning"
        assert decision["remediation"]["suggested_versions"] == ["1.0.1"]
        event = gate.storage.list_events("default")[-1]
        assert event["action"] == "package.rescan"
        assert event["outcome"] == "allowed_with_warning"
        assert event["rule_id"] == "known_vulnerabilities"
        assert event["data"]["is_rescan"] is True
        assert event["data"]["warning"]["advisory_ids"] == ["CVE-2026-4242"]
        assert event["data"]["warning"]["automatic_substitution"] is False

        # Cache object remains, and the cached replay now warns without refetch.
        assert gate.cache.stats()["objects"] == 1
        status, headers, body = http_request(link)
        assert status == 200 and body == wheel
        assert headers["X-Guardian-Package-Verdict"] == "allowed_with_warning"
        assert headers["X-Guardian-Package-Cached"] == "true"
        assert headers["X-Guardian-Suggested-Versions"] == "1.0.1"
        assert upstream.count("/packages/demo/demo-1.0.0-py3-none-any.whl") == 1

        # A new malicious feed version rescans, flags inventory and purges cache.
        feed.set_entries(
            advisory_version="adv-2",
            malicious_version="mal-2",
            malicious=[
                {
                    "ecosystem": "pypi",
                    "name": "demo",
                    "versions": ["1.0.0"],
                    "id": "MAL-2026-0009",
                    "summary": "later malicious fixture",
                }
            ],
        )
        status, _, body = http_request(service.url + "/admin/v1/rescan", method="POST", json_body={})
        assert status == 200
        result = json.loads(body)
        assert result["ran"] is True
        assert result["updated"][0]["verdict"] == "blocked"
        assert result["updated"][0]["status"] == "malicious"
        assert result["uninstalled"] == 0
        item = gate.storage.get_inventory_item("default", "pypi", "demo")
        assert item["status"] == "malicious"
        assert item["malicious_ids"] == ["MAL-2026-0009"]
        assert gate.cache.stats()["objects"] == 0
        assert not gate.cache.object_path(sha256_hex(wheel)).exists()
        event = gate.storage.list_events("default")[-1]
        assert event["action"] == "package.rescan"
        assert event["outcome"] == "blocked"
        assert event["rule_id"] == "malicious_package"

        status, headers, _ = http_request(link)
        assert status == 403
        assert headers["X-Guardian-Package-Reason"] == "malicious_package"
        assert gate.cache.stats()["objects"] == 0

        # Events are append-only at the SQLite layer.
        connection = sqlite3.connect(gate.storage.path)
        try:
            with pytest.raises(sqlite3.DatabaseError):
                connection.execute("UPDATE events SET outcome='tampered' WHERE id=1")
            with pytest.raises(sqlite3.DatabaseError):
                connection.execute("DELETE FROM events WHERE id=1")
        finally:
            connection.close()
    finally:
        service.stop()
        gate.close()


def test_admin_endpoints_workspace_allowlist_and_admin_token(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 1\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    gate = make_gate(
        tmp_path,
        upstream,
        admin_token="test-admin-token-123",
        allowed_workspaces=frozenset({"ws-a"}),
    )
    service = service_for(gate)
    try:
        status, _, body = http_request(service.url + "/healthz")
        assert status == 200
        assert json.loads(body)["status"] == "ok"

        status, _, _ = http_request(service.url + "/pypi/simple/demo/")
        assert status == 403
        status, _, _ = http_request(
            service.url + "/pypi/simple/demo/",
            headers={"X-Guardian-Workspace": "ws-b"},
        )
        assert status == 403

        status, _, body = http_request(
            service.url + "/pypi/simple/demo/",
            headers={"X-Guardian-Workspace": "ws-a"},
        )
        assert status == 200
        import html
        import re

        link = html.unescape(re.findall(r'href="([^"]+)"', body.decode())[0])
        status, _, served = http_request(link, headers={"X-Guardian-Workspace": "ws-a"})
        assert status == 200 and served == wheel
        assert gate.storage.get_inventory_item("ws-a", "pypi", "demo")["status"] == "checked"
        assert gate.storage.get_inventory_item("default", "pypi", "demo") is None

        status, _, _ = http_request(service.url + "/admin/v1/cache")
        assert status == 401
        status, _, _ = http_request(
            service.url + "/admin/v1/cache", headers={"Authorization": "Bearer wrong-token"}
        )
        assert status == 401
        auth = {"Authorization": "Bearer test-admin-token-123"}
        status, _, body = http_request(service.url + "/admin/v1/cache?limit=10", headers=auth)
        assert status == 200
        cache_info = json.loads(body)
        assert cache_info["stats"]["objects"] == 1
        assert cache_info["entries"][0]["verdict"] == "allowed"
        assert "path" not in cache_info["entries"][0]

        status, _, body = http_request(
            service.url + "/admin/v1/inventory?workspace=ws-a", headers=auth
        )
        assert status == 200
        assert json.loads(body)["inventory"][0]["name"] == "demo"
        status, _, body = http_request(
            service.url + "/admin/v1/events?workspace=ws-a", headers=auth
        )
        assert status == 200
        assert json.loads(body)["events"]

        status, _, _ = http_request(
            service.url + "/admin/v1/rescan", method="POST", json_body={}
        )
        assert status == 401
        status, _, body = http_request(
            service.url + "/admin/v1/rescan",
            method="POST",
            headers=auth,
            json_body={"force": False},
        )
        assert status == 200
        assert json.loads(body)["ran"] is False
        status, _, body = http_request(
            service.url + "/admin/v1/rescan",
            method="POST",
            headers=auth,
            json_body={"force": True},
        )
        assert status == 200
        assert json.loads(body)["ran"] is True
        status, _, _ = http_request(
            service.url + "/admin/v1/rescan",
            method="POST",
            headers=auth,
            json_body={"unknown": 1},
        )
        assert status == 400
    finally:
        service.stop()
        gate.close()
