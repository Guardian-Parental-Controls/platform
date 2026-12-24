from __future__ import annotations

import html
import json
import re
import sqlite3

from conftest import (
    StaticFeedProvider,
    http_request,
    install_pypi_project,
    make_config,
    make_gate,
    make_zip,
    service_for,
    sha256_hex,
)
from guardian_package_gate import (
    GATE_VERSION,
    Gate,
    ScanReport,
    build_provenance,
)
from guardian_package_gate.reporting import decision_to_report
from guardian_package_gate.storage import SCHEMA, Storage


def _links(service_url: str, project: str = "demo") -> dict[str, str]:
    status, _, body = http_request(f"{service_url}/pypi/simple/{project}/")
    assert status == 200
    links = {}
    for href in re.findall(r'href="([^"]+)"', body.decode("utf-8")):
        href = html.unescape(href)
        links[href.split("?", 1)[0].rsplit("/", 1)[-1]] = href
    return links


def test_provenance_attached_everywhere_for_clean_fetch(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 1\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    feed = StaticFeedProvider()
    feed.set_entries(advisory_version="adv-1", malicious_version="mal-1")
    gate = make_gate(tmp_path, upstream, feed_provider=feed)
    service = service_for(gate)
    try:
        link = _links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, _, body = http_request(link)
        assert status == 200 and body == wheel
        digest = sha256_hex(wheel)
        decision = gate.storage.list_decisions("default")[-1]
        provenance = decision["provenance"]
        assert provenance["gate"] == "guardian_package_gate"
        assert provenance["gate_version"] == GATE_VERSION
        assert provenance["ecosystem"] == "pypi"
        assert provenance["name"] == "demo"
        assert provenance["requested_version"] == "1.0.0"
        assert provenance["artifact_sha256"] == digest
        assert provenance["artifact_digest"] == f"sha256:{digest}"
        assert provenance["source"].startswith("pypi:")
        assert provenance["source_verified"] is True
        assert provenance["signature_verified"] is True
        assert provenance["cached"] is False
        assert provenance["is_rescan"] is False
        assert provenance["upstream"]["identity"].startswith("pypi:http://127.0.0.1:")
        assert provenance["upstream"]["origin"] == upstream.url
        assert provenance["upstream"]["url"].endswith(
            "/packages/demo/demo-1.0.0-py3-none-any.whl"
        )
        assert provenance["feed"]["advisory_version"] == "adv-1"
        assert provenance["feed"]["malicious_version"] == "mal-1"
        assert provenance["feed"]["version"] == "adv-1+mal-1"
        assert provenance["feed"]["available"] is True
        assert provenance["scanner"]["engine"] == "local-fixture-feed-lookup"
        assert provenance["scanner"]["status"] == "completed"
        assert provenance["checks"]["signature_verified"] is True
        assert provenance["checks"]["source_verified"] is True
        assert provenance["checks"]["expected_hashes"][0]["algorithm"] == "sha256"
        assert provenance["checks"]["expected_hashes"][0]["source"] == "pypi-link"
        assert decision["findings"]["provenance"] == provenance

        event = gate.storage.list_events("default")[-1]
        assert event["data"]["provenance"] == provenance
        inventory = gate.storage.get_inventory_item("default", "pypi", "demo")
        assert inventory["provenance"] == provenance
        cache_entries = gate.storage.list_cache_entries()
        assert cache_entries[0]["findings"]["provenance"] == provenance

        status, _, body = http_request(service.url + "/admin/v1/decisions?workspace=default")
        assert status == 200
        payload = json.loads(body)
        assert payload["workspace_id"] == "default"
        assert payload["decisions"][-1]["provenance"]["artifact_sha256"] == digest
        status, _, body = http_request(service.url + "/admin/v1/cache")
        assert status == 200
        assert json.loads(body)["entries"][0]["findings"]["provenance"]["gate_version"] == GATE_VERSION
    finally:
        service.stop()
        gate.close()


def test_build_provenance_is_deterministic_and_keeps_upstream_metadata():
    first = build_provenance(
        ecosystem="npm",
        name="demo",
        version="1.0.0",
        artifact_sha256="a" * 64,
        upstream_identity="npm:https://registry.npmjs.org",
        upstream_url="https://registry.npmjs.org/demo/-/demo-1.0.0.tgz?token=secret#frag",
        source="npm:test",
        source_verified=True,
        signature_verified=True,
        feed={"advisory_version": "a", "malicious_version": "m", "version": "a+m"},
        scanner_engine="clamav-clamd+yara-external",
        scanner_status="completed",
        checks={"expected_hashes": []},
        upstream_provenance={"registry": {"digest": "sha512-abc", "provenance": "sigstore"}},
    )
    second = build_provenance(
        ecosystem="npm",
        name="demo",
        version="1.0.0",
        artifact_sha256="a" * 64,
        upstream_identity="npm:https://registry.npmjs.org",
        upstream_url="https://registry.npmjs.org/demo/-/demo-1.0.0.tgz?token=secret#frag",
        source="npm:test",
        source_verified=True,
        signature_verified=True,
        feed={"advisory_version": "a", "malicious_version": "m", "version": "a+m"},
        scanner_engine="clamav-clamd+yara-external",
        scanner_status="completed",
        checks={"expected_hashes": []},
        upstream_provenance={"registry": {"digest": "sha512-abc", "provenance": "sigstore"}},
    )
    assert first == second
    assert first["upstream"]["url"] == "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"
    assert first["upstream"]["origin"] == "https://registry.npmjs.org"
    assert first["upstream"]["metadata"]["registry"]["digest"] == "sha512-abc"
    assert first["scanner"]["engine"] == "clamav-clamd+yara-external"


def test_provenance_for_cached_replay_and_custom_scanner_engine(tmp_path, upstream):
    class NamedScanner:
        engine_name = "clamav-clamd+yara-external"

        def scan(self, artifact, feed):
            return ScanReport(status="completed", engine=self.engine_name)

    wheel = make_zip({"demo/__init__.py": b"VALUE = 2\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    gate = make_gate(tmp_path, upstream, scanner=NamedScanner())
    service = service_for(gate)
    try:
        link = _links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, _, _ = http_request(link)
        assert status == 200
        first = gate.storage.list_decisions("default")[-1]["provenance"]
        assert first["scanner"]["engine"] == "clamav-clamd+yara-external"
        assert first["cached"] is False
        status, _, _ = http_request(link)
        assert status == 200
        second = gate.storage.list_decisions("default")[-1]["provenance"]
        assert second["cached"] is True
        assert second["scanner"]["engine"] == "clamav-clamd+yara-external"
        assert second["checks"]["cached_prior_decision"] is True
        assert second["checks"]["original_scan_status"] == "completed"
        assert second["artifact_sha256"] == first["artifact_sha256"]
        assert second["feed"] == first["feed"]
    finally:
        service.stop()
        gate.close()


def test_provenance_for_holds_unscanned_and_upstream_failure(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 3\n"})
    install_pypi_project(
        upstream,
        "demo",
        {"demo-1.0.0-py3-none-any.whl": wheel},
        corrupt_hashes={"demo-1.0.0-py3-none-any.whl": "0" * 64},
    )
    gate = make_gate(tmp_path / "mismatch", upstream)
    service = service_for(gate)
    try:
        link = _links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, _, _ = http_request(link)
        assert status == 502
        decision = gate.storage.list_decisions("default")[-1]
        prov = decision["provenance"]
        assert prov["artifact_sha256"] == sha256_hex(wheel)
        assert prov["signature_verified"] is False
        assert prov["checks"]["hash_mismatch"]
        assert prov["upstream"]["origin"] == upstream.url
        assert decision["findings"]["provenance"] == prov
        assert gate.storage.list_events("default")[-1]["data"]["provenance"] == prov

        direct = gate.evaluate_unscanned(
            workspace_id="default",
            ecosystem="apt",
            name="local-pkg",
            version="0.1",
            source="direct-url:https://example.invalid/pkg.deb",
            artifact_digest="sha256:" + "b" * 64,
        )
        assert direct.provenance["ecosystem"] == "apt"
        assert direct.provenance["requested_version"] == "0.1"
        assert direct.provenance["artifact_sha256"] == "b" * 64
        assert direct.provenance["checks"]["evaluated_as"] == "unscanned_source"
        assert direct.provenance["source"] == "direct-url:https://example.invalid/pkg.deb"
        direct_decision = gate.storage.list_decisions("default")[-1]
        assert direct_decision["provenance"] == direct.provenance
        inventory = gate.storage.get_inventory_item("default", "apt", "local-pkg")
        assert inventory["provenance"] == direct.provenance
    finally:
        service.stop()
        gate.close()

    # Archive limit failure carries provenance too.
    many = make_zip({"a": b"a", "b": b"b", "c": b"c"})
    install_pypi_project(upstream, "many", {"many-1.0.0-py3-none-any.whl": many})
    archive_gate = make_gate(
        tmp_path / "archive", upstream, max_archive_entries=2
    )
    service = service_for(archive_gate)
    try:
        link = _links(service.url, "many")["many-1.0.0-py3-none-any.whl"]
        status, _, _ = http_request(link)
        assert status == 422
        prov = archive_gate.storage.list_decisions("default")[-1]["provenance"]
        assert prov["checks"]["archive_error"]
        assert prov["signature_verified"] is True
    finally:
        service.stop()
        archive_gate.close()

    # Upstream failure records the upstream error checks and origin.
    upstream.set_route(
        "/packages/demo/demo-1.0.0-py3-none-any.whl",
        500,
        {"Content-Type": "text/plain"},
        "boom",
    )
    fail_gate = make_gate(tmp_path / "upstream-fail", upstream)
    service = service_for(fail_gate)
    try:
        link = _links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, _, _ = http_request(link)
        assert status == 502
        prov = fail_gate.storage.list_decisions("default")[-1]["provenance"]
        assert prov["checks"]["upstream_error"]
        assert prov["checks"]["upstream_status"] == 500
        assert prov["upstream"]["url"].endswith("demo-1.0.0-py3-none-any.whl")
    finally:
        service.stop()
        fail_gate.close()


def test_provenance_for_rescan_updates_decisions_events_inventory(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 4\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    feed = StaticFeedProvider()
    feed.set_entries(advisory_version="adv-1", malicious_version="mal-1")
    gate = make_gate(tmp_path, upstream, feed_provider=feed)
    service = service_for(gate)
    try:
        link = _links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, _, _ = http_request(link)
        assert status == 200
        feed.set_entries(
            advisory_version="adv-2",
            malicious_version="mal-2",
            malicious=[
                {
                    "ecosystem": "pypi",
                    "name": "demo",
                    "versions": ["1.0.0"],
                    "id": "MAL-PROV-1",
                    "summary": "provenance rescan",
                }
            ],
        )
        status, _, body = http_request(
            service.url + "/admin/v1/rescan",
            method="POST",
            json_body={"workspace_id": "default"},
        )
        assert status == 200 and json.loads(body)["ran"] is True
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["is_rescan"] is True
        prov = decision["provenance"]
        assert prov["is_rescan"] is True
        assert prov["feed"]["advisory_version"] == "adv-2"
        assert prov["feed"]["malicious_version"] == "mal-2"
        assert prov["scanner"]["engine"] == "feed-rescan"
        assert prov["checks"]["rescan_feed_version"] == "adv-2+mal-2"
        assert prov["checks"]["malicious_findings"] == 1
        event = gate.storage.list_events("default")[-1]
        assert event["action"] == "package.rescan"
        assert event["data"]["provenance"] == prov
        inventory = gate.storage.get_inventory_item("default", "pypi", "demo")
        assert inventory["status"] == "malicious"
        assert inventory["provenance"]["feed"]["malicious_version"] == "mal-2"
    finally:
        service.stop()
        gate.close()


def test_legacy_storage_migration_adds_provenance_columns(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    old_schema = SCHEMA.replace("    provenance_json TEXT,\n", "")
    connection = sqlite3.connect(path)
    try:
        connection.executescript(old_schema)
        connection.execute(
            """
            INSERT INTO decisions(
                workspace_id, request_id, ecosystem, name, version, source,
                source_verified, artifact_digest, filename, upstream_identity,
                scan_status, cached, verdict, reason_code, explanation,
                findings_json, remediation_json, policy_version, advisory_version,
                is_rescan, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "default", None, "pypi", "old", "1.0.0", "pypi:old", 1,
                "c" * 64, "old-1.0.0-py3-none-any.whl", "pypi:old",
                "completed", 0, "allowed", "no_known_issues", "old",
                "{}", None, 1, "v1", 0, "2026-01-01T00:00:00.000Z",
            ),
        )
        connection.commit()
    finally:
        connection.close()
    # Raw legacy database lacks provenance column until Storage migrates it.
    raw = sqlite3.connect(path)
    try:
        names = {row[1] for row in raw.execute("PRAGMA table_info(decisions)")}
        assert "provenance_json" not in names
    finally:
        raw.close()

    storage = Storage(path)
    try:
        legacy = storage.list_decisions("default")[0]
        assert legacy["provenance"] == {}
        storage.record_decision(
            {
                "workspace_id": "default",
                "ecosystem": "pypi",
                "name": "new",
                "version": "2.0.0",
                "source": "pypi:new",
                "source_verified": True,
                "artifact_digest": "d" * 64,
                "filename": "new-2.0.0-py3-none-any.whl",
                "upstream_identity": "pypi:new",
                "scan_status": "completed",
                "cached": False,
                "verdict": "allowed",
                "reason_code": "no_known_issues",
                "explanation": "new",
                "findings": {},
                "remediation": None,
                "policy_version": 1,
                "advisory_version": "v2",
                "is_rescan": False,
                "provenance": {"gate_version": GATE_VERSION, "artifact_sha256": "d" * 64},
            }
        )
        newest = storage.list_decisions("default")[-1]
        assert newest["provenance"]["gate_version"] == GATE_VERSION
        item = storage.upsert_inventory(
            workspace_id="default",
            ecosystem="pypi",
            name="new",
            version="2.0.0",
            artifact_digest="d" * 64,
            status="checked",
            advisory_ids=[],
            malicious_ids=[],
            last_decision_id=2,
            provenance={"gate_version": GATE_VERSION},
        )
        assert item["provenance"]["gate_version"] == GATE_VERSION
    finally:
        storage.close()


def test_admin_decisions_endpoint_auth_and_workspace_filter(tmp_path, upstream):
    gate = make_gate(
        tmp_path,
        upstream,
        admin_token="admin-secret-token",
    )
    service = service_for(gate)
    auth = {"Authorization": "Bearer admin-secret-token"}
    try:
        gate.evaluate_unscanned(
            workspace_id="default",
            ecosystem="npm",
            name="one",
            version="1.0.0",
            source="direct-url:https://example.invalid/one.tgz",
        )
        gate.evaluate_unscanned(
            workspace_id="ws-two",
            ecosystem="npm",
            name="two",
            version="2.0.0",
            source="direct-url:https://example.invalid/two.tgz",
        )
        status, _, _ = http_request(service.url + "/admin/v1/decisions?workspace=default")
        assert status == 401
        status, _, body = http_request(
            service.url + "/admin/v1/decisions?workspace=ws-two", headers=auth
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["workspace_id"] == "ws-two"
        assert len(payload["decisions"]) == 1
        assert payload["decisions"][0]["name"] == "two"
        assert payload["decisions"][0]["provenance"]["name"] == "two"
        status, _, _ = http_request(
            service.url + "/admin/v1/decisions?workspace=ws-two&limit=0", headers=auth
        )
        assert status == 400
        status, _, _ = http_request(
            service.url + "/admin/v1/decisions?workspace=bad%20space", headers=auth
        )
        assert status == 400
    finally:
        service.stop()
        gate.close()


def test_reporting_payload_does_not_send_unsupported_provenance_fields(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 5\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        link = _links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, _, _ = http_request(link)
        assert status == 200
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["provenance"]["gate_version"] == GATE_VERSION
        report = decision_to_report(decision)
        assert set(report) == {
            "request_id",
            "ecosystem",
            "name",
            "version",
            "source",
            "source_verified",
            "artifact_digest",
            "scan_status",
            "cached",
            "signature_verified",
            "malicious_findings",
            "vulnerabilities",
            "is_rescan",
            "scan_engine",
        }
        assert "provenance" not in report
    finally:
        service.stop()
        gate.close()
