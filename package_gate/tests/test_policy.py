from __future__ import annotations

import html
import re
from urllib.parse import urlsplit

from conftest import (
    FeedBasedScanner,
    StaticFeedProvider,
    http_request,
    install_npm_package,
    install_pypi_project,
    make_gate,
    make_tar_gz,
    make_zip,
    service_for,
    sha256_hex,
    sri_sha512,
)
from guardian_package_gate import ScannerUnavailable


def _pypi_links(service_url: str, project: str = "demo") -> dict[str, str]:
    status, _, body = http_request(f"{service_url}/pypi/simple/{project}/")
    assert status == 200
    links = {}
    for href in re.findall(r'href="([^"]+)"', body.decode("utf-8")):
        href = html.unescape(href)
        path = urlsplit(href).path
        links[path.rsplit("/", 1)[-1]] = href
    return links


def test_malicious_blocked_never_cached_and_no_override(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"MALICIOUS = True\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    feed = StaticFeedProvider()
    feed.set_entries(
        advisory_version="adv-1",
        malicious_version="mal-1",
        malicious=[
            {
                "ecosystem": "pypi",
                "name": "demo",
                "versions": ["1.0.0"],
                "id": "MAL-2026-0001",
                "summary": "known malicious test fixture",
            }
        ],
    )
    gate = make_gate(
        tmp_path,
        upstream,
        feed_provider=feed,
        scanner=FeedBasedScanner(),
    )
    service = service_for(gate)
    try:
        link = _pypi_links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, headers, body = http_request(link)
        assert status == 403
        assert headers["X-Guardian-Package-Verdict"] == "blocked"
        assert headers["X-Guardian-Package-Reason"] == "malicious_package"
        assert b"malicious" in body.lower()
        assert gate.cache.stats()["objects"] == 0
        assert gate.cache.stats()["bytes"] == 0
        assert not gate.cache.object_path(sha256_hex(wheel)).exists()
        assert list(gate.cache.root.rglob("*.whl")) == []
        assert gate.storage.list_inventory("default") == []
        decisions = gate.storage.list_decisions("default")
        assert decisions[-1]["verdict"] == "blocked"
        assert decisions[-1]["reason_code"] == "malicious_package"
        events = gate.storage.list_events("default")
        assert events[-1]["outcome"] == "blocked"
        assert events[-1]["rule_id"] == "malicious_package"
        assert events[-1]["data"]["malicious_finding_ids"] == ["MAL-2026-0001"]

        # No override route exists, and no admin request can unblock.
        for path in ("/admin/v1/override", "/admin/v1/unblock", "/admin/v1/allow"):
            status, _, _ = http_request(service.url + path, method="POST", json_body={})
            assert status == 404
            status, _, _ = http_request(service.url + path)
            assert status == 404

        # A repeated request is still blocked and never served from cache.
        status, headers, _ = http_request(link)
        assert status == 403
        assert headers["X-Guardian-Package-Verdict"] == "blocked"
        assert gate.cache.stats()["objects"] == 0
    finally:
        service.stop()
        gate.close()


def test_vulnerable_warning_and_fixed_suggestion_without_substitution(tmp_path, upstream):
    vulnerable = make_zip({"demo/__init__.py": b"VERSION = '1.0.0'\n"})
    fixed = make_zip({"demo/__init__.py": b"VERSION = '1.0.1'\n"})
    install_pypi_project(
        upstream,
        "demo",
        {
            "demo-1.0.0-py3-none-any.whl": vulnerable,
            "demo-1.0.1-py3-none-any.whl": fixed,
        },
    )
    feed = StaticFeedProvider()
    feed.set_entries(
        advisory_version="adv-1",
        malicious_version="mal-0",
        advisories=[
            {
                "ecosystem": "pypi",
                "name": "demo",
                "versions": ["1.0.0"],
                "id": "CVE-2026-0001",
                "severity": "high",
                "summary": "fixture vulnerability",
                "fixed_versions": ["1.0.1"],
            }
        ],
    )
    gate = make_gate(tmp_path, upstream, feed_provider=feed)
    service = service_for(gate)
    try:
        links = _pypi_links(service.url)
        old_link = links["demo-1.0.0-py3-none-any.whl"]
        new_link = links["demo-1.0.1-py3-none-any.whl"]

        status, headers, body = http_request(old_link)
        assert status == 200
        assert body == vulnerable
        assert body != fixed
        assert headers["X-Guardian-Package-Verdict"] == "allowed_with_warning"
        assert headers["X-Guardian-Package-Reason"] == "known_vulnerabilities"
        assert headers["X-Guardian-Advisory-Ids"] == "CVE-2026-0001"
        assert headers["X-Guardian-Suggested-Versions"] == "1.0.1"
        assert headers["X-Guardian-Package-Cached"] == "false"
        assert "unchanged" in headers["Warning"].lower()
        assert upstream.count("/packages/demo/demo-1.0.1-py3-none-any.whl") == 0

        inventory = gate.storage.get_inventory_item("default", "pypi", "demo")
        assert inventory["version"] == "1.0.0"
        assert inventory["status"] == "vulnerable"
        assert inventory["advisory_ids"] == ["CVE-2026-0001"]

        decision = gate.storage.list_decisions("default")[-1]
        assert decision["verdict"] == "allowed_with_warning"
        assert decision["remediation"]["automatic_substitution"] is False
        assert decision["remediation"]["suggested_versions"] == ["1.0.1"]
        assert decision["remediation"]["items"][0]["fixed_versions"] == ["1.0.1"]
        event = gate.storage.list_events("default")[-1]
        assert event["outcome"] == "allowed_with_warning"
        assert event["data"]["suggested_versions"] == ["1.0.1"]
        assert event["data"]["automatic_substitution"] is False

        # Cached replay still carries the warning and still serves 1.0.0 only.
        status, headers, body = http_request(old_link)
        assert status == 200
        assert body == vulnerable
        assert headers["X-Guardian-Package-Cached"] == "true"
        assert headers["X-Guardian-Package-Verdict"] == "allowed_with_warning"
        assert headers["X-Guardian-Suggested-Versions"] == "1.0.1"
        assert upstream.count("/packages/demo/demo-1.0.1-py3-none-any.whl") == 0
        assert upstream.count("/packages/demo/demo-1.0.0-py3-none-any.whl") == 1
        assert new_link  # metadata link exists but was never silently fetched
    finally:
        service.stop()
        gate.close()


def test_unscanned_policy_toggle_direct_source_and_unverified_upstream(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 2\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    gate = make_gate(tmp_path, upstream, upstream_source_verified=False)
    service = service_for(gate)
    try:
        link = _pypi_links(service.url)["demo-1.0.0-py3-none-any.whl"]
        status, headers, body = http_request(link)
        assert status == 200
        assert body == wheel
        assert headers["X-Guardian-Package-Verdict"] == "unscanned"
        assert headers["X-Guardian-Package-Reason"] == "unverified_source"
        assert headers["X-Guardian-Package-Unscanned"] == "true"
        inventory = gate.storage.get_inventory_item("default", "pypi", "demo")
        assert inventory["status"] == "unscanned"

        direct = gate.evaluate_unscanned(
            workspace_id="default",
            ecosystem="pypi",
            name="local-tool",
            version="0.1.0",
            source="direct-url:https://example.invalid/local-tool.tar.gz",
            artifact_digest="sha256:" + "a" * 64,
        )
        assert direct.decision.verdict == "unscanned"
        assert direct.http_status == 200
        assert direct.inventory["status"] == "unscanned"
        assert direct.headers["X-Guardian-Package-Unscanned"] == "true"

        # Strict policy blocks unscanned downloads, including cached unscanned
        # artifacts; nothing is silently treated as checked.
        allow, version = gate.update_policy(allow_unscanned=False)
        assert allow is False and version == 2
        status, headers, _ = http_request(link)
        assert status == 403
        assert headers["X-Guardian-Package-Verdict"] == "blocked"
        assert headers["X-Guardian-Package-Reason"] == "unverified_source_blocked"
        assert upstream.count("/packages/demo/demo-1.0.0-py3-none-any.whl") == 2

        denied = gate.evaluate_unscanned(
            workspace_id="strict-workspace",
            ecosystem="npm",
            name="direct-pkg",
            version="1.0.0",
            source="git:https://example.invalid/direct-pkg.git",
        )
        assert denied.decision.verdict == "blocked"
        assert denied.decision.reason_code == "unscanned_blocked"
        assert denied.http_status == 403
        assert gate.storage.list_inventory("strict-workspace") == []
        event = gate.storage.list_events("strict-workspace")[-1]
        assert event["outcome"] == "blocked"
        assert event["action"] == "package.unscanned_source"
    finally:
        service.stop()
        gate.close()


class SwitchableScanner:
    def __init__(self):
        self.fail = False
        self.calls = 0
        self._inner = FeedBasedScanner()

    def scan(self, artifact, feed):
        self.calls += 1
        if self.fail:
            raise ScannerUnavailable("scanner fixture offline")
        return self._inner.scan(artifact, feed)


def test_scanner_unavailable_holds_new_and_serves_cached_checked(tmp_path, upstream):
    one = make_zip({"demo/__init__.py": b"VERSION = '1.0.0'\n"})
    two = make_zip({"demo/__init__.py": b"VERSION = '2.0.0'\n"})
    install_pypi_project(
        upstream,
        "demo",
        {
            "demo-1.0.0-py3-none-any.whl": one,
            "demo-2.0.0-py3-none-any.whl": two,
        },
    )
    scanner = SwitchableScanner()
    feed = StaticFeedProvider()
    gate = make_gate(tmp_path, upstream, feed_provider=feed, scanner=scanner)
    service = service_for(gate)
    try:
        links = _pypi_links(service.url)
        status, headers, body = http_request(links["demo-1.0.0-py3-none-any.whl"])
        assert status == 200 and body == one
        assert headers["X-Guardian-Package-Cached"] == "false"
        assert scanner.calls == 1
        size_after_first = gate.cache.stats()["bytes"]

        scanner.fail = True
        status, headers, body = http_request(links["demo-2.0.0-py3-none-any.whl"])
        assert status == 503
        assert headers["X-Guardian-Package-Verdict"] == "held"
        assert headers["X-Guardian-Package-Reason"] == "scan_failed"
        assert b"held" in body.lower()
        assert scanner.calls == 2
        assert gate.cache.stats()["objects"] == 1
        assert gate.cache.stats()["bytes"] == size_after_first
        assert not gate.cache.object_path(sha256_hex(two)).exists()
        assert list(gate.quarantine_dir.iterdir()) == []
        assert gate.storage.get_inventory_item("default", "pypi", "demo")["version"] == "1.0.0"

        # Previously checked cached artifact is still served without the scanner.
        status, headers, body = http_request(links["demo-1.0.0-py3-none-any.whl"])
        assert status == 200
        assert body == one
        assert headers["X-Guardian-Package-Verdict"] == "allowed"
        assert headers["X-Guardian-Package-Cached"] == "true"
        assert scanner.calls == 2

        events = gate.storage.list_events("default")
        assert any(event["outcome"] == "held" and event["rule_id"] == "scan_failed" for event in events)
    finally:
        service.stop()
        gate.close()


def test_hash_mismatch_and_missing_hash_are_held_uncached(tmp_path, upstream):
    bad_wheel = make_zip({"demo/__init__.py": b"BAD = 1\n"})
    nohash_wheel = make_zip({"demo/__init__.py": b"NOHASH = 1\n"})
    install_pypi_project(
        upstream,
        "demo",
        {
            "demo-1.0.0-py3-none-any.whl": bad_wheel,
            "demo-1.1.0-py3-none-any.whl": nohash_wheel,
        },
        corrupt_hashes={"demo-1.0.0-py3-none-any.whl": "0" * 64},
        missing_hash={"demo-1.1.0-py3-none-any.whl"},
    )
    tarball = make_tar_gz({"package/index.js": b"bad = 1\n"})
    _, tarball_paths = install_npm_package(
        upstream,
        "npm-demo",
        {"1.0.0": tarball},
        corrupt_integrity={"1.0.0": sri_sha512(b"different bytes")},
    )
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        links = _pypi_links(service.url)
        status, headers, body = http_request(links["demo-1.0.0-py3-none-any.whl"])
        assert status == 502
        assert headers["X-Guardian-Package-Verdict"] == "held"
        assert headers["X-Guardian-Package-Reason"] == "hash_mismatch"
        assert b"hash" in body.lower()
        assert gate.cache.stats()["objects"] == 0
        assert not gate.cache.object_path(sha256_hex(bad_wheel)).exists()
        assert list(gate.quarantine_dir.iterdir()) == []
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["reason_code"] == "hash_mismatch"
        assert decision["artifact_digest"] == sha256_hex(bad_wheel)

        status, headers, _ = http_request(links["demo-1.1.0-py3-none-any.whl"])
        assert status == 502
        assert headers["X-Guardian-Package-Reason"] == "signature_not_verified"
        assert gate.cache.stats()["objects"] == 0
        assert upstream.count("/packages/demo/demo-1.1.0-py3-none-any.whl") == 1

        status, _, metadata_body = http_request(service.url + "/npm/npm-demo")
        assert status == 200
        import json

        metadata = json.loads(metadata_body)
        tarball_url = metadata["versions"]["1.0.0"]["dist"]["tarball"]
        status, headers, _ = http_request(tarball_url)
        assert status == 502
        assert headers["X-Guardian-Package-Reason"] == "hash_mismatch"
        assert gate.cache.stats()["objects"] == 0
        assert upstream.count(tarball_paths["1.0.0"]) == 1
    finally:
        service.stop()
        gate.close()
