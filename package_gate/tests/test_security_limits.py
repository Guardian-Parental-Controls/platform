from __future__ import annotations

import html
import os
import re
import time
import zipfile
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import (
    FeedBasedScanner,
    StaticFeedProvider,
    http_request,
    install_npm_package,
    install_pypi_project,
    make_gate,
    make_tar_gz,
    make_zip,
    make_config,
    service_for,
    sha256_hex,
    sri_sha512,
)
from guardian_package_gate import ConfigError, GateConfig, Gate, StaticFeedProvider
from guardian_package_gate.archive_safety import ArchiveLimitError, inspect_archive
from guardian_package_gate.util import safe_filename


def _wheel_link(service_url: str, filename: str) -> str:
    status, _, body = http_request(service_url + "/pypi/simple/demo/")
    assert status == 200
    for href in re.findall(r'href="([^"]+)"', body.decode()):
        href = html.unescape(href)
        if href.split("?", 1)[0].endswith(filename):
            return href
    raise AssertionError("link not found")


def test_cache_is_content_addressed_bounded_and_evicts_lru(tmp_path, upstream):
    one_payload = os.urandom(500)
    two_payload = os.urandom(500)
    one = make_zip({"demo/one.bin": one_payload})
    two = make_zip({"demo/two.bin": two_payload})
    install_pypi_project(
        upstream,
        "demo",
        {
            "demo-1.0.0-py3-none-any.whl": one,
            "demo-2.0.0-py3-none-any.whl": two,
        },
    )
    max_cache = max(len(one), len(two)) + 80
    assert len(one) + len(two) > max_cache
    gate = make_gate(
        tmp_path,
        upstream,
        max_cache_bytes=max_cache,
        max_artifact_bytes=max_cache * 4,
    )
    service = service_for(gate)
    try:
        link_one = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
        link_two = _wheel_link(service.url, "demo-2.0.0-py3-none-any.whl")
        status, headers, body = http_request(link_one)
        assert status == 200 and body == one
        digest_one = sha256_hex(one)
        path_one = gate.cache.object_path(digest_one)
        assert path_one.name == digest_one
        assert path_one.read_bytes() == one
        assert gate.cache.stats()["objects"] == 1
        assert gate.cache.stats()["bytes"] <= max_cache

        status, _, body = http_request(link_two)
        assert status == 200 and body == two
        digest_two = sha256_hex(two)
        assert gate.cache.stats()["objects"] == 1
        assert gate.cache.stats()["bytes"] <= max_cache
        assert not path_one.exists()
        assert gate.cache.object_path(digest_two).exists()
        assert [row["digest"] for row in gate.storage.list_cache_objects()] == [digest_two]

        status, headers, body = http_request(link_two)
        assert status == 200
        assert headers["X-Guardian-Package-Cached"] == "true"
        assert upstream.count("/packages/demo/demo-2.0.0-py3-none-any.whl") == 1

        # The evicted artifact is fetched again rather than served from cache.
        status, headers, body = http_request(link_one)
        assert status == 200 and body == one
        assert headers["X-Guardian-Package-Cached"] == "false"
        assert upstream.count("/packages/demo/demo-1.0.0-py3-none-any.whl") == 2
        assert gate.cache.stats()["bytes"] <= max_cache
        assert gate.cache.stats()["objects"] == 1
    finally:
        service.stop()
        gate.close()


def test_artifact_size_limits_and_archive_entry_limits_fail_closed(tmp_path, upstream):
    big = make_zip({"demo/big.bin": os.urandom(1000)})
    tiny_limit_gate = make_gate(
        tmp_path / "gate-cache",
        upstream,
        max_cache_bytes=200,
        max_artifact_bytes=5000,
    )
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": big})
    service = service_for(tiny_limit_gate)
    try:
        link = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
        status, headers, body = http_request(link)
        assert status == 413
        assert headers["X-Guardian-Package-Reason"] == "cache_capacity_exceeded"
        assert tiny_limit_gate.cache.stats()["objects"] == 0
        assert list(tiny_limit_gate.quarantine_dir.iterdir()) == []
    finally:
        service.stop()
        tiny_limit_gate.close()

    # Artifact larger than max_artifact_bytes is rejected while streaming.
    huge = make_zip({"demo/huge.bin": os.urandom(3000)})
    upstream.set_route(
        "/packages/demo/demo-1.0.0-py3-none-any.whl",
        200,
        {"Content-Type": "application/octet-stream"},
        huge,
    )
    upstream.set_route(
        "/simple/demo/",
        200,
        {"Content-Type": "text/html"},
        f'<a href="/packages/demo/demo-1.0.0-py3-none-any.whl#sha256={sha256_hex(huge)}">demo-1.0.0-py3-none-any.whl</a>',
    )
    max_artifact_gate = make_gate(
        tmp_path / "gate-artifact",
        upstream,
        max_cache_bytes=5000,
        max_artifact_bytes=1000,
    )
    service = service_for(max_artifact_gate)
    try:
        link = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
        status, headers, _ = http_request(link)
        assert status == 413
        assert headers["X-Guardian-Package-Reason"] == "artifact_too_large"
        assert max_artifact_gate.cache.stats()["objects"] == 0
        assert list(max_artifact_gate.quarantine_dir.iterdir()) == []
    finally:
        service.stop()
        max_artifact_gate.close()

    # Archive with more entries than the configured limit is held pre-scan.
    many = make_zip({"demo/a": b"a", "demo/b": b"b", "demo/c": b"c"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": many})
    archive_gate = make_gate(
        tmp_path / "gate-archive",
        upstream,
        max_archive_entries=2,
        max_archive_uncompressed_bytes=10000,
    )
    service = service_for(archive_gate)
    try:
        link = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
        status, headers, _ = http_request(link)
        assert status == 422
        assert headers["X-Guardian-Package-Reason"] == "archive_limit_exceeded"
        assert archive_gate.cache.stats()["objects"] == 0
        assert list(archive_gate.quarantine_dir.iterdir()) == []
    finally:
        service.stop()
        archive_gate.close()


def test_archive_inspection_never_extracts_and_flags_traversal(tmp_path):
    evil_path = tmp_path / "evil.txt"
    archive_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../evil.txt", "nope")
        archive.writestr("/absolute.txt", "nope")
        archive.writestr("normal/file.txt", "ok")
    summary = inspect_archive(
        archive_path, "evil.zip", max_entries=10, max_uncompressed_bytes=1000
    )
    assert summary.entries == 3
    assert summary.suspicious_paths == ("../evil.txt", "/absolute.txt")
    assert not evil_path.exists()
    assert not (tmp_path / "absolute.txt").exists()
    assert sorted(path.name for path in tmp_path.iterdir()) == ["evil.zip"]

    too_many = tmp_path / "many.tar.gz"
    too_many.write_bytes(make_tar_gz({f"f{i}": b"x" for i in range(4)}))
    with pytest.raises(ArchiveLimitError):
        inspect_archive(too_many, "many.tar.gz", max_entries=2, max_uncompressed_bytes=1000)

    # Gate records suspicious archive metadata but still never extracts.
    wheel = make_zip({"../evil.txt": b"nope", "demo/__init__.py": b"ok"})
    upstream = __import__("conftest").FakeUpstream()
    try:
        install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
        gate = make_gate(tmp_path / "gate", upstream)
        service = service_for(gate)
        try:
            link = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
            status, _, body = http_request(link)
            assert status == 200 and body == wheel
            assert not (tmp_path / "evil.txt").exists()
            decision = gate.storage.list_decisions("default")[-1]
            assert decision["findings"]["archive"]["suspicious_paths"] == ["../evil.txt"]
        finally:
            service.stop()
            gate.close()
    finally:
        upstream.close()


@pytest.mark.parametrize(
    "bad_path",
    [
        "/pypi/files/..%2f..%2fetc%2fpasswd?token=x",
        "/pypi/simple/..%2f..%2fetc/",
        "/npm/..%2f..%2fetc",
        "/npm/..%2f..%2fetc/-/foo.tgz?token=x",
        "/npm/@scope%2F..%2F..%2Fetc",
    ],
)
def test_http_routes_reject_path_traversal(tmp_path, upstream, bad_path):
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        status, _, _ = http_request(service.url + bad_path)
        assert status in {400, 403, 404}
        assert status != 200
    finally:
        service.stop()
        gate.close()


def test_forged_paths_tokens_and_unapproved_upstream_origin(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 1\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        link = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
        parsed = urlsplit(link)
        token = parse_qs(parsed.query)["token"][0]

        # Valid token used with a different filename fails.
        status, _, _ = http_request(service.url + "/pypi/files/other.whl?token=" + token)
        assert status == 400
        # Tampered signature fails.
        tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
        status, _, _ = http_request(
            service.url + "/pypi/files/demo-1.0.0-py3-none-any.whl?token=" + tampered
        )
        assert status == 400
        # Cross-ecosystem token use fails.
        status, _, _ = http_request(
            service.url
            + "/npm/demo/-/demo-1.0.0.tgz?token="
            + token
        )
        assert status == 400
        # Missing token fails.
        status, _, _ = http_request(service.url + "/pypi/files/demo-1.0.0-py3-none-any.whl")
        assert status == 400

        # A correctly signed token pointing outside configured origins is refused.
        rogue = gate.signer.sign(
            {
                "v": 1,
                "kind": "pypi_file",
                "url": "http://127.0.0.1:9/etc/passwd",
                "filename": "demo-1.0.0-py3-none-any.whl",
                "name": "demo",
                "expected": [],
                "source_verified": True,
            }
        )
        status, headers, _ = http_request(
            service.url
            + "/pypi/files/demo-1.0.0-py3-none-any.whl?token="
            + rogue
        )
        assert status == 400
        assert gate.cache.stats()["objects"] == 0
        with pytest.raises(ValueError):
            safe_filename("../etc/passwd")
        with pytest.raises(ValueError):
            gate.cache.object_path("../etc/passwd")
        assert not (tmp_path / "etc").exists()
    finally:
        service.stop()
        gate.close()


def test_upstream_errors_redirects_and_config_safety(tmp_path, upstream):
    upstream.set_route("/simple/missing/", 404, {"Content-Type": "text/plain"}, "no")
    upstream.set_route("/simple/broken/", 500, {"Content-Type": "text/plain"}, "boom")
    upstream.set_route(
        "/simple/redirect/",
        302,
        {"Location": "http://127.0.0.1:9/evil"},
        "",
    )
    wheel = make_zip({"demo/__init__.py": b"VALUE = 1\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    gate = make_gate(tmp_path, upstream)
    service = service_for(gate)
    try:
        status, _, _ = http_request(service.url + "/pypi/simple/missing/")
        assert status == 404
        status, _, _ = http_request(service.url + "/pypi/simple/broken/")
        assert status == 502
        status, _, _ = http_request(service.url + "/pypi/simple/redirect/")
        assert status == 502

        link = _wheel_link(service.url, "demo-1.0.0-py3-none-any.whl")
        upstream.set_route(
            "/packages/demo/demo-1.0.0-py3-none-any.whl",
            500,
            {"Content-Type": "text/plain"},
            "upstream failure",
        )
        status, headers, body = http_request(link)
        assert status == 502
        assert headers["X-Guardian-Package-Verdict"] == "held"
        assert headers["X-Guardian-Package-Reason"] == "upstream_error"
        assert b"upstream" in body.lower()
        assert gate.cache.stats()["objects"] == 0
        assert list(gate.quarantine_dir.iterdir()) == []
        assert gate.storage.list_decisions("default")[-1]["reason_code"] == "upstream_error"
    finally:
        service.stop()
        gate.close()

    with pytest.raises(ConfigError):
        make_config(tmp_path / "bad-config", upstream.url, allow_private_upstreams=False)
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "bad-config-2",
            pypi_simple_url="http://pypi.org/simple",
            npm_registry_url="https://registry.npmjs.org",
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "bad-config-3",
            pypi_simple_url="https://user:pass@pypi.org/simple",
        )
