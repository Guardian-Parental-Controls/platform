from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

import pytest

from conftest import (
    FakeUpstream,
    StaticFeedProvider,
    http_request,
    make_config,
    make_gate,
    make_tar_gz,
    service_for,
    sha256_hex,
)
from guardian_package_gate import AptDenied, ConfigError, GateConfig
from guardian_package_gate.archive_safety import ArchiveLimitError, inspect_archive
from guardian_package_gate.reporting import decision_to_report


def _ar_member(name: str, data: bytes) -> bytes:
    field_name = (name + "/")[:16]
    header = (
        f"{field_name:<16}{0:<12}{0:<6}{0:<6}{0o100644:<8}{len(data):<10}`\n"
    ).encode("ascii")
    assert len(header) == 60
    return header + data + (b"\n" if len(data) % 2 else b"")


def make_deb(payload: bytes = b"hello-deb", *, suspicious: bool = False) -> bytes:
    control = make_tar_gz(
        {
            "control": (
                b"Package: demo\nVersion: 1.0.0\nArchitecture: amd64\n"
                b"Description: test package\n"
            )
        }
    )
    entries = {"usr/share/demo/readme.txt": payload}
    if suspicious:
        entries["../evil.txt"] = b"do not extract"
    data = make_tar_gz(entries)
    return (
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", control)
        + _ar_member("data.tar.gz", data)
    )


def _clearsign(text: str) -> bytes:
    escaped = "\n".join(("- " + line) if line.startswith("-") else line for line in text.splitlines())
    return (
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA256\n\n"
        + escaped
        + "\n-----BEGIN PGP SIGNATURE-----\n\n"
        "FAKEFAKEFAKEFAKE\n"
        "-----END PGP SIGNATURE-----\n"
    ).encode("utf-8")


def install_apt_repo(
    upstream: FakeUpstream,
    packages: list[dict],
    *,
    suite: str = "bookworm",
    component: str = "main",
    arch: str = "amd64",
    base_path: str = "/debian",
    inrelease: bool = True,
    release: bool = True,
    build_release: bool = True,
    include_packages_checksum: bool = True,
    packages_text_override: str | None = None,
) -> dict:
    base = base_path.rstrip("/")
    stanzas = []
    entries = {}
    for spec in packages:
        name = spec["name"]
        version = spec.get("version", "1.0.0")
        package_arch = spec.get("architecture", arch)
        data = spec.get("data", make_deb(f"payload-{name}-{version}".encode()))
        filename = spec.get(
            "filename", f"pool/{component}/{name[0]}/{name}/{name}_{version}_{package_arch}.deb"
        )
        upstream.set_route(
            f"{base}/{filename}",
            200,
            {"Content-Type": "application/octet-stream"},
            data,
        )
        digest = sha256_hex(data)
        stanza = (
            f"Package: {name}\n"
            f"Version: {version}\n"
            f"Architecture: {package_arch}\n"
            f"Filename: {filename}\n"
            f"Size: {len(data)}\n"
            f"SHA256: {digest}\n"
            f"SHA512: {hashlib.sha512(data).hexdigest()}\n"
            f"Description: test package\n"
            f" continuation line\n"
        )
        stanzas.append(stanza)
        entries[filename] = {
            "name": name,
            "version": version,
            "architecture": package_arch,
            "filename": filename,
            "data": data,
            "sha256": digest,
            "upstream_path": f"{base}/{filename}",
        }
    packages_text = (
        packages_text_override
        if packages_text_override is not None
        else "\n".join(stanzas) + ("\n" if stanzas else "")
    )
    packages_bytes = packages_text.encode("utf-8")
    packages_gz = gzip.compress(packages_bytes, mtime=0)
    packages_rel = f"{component}/binary-{arch}/Packages"
    packages_gz_rel = packages_rel + ".gz"
    upstream.set_route(
        f"{base}/dists/{suite}/{packages_rel}",
        200,
        {"Content-Type": "text/plain"},
        packages_bytes,
    )
    upstream.set_route(
        f"{base}/dists/{suite}/{packages_gz_rel}",
        200,
        {"Content-Type": "application/gzip"},
        packages_gz,
    )

    if build_release:
        lines = [
            "Origin: Test Apt Repository",
            f"Suite: {suite}",
            f"Codename: {suite}",
            f"Architectures: {arch}",
            f"Components: {component}",
        ]
        if include_packages_checksum:
            lines.append("SHA256:")
            lines.append(
                f" {sha256_hex(packages_gz)} {len(packages_gz)} {packages_gz_rel}"
            )
            lines.append(
                f" {sha256_hex(packages_bytes)} {len(packages_bytes)} {packages_rel}"
            )
        release_text = "\n".join(lines) + "\n"
        release_bytes = release_text.encode("utf-8")
        inrelease_bytes = _clearsign(release_text)
        if release:
            upstream.set_route(
                f"{base}/dists/{suite}/Release",
                200,
                {"Content-Type": "text/plain"},
                release_bytes,
            )
        if inrelease:
            upstream.set_route(
                f"{base}/dists/{suite}/InRelease",
                200,
                {"Content-Type": "text/plain"},
                inrelease_bytes,
            )
    else:
        release_bytes = b""
        inrelease_bytes = b""

    return {
        "base": base,
        "suite": suite,
        "component": component,
        "arch": arch,
        "entries": entries,
        "packages_bytes": packages_bytes,
        "packages_gz": packages_gz,
        "packages_rel": packages_rel,
        "packages_gz_rel": packages_gz_rel,
        "release_bytes": release_bytes,
        "inrelease_bytes": inrelease_bytes,
        "inrelease_sha256": sha256_hex(inrelease_bytes),
        "release_sha256": sha256_hex(release_bytes),
    }


def _apt_gate(tmp_path: Path, upstream: FakeUpstream, info: dict, **overrides):
    config_overrides = dict(
        apt_upstream_url=f"{upstream.url}{info['base']}",
        apt_distributions=(info["suite"],),
        apt_architectures=(info["arch"],),
        apt_components=(info["component"],),
    )
    config_overrides.update(overrides)
    return make_gate(tmp_path, upstream, **config_overrides)


def _metadata_path(info: dict, filename: str) -> str:
    return f"/apt/dists/{info['suite']}/{info['component']}/binary-{info['arch']}/{filename}"


def test_apt_metadata_clean_package_cache_inventory_provenance_and_reporting(tmp_path, upstream):
    info = install_apt_repo(
        upstream,
        [{"name": "demo", "version": "1.0.0", "data": make_deb(b"apt-payload")}],
    )
    gate = _apt_gate(
        tmp_path,
        upstream,
        info,
        apt_trusted_release_sha256={
            f"{info['suite']}/InRelease": info["inrelease_sha256"]
        },
    )
    service = service_for(gate)
    try:
        status, _, body = http_request(
            service.url + f"/apt/dists/{info['suite']}/InRelease"
        )
        assert status == 200
        assert body == info["inrelease_bytes"]

        status, _, body = http_request(
            service.url + _metadata_path(info, "Packages.gz")
        )
        assert status == 200
        assert body == info["packages_gz"]

        entry = info["entries"]["pool/main/d/demo/demo_1.0.0_amd64.deb"]
        pool_url = service.url + "/apt/" + entry["filename"]
        status, headers, served = http_request(pool_url)
        assert status == 200
        assert served == entry["data"]
        assert headers["X-Guardian-Package-Verdict"] == "allowed"
        assert headers["X-Guardian-Package-Cached"] == "false"
        assert headers["X-Guardian-Package-Digest"] == f"sha256:{entry['sha256']}"
        assert upstream.count(entry["upstream_path"]) == 1
        assert gate.cache.stats()["objects"] == 1

        status, headers, served = http_request(pool_url)
        assert status == 200
        assert served == entry["data"]
        assert headers["X-Guardian-Package-Cached"] == "true"
        assert upstream.count(entry["upstream_path"]) == 1

        inventory = gate.storage.get_inventory_item("default", "apt", "demo")
        assert inventory["version"] == "1.0.0"
        assert inventory["status"] == "checked"
        assert inventory["artifact_digest"] == entry["sha256"]
        assert inventory["provenance"]["ecosystem"] == "apt"
        assert inventory["provenance"]["upstream"]["metadata"]["apt"]["suite"] == "bookworm"

        decision = gate.storage.list_decisions("default")[-1]
        provenance = decision["provenance"]
        assert decision["ecosystem"] == "apt"
        assert decision["findings"]["archive"]["kind"] == "deb"
        assert provenance["gate_version"]
        assert provenance["requested_version"] == "1.0.0"
        assert provenance["artifact_sha256"] == entry["sha256"]
        assert provenance["signature_verified"] is True
        assert provenance["source_verified"] is True
        assert provenance["upstream"]["identity"].startswith("apt:http://127.0.0.1:")
        assert provenance["upstream"]["origin"] == upstream.url
        assert provenance["feed"]["advisory_version"] == "0"
        assert provenance["scanner"]["engine"] == "local-fixture-feed-lookup"
        apt_meta = provenance["upstream"]["metadata"]["apt"]
        assert apt_meta["suite"] == "bookworm"
        assert apt_meta["component"] == "main"
        assert apt_meta["packages_architecture"] == "amd64"
        assert apt_meta["release_file"] == "InRelease"
        assert apt_meta["release_trusted"] is True
        assert apt_meta["release_signature_verified"] is False
        assert apt_meta["packages_verified_against_release"] is True
        assert apt_meta["package_sha256"] == entry["sha256"]
        assert provenance["checks"]["expected_hashes"][0]["source"] == "apt-packages"
        assert decision["findings"]["provenance"] == provenance

        events = gate.storage.list_events("default")
        assert events[-1]["data"]["provenance"] == provenance
        assert events[-1]["data"]["provenance"]["ecosystem"] == "apt"

        status, _, body = http_request(service.url + "/admin/v1/decisions?workspace=default")
        assert status == 200
        admin_decisions = json.loads(body)["decisions"]
        assert admin_decisions[-1]["provenance"]["ecosystem"] == "apt"

        status, _, body = http_request(service.url + "/admin/v1/inventory?workspace=default")
        assert status == 200
        assert json.loads(body)["inventory"][0]["provenance"]["ecosystem"] == "apt"

        report = decision_to_report(decision)
        allowed = {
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
        assert set(report) <= allowed
        assert report["ecosystem"] == "apt"
        assert report["artifact_digest"] == f"sha256:{entry['sha256']}"
        assert report["signature_verified"] is True
    finally:
        service.stop()
        gate.close()


def test_apt_package_checksum_and_size_mismatch_are_blocked(tmp_path, upstream):
    good_one = make_deb(b"first-package")
    good_two = make_deb(b"second-package")
    info = install_apt_repo(
        upstream,
        [
            {"name": "one", "version": "1.0.0", "data": good_one},
            {"name": "two", "version": "1.0.0", "data": good_two},
        ],
    )
    gate = _apt_gate(tmp_path, upstream, info)
    service = service_for(gate)
    try:
        one = info["entries"]["pool/main/o/one/one_1.0.0_amd64.deb"]
        same_length_tamper = good_one[:-1] + b"X"
        assert len(same_length_tamper) == len(good_one)
        upstream.set_route(
            one["upstream_path"], 200, {"Content-Type": "application/octet-stream"}, same_length_tamper
        )
        status, headers, _ = http_request(service.url + "/apt/" + one["filename"])
        assert status == 502
        assert headers["X-Guardian-Package-Verdict"] == "held"
        assert headers["X-Guardian-Package-Reason"] == "hash_mismatch"
        assert gate.cache.stats()["objects"] == 0
        assert list(gate.quarantine_dir.iterdir()) == []
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["provenance"]["checks"]["hash_mismatch"]
        assert decision["provenance"]["artifact_sha256"] == sha256_hex(same_length_tamper)

        two = info["entries"]["pool/main/t/two/two_1.0.0_amd64.deb"]
        upstream.set_route(
            two["upstream_path"],
            200,
            {"Content-Type": "application/octet-stream"},
            good_two + b"extra-bytes",
        )
        status, headers, _ = http_request(service.url + "/apt/" + two["filename"])
        assert status == 502
        assert headers["X-Guardian-Package-Verdict"] == "held"
        assert headers["X-Guardian-Package-Reason"] == "size_mismatch"
        assert gate.cache.stats()["objects"] == 0
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["provenance"]["checks"]["size_mismatch"]
        assert decision["provenance"]["checks"]["expected_size"] == len(good_two)
    finally:
        service.stop()
        gate.close()


def test_apt_tampered_packages_metadata_vs_release_blocked(tmp_path, upstream):
    info = install_apt_repo(
        upstream, [{"name": "demo", "version": "1.0.0"}]
    )
    gate = _apt_gate(tmp_path, upstream, info)
    service = service_for(gate)
    try:
        tampered_gz = gzip.compress(b"Package: demo\nVersion: 9.9.9\n", mtime=0)
        assert tampered_gz != info["packages_gz"]
        upstream.set_route(
            f"{info['base']}/dists/{info['suite']}/{info['packages_gz_rel']}",
            200,
            {"Content-Type": "application/gzip"},
            tampered_gz,
        )
        status, _, _ = http_request(
            service.url + _metadata_path(info, "Packages.gz")
        )
        assert status == 502
        entry = info["entries"]["pool/main/d/demo/demo_1.0.0_amd64.deb"]
        status, _, _ = http_request(service.url + "/apt/" + entry["filename"])
        assert status == 502
        assert gate.cache.stats()["objects"] == 0
    finally:
        service.stop()
        gate.close()


def test_apt_malformed_packages_and_missing_release_hashes(tmp_path, upstream):
    info = install_apt_repo(
        upstream,
        [{"name": "demo", "version": "1.0.0"}],
        include_packages_checksum=False,
    )
    gate = _apt_gate(tmp_path, upstream, info)
    service = service_for(gate)
    try:
        entry = info["entries"]["pool/main/d/demo/demo_1.0.0_amd64.deb"]
        status, _, body = http_request(service.url + "/apt/" + entry["filename"])
        assert status == 200 and body == entry["data"]
        decision = gate.storage.list_decisions("default")[-1]
        meta = decision["provenance"]["upstream"]["metadata"]["apt"]
        assert meta["packages_verified_against_release"] is False
        assert decision["provenance"]["checks"]["expected_hashes"]
    finally:
        service.stop()
        gate.close()

    bad_upstream = FakeUpstream()
    try:
        bad_info = install_apt_repo(
            bad_upstream,
            [{"name": "demo", "version": "1.0.0"}],
            packages_text_override="Package: demo\nVersion: 1.0.0\n",
        )
        bad_gate = _apt_gate(tmp_path / "bad", bad_upstream, bad_info)
        bad_service = service_for(bad_gate)
        try:
            status, _, _ = http_request(
                bad_service.url + _metadata_path(bad_info, "Packages.gz")
            )
            assert status == 502
            entry = bad_info["entries"]["pool/main/d/demo/demo_1.0.0_amd64.deb"]
            status, _, _ = http_request(bad_service.url + "/apt/" + entry["filename"])
            assert status == 502
        finally:
            bad_service.stop()
            bad_gate.close()
    finally:
        bad_upstream.close()


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/apt/dists/evil/InRelease", 403),
        ("/apt/dists/bookworm/Release.gpg", 404),
        ("/apt/dists/bookworm/main/binary-arm64/Packages.gz", 404),
        ("/apt/dists/bookworm/contrib/binary-amd64/Packages.gz", 404),
        ("/apt/pool/main/%2e%2e/%2e%2e/etc/passwd", 403),
        ("/apt/pool/evil/d/demo/demo_1.0.0_amd64.deb", 403),
        ("/apt/pool/main/d/demo/not-listed.deb", 404),
        ("/apt/pool/main/d/demo/demo.txt", 403),
        ("/apt/", 400),
        ("/apt/something", 404),
    ],
)
def test_apt_traversal_unknown_paths_and_unlisted_packages_blocked(
    tmp_path, upstream, path, expected
):
    info = install_apt_repo(upstream, [{"name": "demo", "version": "1.0.0"}])
    gate = _apt_gate(tmp_path, upstream, info)
    service = service_for(gate)
    try:
        status, _, _ = http_request(service.url + path)
        assert status == expected
        assert gate.cache.stats()["objects"] == 0
    finally:
        service.stop()
        gate.close()


def test_apt_unit_path_validation_rejects_traversal(tmp_path, upstream):
    info = install_apt_repo(upstream, [{"name": "demo", "version": "1.0.0"}])
    config = make_config(
        tmp_path,
        upstream.url,
        apt_upstream_url=f"{upstream.url}{info['base']}",
        apt_distributions=(info["suite"],),
        apt_architectures=(info["arch"],),
        apt_components=(info["component"],),
    )
    from guardian_package_gate import Gate
    from guardian_package_gate.apt import parse_metadata_request, parse_pool_request

    with pytest.raises(AptDenied):
        parse_metadata_request("dists/bookworm/../../etc/InRelease", config)
    with pytest.raises(AptDenied):
        parse_pool_request("pool/main/../demo/x.deb", config)
    assert parse_metadata_request("dists/bookworm/InRelease", config)["suite"] == "bookworm"
    assert config.apt_identity == f"apt:http://127.0.0.1:{upstream.url.rsplit(':', 1)[-1]}{info['base']}"
    gate = Gate(config, scanner=None)
    try:
        with pytest.raises(AptDenied):
            gate.handle_apt_metadata("dists/bookworm/%2e%2e/InRelease")
    finally:
        gate.close()


def test_apt_malicious_feeds_warnings_and_rescan(tmp_path, upstream):
    info = install_apt_repo(
        upstream,
        [
            {"name": "demo", "version": "1.0.0"},
            {"name": "vulnpkg", "version": "2.0.0"},
        ],
    )
    feed = StaticFeedProvider()
    feed.set_entries(advisory_version="adv-1", malicious_version="mal-1")
    gate = _apt_gate(tmp_path, upstream, info, feed_provider=feed)
    service = service_for(gate)
    try:
        demo = info["entries"]["pool/main/d/demo/demo_1.0.0_amd64.deb"]
        status, _, body = http_request(service.url + "/apt/" + demo["filename"])
        assert status == 200 and body == demo["data"]
        assert gate.cache.stats()["objects"] == 1

        vuln = info["entries"]["pool/main/v/vulnpkg/vulnpkg_2.0.0_amd64.deb"]
        feed.set_entries(
            advisory_version="adv-2",
            malicious_version="mal-1",
            advisories=[
                {
                    "ecosystem": "apt",
                    "name": "vulnpkg",
                    "versions": ["2.0.0"],
                    "id": "CVE-APT-1",
                    "severity": "high",
                    "summary": "apt package vulnerability",
                    "fixed_versions": ["2.0.1"],
                }
            ],
        )
        status, headers, body = http_request(service.url + "/apt/" + vuln["filename"])
        assert status == 200 and body == vuln["data"]
        assert headers["X-Guardian-Package-Verdict"] == "allowed_with_warning"
        assert headers["X-Guardian-Advisory-Ids"] == "CVE-APT-1"
        assert headers["X-Guardian-Suggested-Versions"] == "2.0.1"
        inventory = gate.storage.get_inventory_item("default", "apt", "vulnpkg")
        assert inventory["status"] == "vulnerable"
        assert inventory["provenance"]["feed"]["advisory_version"] == "adv-2"

        feed.set_entries(
            advisory_version="adv-3",
            malicious_version="mal-2",
            malicious=[
                {
                    "ecosystem": "apt",
                    "name": "demo",
                    "versions": ["1.0.0"],
                    "id": "MAL-APT-1",
                    "summary": "known malicious apt package",
                }
            ],
        )
        status, _, body = http_request(
            service.url + "/admin/v1/rescan",
            method="POST",
            json_body={"workspace_id": "default"},
        )
        assert status == 200
        result = json.loads(body)
        assert any(item["verdict"] == "blocked" for item in result["updated"])
        assert gate.storage.get_inventory_item("default", "apt", "demo")["status"] == "malicious"
        assert not gate.cache.object_path(demo["sha256"]).exists()
        status, headers, _ = http_request(service.url + "/apt/" + demo["filename"])
        assert status == 403
        assert headers["X-Guardian-Package-Reason"] == "malicious_package"
        rescan_decision = next(
            item
            for item in reversed(gate.storage.list_decisions("default"))
            if item["is_rescan"] and item["ecosystem"] == "apt"
        )
        assert rescan_decision["provenance"]["feed"]["malicious_version"] == "mal-2"
        assert rescan_decision["provenance"]["is_rescan"] is True
    finally:
        service.stop()
        gate.close()


def test_apt_trusted_release_hash_required_and_mismatch(tmp_path, upstream):
    info = install_apt_repo(upstream, [{"name": "demo", "version": "1.0.0"}])
    entry = info["entries"]["pool/main/d/demo/demo_1.0.0_amd64.deb"]

    good = _apt_gate(
        tmp_path / "good",
        upstream,
        info,
        apt_trusted_release_sha256={"bookworm": info["inrelease_sha256"]},
    )
    service = service_for(good)
    try:
        status, _, _ = http_request(
            service.url + f"/apt/dists/{info['suite']}/InRelease"
        )
        assert status == 200
        status, _, body = http_request(service.url + "/apt/" + entry["filename"])
        assert status == 200 and body == entry["data"]
        prov = good.storage.list_decisions("default")[-1]["provenance"]
        assert prov["upstream"]["metadata"]["apt"]["release_trusted"] is True
        assert prov["upstream"]["metadata"]["apt"]["trusted_hash_key"] == "bookworm"
    finally:
        service.stop()
        good.close()

    bad = _apt_gate(
        tmp_path / "bad",
        upstream,
        info,
        apt_trusted_release_sha256={"bookworm/InRelease": "0" * 64},
    )
    service = service_for(bad)
    try:
        status, _, _ = http_request(
            service.url + f"/apt/dists/{info['suite']}/InRelease"
        )
        assert status == 502
        status, _, _ = http_request(service.url + "/apt/" + entry["filename"])
        assert status == 502
        assert bad.cache.stats()["objects"] == 0
    finally:
        service.stop()
        bad.close()

    required = _apt_gate(
        tmp_path / "required",
        upstream,
        info,
        apt_require_trusted_release=True,
    )
    service = service_for(required)
    try:
        status, _, _ = http_request(
            service.url + f"/apt/dists/{info['suite']}/InRelease"
        )
        assert status == 403
        status, _, _ = http_request(service.url + "/apt/" + entry["filename"])
        assert status == 403
    finally:
        service.stop()
        required.close()


def test_apt_release_only_fallback_and_plain_metadata(tmp_path, upstream):
    info = install_apt_repo(
        upstream,
        [{"name": "demo", "version": "1.0.0"}],
        inrelease=False,
        release=True,
    )
    gate = _apt_gate(tmp_path, upstream, info)
    service = service_for(gate)
    try:
        status, _, body = http_request(
            service.url + f"/apt/dists/{info['suite']}/Release"
        )
        assert status == 200 and body == info["release_bytes"]
        status, _, _ = http_request(service.url + f"/apt/dists/{info['suite']}/InRelease")
        assert status == 404
        entry = info["entries"]["pool/main/d/demo/demo_1.0.0_amd64.deb"]
        status, _, body = http_request(service.url + "/apt/" + entry["filename"])
        assert status == 200 and body == entry["data"]
        prov = gate.storage.list_decisions("default")[-1]["provenance"]
        assert prov["upstream"]["metadata"]["apt"]["release_file"] == "Release"
    finally:
        service.stop()
        gate.close()


def test_apt_deb_archive_inspection_and_malformed_deb_held(tmp_path, upstream):
    valid = tmp_path / "valid.deb"
    valid.write_bytes(make_deb(b"payload"))
    summary = inspect_archive(valid, "valid.deb", max_entries=100, max_uncompressed_bytes=100000)
    assert summary.kind == "deb"
    assert summary.entries >= 5
    assert summary.suspicious_paths == ()
    assert summary.total_uncompressed > 0

    suspicious = tmp_path / "suspicious.deb"
    suspicious.write_bytes(make_deb(b"payload", suspicious=True))
    summary = inspect_archive(suspicious, "suspicious.deb", max_entries=100, max_uncompressed_bytes=100000)
    assert "../evil.txt" in summary.suspicious_paths

    malformed = tmp_path / "malformed.deb"
    malformed.write_bytes(b"not an ar archive")
    with pytest.raises(ArchiveLimitError):
        inspect_archive(malformed, "malformed.deb", max_entries=100, max_uncompressed_bytes=100000)

    info = install_apt_repo(
        upstream,
        [
            {"name": "baddeb", "version": "1.0.0", "data": b"not a deb"},
            {"name": "suspdeb", "version": "1.0.0", "data": make_deb(b"x", suspicious=True)},
        ],
    )
    gate = _apt_gate(tmp_path / "gate", upstream, info)
    service = service_for(gate)
    try:
        bad = info["entries"]["pool/main/b/baddeb/baddeb_1.0.0_amd64.deb"]
        status, headers, _ = http_request(service.url + "/apt/" + bad["filename"])
        assert status == 422
        assert headers["X-Guardian-Package-Reason"] == "archive_limit_exceeded"
        assert gate.cache.stats()["objects"] == 0
        assert list(gate.quarantine_dir.iterdir()) == []

        susp = info["entries"]["pool/main/s/suspdeb/suspdeb_1.0.0_amd64.deb"]
        status, _, body = http_request(service.url + "/apt/" + susp["filename"])
        assert status == 200 and body == susp["data"]
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["findings"]["archive"]["suspicious_paths"] == ["../evil.txt"]
    finally:
        service.stop()
        gate.close()


def test_apt_config_default_disabled_and_validation(tmp_path, upstream):
    assert GateConfig(data_dir=tmp_path / "default").apt_upstream_url is None
    assert GateConfig(data_dir=tmp_path / "default2").apt_identity is None
    gate = make_gate(tmp_path / "disabled", upstream)
    service = service_for(gate)
    try:
        status, _, _ = http_request(service.url + "/apt/dists/bookworm/InRelease")
        assert status == 404
        status, _, _ = http_request(service.url + "/apt/pool/main/d/demo/demo_1.0.0_amd64.deb")
        assert status == 404
    finally:
        service.stop()
        gate.close()

    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c1",
            apt_upstream_url="http://127.0.0.1:9/debian",
            apt_distributions=("bookworm",),
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c2",
            apt_upstream_url="http://example.com/debian",
            apt_distributions=("bookworm",),
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c3",
            apt_upstream_url="https://example.com/debian",
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c4",
            apt_upstream_url="https://example.com/debian",
            apt_distributions=("../etc",),
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c5",
            apt_upstream_url="https://example.com/debian",
            apt_distributions=("bookworm",),
            apt_trusted_release_sha256={"bookworm/InRelease": "0" * 64, "../x": "0" * 64},
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c6",
            apt_upstream_url="https://example.com/debian",
            apt_distributions=("bookworm",),
            apt_trusted_release_sha256={"bookworm": "ABCDEF"},
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c7",
            apt_upstream_url="https://example.com/debian",
            apt_distributions=("bookworm",),
            apt_require_trusted_release="yes",
        )
    with pytest.raises(ConfigError):
        GateConfig(
            data_dir=tmp_path / "c8",
            apt_upstream_url="https://example.com/debian",
            apt_distributions=("bookworm",),
            apt_components=(),
        )
