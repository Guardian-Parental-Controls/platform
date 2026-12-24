from __future__ import annotations

import html
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from conftest import (
    http_request,
    install_pypi_project,
    make_gate,
    make_zip,
    service_for,
    sha256_hex,
)
from guardian_package_gate import (
    FeedUnavailable,
    HttpTufFetcher,
    LocalTufFetcher,
    StaticFeedProvider,
    TufError,
    TufFeedProvider,
    TufRepository,
    TufSigningKey,
    TufVerificationError,
    load_tuf_repository,
    sign_metadata,
    write_tuf_repository,
)
from guardian_package_gate.tuf import TufNotFound, serialize_metadata


def _feed(
    advisory_version="adv-1",
    malicious_version="mal-1",
    *,
    malicious=None,
    advisories=None,
) -> bytes:
    return json.dumps(
        {
            "advisory_version": advisory_version,
            "malicious_version": malicious_version,
            "malicious": malicious or [],
            "advisories": advisories or [],
        }
    ).encode("utf-8")


def _write_repo(directory: Path, feed: bytes, **kwargs):
    kwargs.setdefault("now", datetime(2026, 1, 1, tzinfo=timezone.utc))
    return write_tuf_repository(directory, {"advisories.json": feed}, **kwargs)


def _rewrite_metadata(directory: Path, name: str, doc: dict) -> None:
    (directory / name).write_bytes(serialize_metadata(doc))


def _load_metadata(directory: Path, name: str):
    return json.loads((directory / name).read_text(encoding="utf-8"))


def test_valid_tuf_repository_loads_metadata_and_target(tmp_path):
    feed = _feed(
        advisories=[
            {
                "ecosystem": "pypi",
                "name": "demo",
                "versions": ["1.0.0"],
                "id": "CVE-2026-1",
                "severity": "high",
                "fixed_versions": ["1.0.1"],
            }
        ]
    )
    directory = tmp_path / "repo"
    result = _write_repo(directory, feed, consistent_snapshot=False)
    assert (directory / "root.json").is_file()
    assert (directory / "timestamp.json").is_file()
    assert (directory / "snapshot.json").is_file()
    assert (directory / "targets.json").is_file()
    assert (directory / "targets" / "advisories.json").read_bytes() == feed

    repo = load_tuf_repository(directory)
    assert repo.metadata_versions() == {
        "root": 1,
        "timestamp": 1,
        "snapshot": 1,
        "targets": 1,
        "consistent_snapshot": False,
    }
    assert repo.get_target("advisories.json") == feed
    provider = TufFeedProvider(repo, "advisories.json")
    snapshot = provider.snapshot()
    assert snapshot.version == "adv-1+mal-1"
    assert snapshot.feed_provenance["provider"] == "tuf"
    assert snapshot.feed_provenance["target_name"] == "advisories.json"
    assert snapshot.feed_provenance["target_sha256"] == sha256_hex(feed)
    assert snapshot.feed_provenance["metadata_versions"]["root"] == 1
    assert snapshot.lookup_vulnerabilities("pypi", "demo", "1.0.0")[0].id == "CVE-2026-1"
    assert result["keys"]["root"][0].keyid in json.loads((directory / "root.json").read_text())["signed"]["keys"]


def test_tuf_tampered_target_hash_and_length_are_rejected(tmp_path):
    feed = _feed()
    directory = tmp_path / "repo"
    _write_repo(directory, feed)
    repo = TufRepository(directory).load()
    target = directory / "targets" / "advisories.json"
    tampered = feed.replace(b"adv-1", b"adv-X")
    assert len(tampered) == len(feed)
    target.write_bytes(tampered)
    with pytest.raises(TufVerificationError):
        repo.get_target("advisories.json")
    target.write_bytes(feed + b"extra bytes")
    with pytest.raises(TufVerificationError):
        TufRepository(directory).load().get_target("advisories.json")
    provider = TufFeedProvider(TufRepository(directory))
    with pytest.raises(FeedUnavailable):
        provider.snapshot()


@pytest.mark.parametrize("role", ["root", "timestamp", "snapshot", "targets"])
def test_tuf_expired_metadata_is_rejected(tmp_path, role):
    fixed = datetime(2026, 1, 1, tzinfo=timezone.utc)
    directory = tmp_path / f"repo-{role}"
    _write_repo(
        directory,
        _feed(),
        now=fixed,
        expires={role: "2020-01-01T00:00:00Z"},
    )
    with pytest.raises(TufVerificationError):
        TufRepository(directory, reference_time=fixed).load()
    provider = TufFeedProvider(TufRepository(directory, reference_time=fixed))
    with pytest.raises(FeedUnavailable):
        provider.snapshot()


def test_tuf_rollback_detection_and_version_rollups(tmp_path):
    fixed = datetime(2026, 1, 1, tzinfo=timezone.utc)
    directory = tmp_path / "repo"
    state = tmp_path / "tuf-state.json"
    first = _write_repo(directory, _feed("adv-2", "mal-2"), metadata_version=2)
    repo = TufRepository(directory, state_path=state).load()
    assert repo.metadata_versions()["targets"] == 2
    assert json.loads(state.read_text())["timestamp_version"] == 2

    # Rewriting a validly signed older metadata set must be refused.
    _write_repo(
        directory,
        _feed("adv-1", "mal-1"),
        metadata_version=1,
        root_keys=first["keys"]["root"],
        timestamp_keys=first["keys"]["timestamp"],
        snapshot_keys=first["keys"]["snapshot"],
        targets_keys=first["keys"]["targets"],
    )
    with pytest.raises(TufVerificationError):
        TufRepository(directory, state_path=state).load()

    # timestamp.snapshot_meta.version must equal the snapshot version.
    directory2 = tmp_path / "repo2"
    result = _write_repo(directory2, _feed())
    timestamp = _load_metadata(directory2, "timestamp.json")
    timestamp["signed"]["snapshot_meta"]["version"] = 99
    timestamp = sign_metadata(timestamp["signed"], result["keys"]["timestamp"])
    _rewrite_metadata(directory2, "timestamp.json", timestamp)
    with pytest.raises(TufVerificationError):
        TufRepository(directory2).load()

    # snapshot.meta["targets.json"].version must equal targets version.
    directory3 = tmp_path / "repo3"
    result = _write_repo(directory3, _feed())
    snapshot = _load_metadata(directory3, "snapshot.json")
    snapshot["signed"]["meta"]["targets.json"]["version"] = 99
    snapshot = sign_metadata(snapshot["signed"], result["keys"]["snapshot"])
    _rewrite_metadata(directory3, "snapshot.json", snapshot)
    with pytest.raises(TufVerificationError):
        TufRepository(directory3).load()


def test_tuf_bad_signatures_and_corrupt_metadata_are_rejected(tmp_path):
    directory = tmp_path / "repo"
    _write_repo(directory, _feed())
    targets = _load_metadata(directory, "targets.json")
    targets["signed"]["targets"]["advisories.json"]["hashes"]["sha256"] = "0" * 64
    _rewrite_metadata(directory, "targets.json", targets)
    with pytest.raises(TufVerificationError):
        TufRepository(directory).load()

    directory2 = tmp_path / "repo2"
    result = _write_repo(directory2, _feed())
    timestamp = _load_metadata(directory2, "timestamp.json")
    # Signed by a different key with the same role shape.
    timestamp = sign_metadata(timestamp["signed"], TufSigningKey.generate())
    _rewrite_metadata(directory2, "timestamp.json", timestamp)
    with pytest.raises(TufVerificationError):
        TufRepository(directory2).load()

    directory3 = tmp_path / "repo3"
    _write_repo(directory3, _feed())
    (directory3 / "snapshot.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(TufError):
        TufRepository(directory3).load()
    assert result["keys"]["root"]


def test_tuf_unknown_target_unsafe_paths_and_symlink_rejected(tmp_path):
    directory = tmp_path / "repo"
    _write_repo(directory, _feed())
    repo = TufRepository(directory).load()
    with pytest.raises(TufNotFound):
        repo.get_target("missing.json")
    with pytest.raises(TufVerificationError):
        repo.get_target("../outside.json")
    with pytest.raises(TufVerificationError):
        repo.get_target("/absolute.json")
    with pytest.raises(TufVerificationError):
        repo.get_target("a//b.json")
    provider = TufFeedProvider(repo, "missing.json")
    with pytest.raises(FeedUnavailable):
        provider.snapshot()

    fetcher = LocalTufFetcher(directory)
    with pytest.raises(TufError):
        fetcher.fetch("../root.json", max_bytes=1024)

    outside = tmp_path / "outside.json"
    outside.write_bytes(_feed())
    target = directory / "targets" / "advisories.json"
    target.unlink()
    os.symlink(outside, target)
    with pytest.raises(TufVerificationError):
        repo.get_target("advisories.json")


def test_tuf_consistent_snapshot_target_layout(tmp_path):
    directory = tmp_path / "repo"
    feed = _feed()
    _write_repo(directory, feed, consistent_snapshot=True)
    digest = sha256_hex(feed)
    assert (directory / "targets" / f"{digest}.advisories.json").read_bytes() == feed
    repo = load_tuf_repository(directory)
    assert repo.metadata_versions()["consistent_snapshot"] is True
    assert repo.get_target("advisories.json") == feed
    (directory / "targets" / f"{digest}.advisories.json").write_bytes(
        feed.replace(b"adv-1", b"adv-X")
    )
    with pytest.raises(TufVerificationError):
        repo.get_target("advisories.json")


def test_tuf_root_rotation_requires_old_and_new_signatures(tmp_path):
    fixed = datetime(2026, 1, 1, tzinfo=timezone.utc)
    directory = tmp_path / "repo"
    v1 = _write_repo(directory, _feed("adv-1", "mal-1"), now=fixed)
    trusted_v1 = v1["root"]
    old_root_keys = v1["keys"]["root"]
    new_root_keys = TufSigningKey.generate()
    new_timestamp = TufSigningKey.generate()
    new_snapshot = TufSigningKey.generate()
    new_targets = TufSigningKey.generate()
    _write_repo(
        directory,
        _feed("adv-2", "mal-1"),
        now=fixed,
        root_keys=new_root_keys,
        root_extra_signers=old_root_keys,
        timestamp_keys=new_timestamp,
        snapshot_keys=new_snapshot,
        targets_keys=new_targets,
        root_version=2,
        metadata_version=2,
    )
    repo = load_tuf_repository(directory, trusted_root=trusted_v1)
    assert repo.metadata_versions()["root"] == 2
    assert repo.metadata_versions()["targets"] == 2
    assert TufFeedProvider(repo).snapshot().version == "adv-2+mal-1"

    # A new root not signed by the old root keys is refused.
    directory2 = tmp_path / "repo2"
    v1_b = _write_repo(directory2, _feed(), now=fixed)
    _write_repo(
        directory2,
        _feed("adv-9", "mal-1"),
        now=fixed,
        root_keys=TufSigningKey.generate(),
        timestamp_keys=TufSigningKey.generate(),
        snapshot_keys=TufSigningKey.generate(),
        targets_keys=TufSigningKey.generate(),
        root_version=2,
        metadata_version=2,
    )
    with pytest.raises(TufVerificationError):
        TufRepository(directory2, trusted_root=v1_b["root"]).load()


def test_tuf_root_rollback_with_state_is_rejected(tmp_path):
    fixed = datetime(2026, 1, 1, tzinfo=timezone.utc)
    directory = tmp_path / "repo"
    state = tmp_path / "state.json"
    v1 = _write_repo(directory, _feed(), now=fixed)
    old_keys = v1["keys"]
    new_root = TufSigningKey.generate()
    _write_repo(
        directory,
        _feed("adv-2", "mal-1"),
        now=fixed,
        root_keys=new_root,
        root_extra_signers=old_keys["root"],
        timestamp_keys=new_root,
        snapshot_keys=new_root,
        targets_keys=new_root,
        root_version=2,
        metadata_version=2,
    )
    load_tuf_repository(directory, trusted_root=v1["root"], state_path=state)
    # Roll back to a validly signed v1 repository.
    write_tuf_repository(
        directory,
        {"advisories.json": _feed("adv-1", "mal-1")},
        now=fixed,
        root_keys=old_keys["root"],
        timestamp_keys=old_keys["timestamp"],
        snapshot_keys=old_keys["snapshot"],
        targets_keys=old_keys["targets"],
    )
    with pytest.raises(TufVerificationError):
        TufRepository(directory, trusted_root=v1["root"], state_path=state).load()


def test_tuf_feed_parse_errors_raise_feed_unavailable(tmp_path):
    cases = [
        b"{not json",
        b"[]",
        json.dumps({"advisory_version": "a"}).encode(),
        json.dumps(
            {"advisory_version": "a", "malicious_version": "m", "malicious": "no"}
        ).encode(),
        json.dumps(
            {"advisory_version": "a", "malicious_version": "m", "advisories": [1]}
        ).encode(),
    ]
    for index, payload in enumerate(cases):
        directory = tmp_path / f"repo-{index}"
        _write_repo(directory, payload)
        provider = TufFeedProvider(load_tuf_repository(directory))
        with pytest.raises(FeedUnavailable):
            provider.snapshot()


class TufHttpServer:
    def __init__(self, directory: Path, *, redirect_paths=(), sleep_paths=None):
        self.directory = Path(directory)
        self.redirect_paths = set(redirect_paths)
        self.sleep_paths = dict(sleep_paths or {})
        self.requests: list[str] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                path = urlsplit(self.path).path
                owner.requests.append(path)
                if path in owner.redirect_paths:
                    self.send_response(302)
                    self.send_header("Location", path)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path in owner.sleep_paths:
                    time.sleep(owner.sleep_paths[path])
                candidate = (owner.directory / path.lstrip("/")).resolve()
                if not str(candidate).startswith(str(owner.directory.resolve()) + os.sep):
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if not candidate.is_file():
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = candidate.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.05), daemon=True
        )
        self._thread.start()
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def test_tuf_http_fetcher_allowlist_no_redirect_timeout_and_limits(tmp_path):
    directory = tmp_path / "repo"
    _write_repo(directory, _feed())
    server = TufHttpServer(directory)
    try:
        repo = load_tuf_repository(server.url, allow_private_http=True)
        assert repo.get_target("advisories.json") == _feed()
        assert TufFeedProvider(repo).snapshot().version == "adv-1+mal-1"
        with pytest.raises(TufError):
            HttpTufFetcher(server.url)
        with pytest.raises(TufError):
            HttpTufFetcher(server.url, allow_private=True, allowed_origins=["https://example.com"])
        with pytest.raises(TufError):
            TufRepository(server.url, allow_private_http=True, max_metadata_bytes=10).load()
    finally:
        server.close()

    redirect_server = TufHttpServer(directory, redirect_paths={"/timestamp.json"})
    try:
        with pytest.raises(TufError):
            TufRepository(redirect_server.url, allow_private_http=True).load()
    finally:
        redirect_server.close()

    slow_server = TufHttpServer(directory, sleep_paths={"/timestamp.json": 0.6})
    try:
        with pytest.raises(TufError):
            TufRepository(
                slow_server.url, allow_private_http=True, timeout=0.15
            ).load()
    finally:
        slow_server.close()

    missing = tmp_path / "no-repo"
    with pytest.raises(TufError):
        TufRepository(missing).load()


def test_tuf_repo_helper_cli_and_loader(tmp_path):
    from guardian_package_gate import tuf_repo

    feed_path = tmp_path / "feed.json"
    feed = _feed()
    feed_path.write_bytes(feed)
    directory = tmp_path / "repo"
    code = tuf_repo.main(
        [
            "--directory",
            str(directory),
            "--target",
            f"advisories.json={feed_path}",
            "--expires-days",
            "30",
            "--consistent-snapshot",
        ]
    )
    assert code == 0
    repo = load_tuf_repository(directory)
    assert repo.get_target("advisories.json") == feed
    assert tuf_repo.main(["--directory", str(tmp_path / "x"), "--target", "bad"]) == 2
    assert tuf_repo.generate_repository(
        tmp_path / "repo2", {"advisories.json": feed_path}, expires_days=10
    )["targets"] == ["advisories.json"]


def test_tuf_feed_drives_gate_decisions_and_rescan(tmp_path, upstream):
    wheel = make_zip({"demo/__init__.py": b"VALUE = 1\n"})
    install_pypi_project(upstream, "demo", {"demo-1.0.0-py3-none-any.whl": wheel})
    fixed = datetime(2026, 1, 1, tzinfo=timezone.utc)
    directory = tmp_path / "tuf-repo"
    feed = _feed()
    first = _write_repo(directory, feed, now=fixed)
    repository = TufRepository(directory, reference_time=fixed)
    gate = make_gate(
        tmp_path,
        upstream,
        feed_provider=TufFeedProvider(repository),
        scanner=None,
    )
    # make_gate's default FeedBasedScanner is a fixture lookup; the signed TUF
    # feed is what supplies the findings.
    service = service_for(gate)
    try:
        status, _, body = http_request(service.url + "/pypi/simple/demo/")
        assert status == 200
        link = next(
            html.unescape(href)
            for href in re.findall(r'href="([^"]+)"', body.decode())
            if "demo-1.0.0-py3-none-any.whl" in href
        )
        status, _, served = http_request(link)
        assert status == 200 and served == wheel
        decision = gate.storage.list_decisions("default")[-1]
        assert decision["provenance"]["feed"]["advisory_version"] == "adv-1"
        assert decision["provenance"]["feed"]["signed_feed"]["provider"] == "tuf"
        assert decision["provenance"]["feed"]["signed_feed"]["metadata_versions"]["root"] == 1

        # Publish a signed v2 feed marking the package malicious.
        _write_repo(
            directory,
            _feed(
                "adv-2",
                "mal-2",
                malicious=[
                    {
                        "ecosystem": "pypi",
                        "name": "demo",
                        "versions": ["1.0.0"],
                        "id": "MAL-TUF-1",
                        "summary": "signed malicious advisory",
                    }
                ],
            ),
            now=fixed,
            root_keys=first["keys"]["root"],
            timestamp_keys=first["keys"]["timestamp"],
            snapshot_keys=first["keys"]["snapshot"],
            targets_keys=first["keys"]["targets"],
            metadata_version=2,
        )
        status, headers, _ = http_request(link)
        assert status == 403
        assert headers["X-Guardian-Package-Reason"] == "malicious_package"
        assert gate.storage.get_inventory_item("default", "pypi", "demo")["status"] == "malicious"
    finally:
        service.stop()
        gate.close()
