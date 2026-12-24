"""Shared fake upstream and fixture helpers. No live internet is used."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import tarfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import pytest

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from guardian_package_gate import (  # noqa: E402
    Gate,
    GateConfig,
    PackageGateService,
    StaticFeedProvider,
    FeedBasedScanner,
    GateConfig as _GateConfig,
)


class FakeUpstream:
    """Tiny loopback HTTP server standing in for pypi.org/registry.npmjs.org."""

    def __init__(self):
        self.routes: dict[str, object] = {}
        self.requests: list[str] = []
        self.counts: dict[str, int] = {}
        self._lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                path = urlsplit(self.path).path
                with owner._lock:
                    owner.requests.append(path)
                    owner.counts[path] = owner.counts.get(path, 0) + 1
                    route = owner.routes.get(path)
                if route is None:
                    body = b"not found"
                    self._send(404, {"Content-Type": "text/plain"}, body)
                    return
                if callable(route):
                    status, headers, body = route()
                else:
                    status, headers, body = route
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self._send(status, headers, body)

            def _send(self, status, headers, body):
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.05), daemon=True
        )
        self._thread.start()
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def set_route(self, path: str, status_or_route, headers=None, body=None):
        if callable(status_or_route):
            route = status_or_route
        else:
            route = (status_or_route, headers or {}, body if body is not None else b"")
        with self._lock:
            self.routes[path] = route

    def remove_route(self, path: str):
        with self._lock:
            self.routes.pop(path, None)

    def count(self, path: str) -> int:
        with self._lock:
            return self.counts.get(path, 0)

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


@pytest.fixture()
def upstream():
    server = FakeUpstream()
    try:
        yield server
    finally:
        server.close()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def sha1_hex(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def sri_sha512(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def make_zip(entries: dict[str, bytes] | None = None) -> bytes:
    entries = entries or {"demo/__init__.py": b"VALUE = 1\n"}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def make_tar_gz(entries: dict[str, bytes] | None = None) -> bytes:
    entries = entries or {"package/index.js": b"module.exports = 1;\n"}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def make_config(tmp_path: Path, upstream_url: str, **overrides) -> GateConfig:
    values = dict(
        data_dir=tmp_path / "gate",
        pypi_simple_url=f"{upstream_url}/simple",
        npm_registry_url=f"{upstream_url}/registry",
        allow_private_upstreams=True,
        timeout_seconds=5.0,
        max_metadata_bytes=2 * 1024 * 1024,
        max_artifact_bytes=2 * 1024 * 1024,
        max_cache_bytes=2 * 1024 * 1024,
        max_archive_entries=1000,
        max_archive_uncompressed_bytes=5 * 1024 * 1024,
        max_redirects=2,
    )
    values.update(overrides)
    return GateConfig(**values)


def make_gate(
    tmp_path: Path,
    upstream: FakeUpstream,
    *,
    feed_provider=None,
    scanner=None,
    **overrides,
):
    config = make_config(tmp_path, upstream.url, **overrides)
    gate = Gate(
        config,
        feed_provider=feed_provider or StaticFeedProvider(),
        scanner=scanner or FeedBasedScanner(),
    )
    return gate


def install_pypi_project(
    upstream: FakeUpstream,
    project: str = "demo",
    artifacts: dict[str, bytes] | None = None,
    *,
    corrupt_hashes: dict[str, str] | None = None,
    missing_hash: set[str] | None = None,
    root_index: bool = True,
):
    """Publish a PEP 503 page and artifact routes on the fake upstream.

    ``artifacts`` maps filename -> bytes. Returns dict filename -> path.
    """

    artifacts = artifacts or {}
    corrupt_hashes = corrupt_hashes or {}
    missing_hash = missing_hash or set()
    if root_index:
        upstream.set_route(
            "/simple/",
            200,
            {"Content-Type": "text/html"},
            f'<html><body><a href="/simple/{project}/">{project}</a></body></html>',
        )
    anchors = []
    for filename, data in artifacts.items():
        path = f"/packages/{project}/{filename}"
        upstream.set_route(path, 200, {"Content-Type": "application/octet-stream"}, data)
        digest = corrupt_hashes.get(filename, sha256_hex(data))
        fragment = "" if filename in missing_hash else f"#sha256={digest}"
        anchors.append(f'<a href="{path}{fragment}">{filename}</a>')
    upstream.set_route(
        f"/simple/{project}/",
        200,
        {"Content-Type": "text/html"},
        "<html><body>" + "".join(anchors) + "</body></html>",
    )
    return {
        filename: f"/packages/{project}/{filename}" for filename in artifacts
    }


def install_npm_package(
    upstream: FakeUpstream,
    project: str = "demo",
    versions: dict[str, bytes] | None = None,
    *,
    corrupt_integrity: dict[str, str] | None = None,
    omit_hashes: set[str] | None = None,
):
    versions = versions or {}
    corrupt_integrity = corrupt_integrity or {}
    omit_hashes = omit_hashes or set()
    encoded = project.replace("/", "%2F")
    metadata_path = f"/registry/{encoded}"
    metadata_versions = {}
    tarball_paths = {}
    for version, data in versions.items():
        filename = f"{project.split('/')[-1]}-{version}.tgz"
        path = f"/registry/{project}/-/{filename}"
        upstream.set_route(path, 200, {"Content-Type": "application/octet-stream"}, data)
        tarball_paths[version] = path
        dist = {"tarball": f"{upstream.url}{path}"}
        if version not in omit_hashes:
            integrity = corrupt_integrity.get(version, sri_sha512(data))
            dist["integrity"] = integrity
            dist["shasum"] = sha1_hex(data)
        metadata_versions[version] = {
            "name": project,
            "version": version,
            "dist": dist,
        }
    metadata = {
        "name": project,
        "dist-tags": {"latest": sorted(versions)[-1] if versions else "0.0.0"},
        "versions": metadata_versions,
    }
    upstream.set_route(
        metadata_path,
        200,
        {"Content-Type": "application/json"},
        json.dumps(metadata).encode("utf-8"),
    )
    return metadata_path, tarball_paths


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body=None,
    timeout: float = 5.0,
):
    data = None
    request_headers = dict(headers or {})
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    request = Request(url, data=data, headers=request_headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers.items()), response.read()
    except HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()
    except URLError as exc:
        raise AssertionError(f"request to {url} failed: {exc}") from exc


def service_for(gate: Gate):
    return PackageGateService(gate).start()
