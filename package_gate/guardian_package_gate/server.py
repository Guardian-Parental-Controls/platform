"""Local HTTP service for the Guardian package gate core.

Endpoints:
  GET  /healthz
  GET  /pypi/simple/ and /pypi/simple/<project>/
  GET  /pypi/files/<filename>?token=...
  GET  /npm/<package>
  GET  /npm/<package>/-/<filename>?token=...
  GET  /apt/dists/<suite>/... (Release/InRelease/Packages metadata)
  GET  /apt/pool/... (.deb packages validated from apt metadata)
  GET  /admin/v1/cache
  GET  /admin/v1/decisions?workspace=...
  GET  /admin/v1/inventory?workspace=...
  GET  /admin/v1/events?workspace=...
  POST /admin/v1/rescan

There is deliberately no override/unblock route and no route that executes
commands or accepts arbitrary upstream URLs from a client.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .ecosystems import ProtocolError
from .errors import AptDenied, FeedUnavailable, GateError, TokenError, UpstreamError
from .gate import Gate
from .util import WORKSPACE_RE

log = logging.getLogger("guardian_package_gate.http")
MAX_ADMIN_BODY = 16 * 1024


class HttpError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.headers = headers or {}


def _content_type_for(filename: str) -> str:
    lowered = filename.lower()
    if lowered.endswith(".whl") or lowered.endswith(".zip"):
        return "application/zip"
    if lowered.endswith((".tar.gz", ".tgz")):
        return "application/gzip"
    if lowered.endswith(".deb"):
        return "application/vnd.debian.binary-package"
    if lowered.endswith(".json"):
        return "application/json"
    return "application/octet-stream"


class PackageGateHandler(BaseHTTPRequestHandler):
    server_version = "GuardianPackageGate/0.1"
    protocol_version = "HTTP/1.1"

    @property
    def gate(self) -> Gate:
        return self.server.gate

    def log_message(self, fmt, *args):
        log.debug("%s - %s", self.address_string(), fmt % args)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        headers: dict[str, str] | None = None,
        *,
        head: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Guardian-Package-Gate", "1")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.close_connection = True
        if not head and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(self, status: int, payload: dict, *, head: bool = False) -> None:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", head=head)

    def _send_error_text(
        self,
        status: int,
        message: str,
        headers: dict[str, str] | None = None,
        *,
        head: bool = False,
    ) -> None:
        # Avoid leaking HTML/stack traces; clients see a plain explanation.
        self._send_bytes(
            status,
            message.encode("utf-8", errors="replace"),
            "text/plain; charset=utf-8",
            headers=headers,
            head=head,
        )

    def _workspace(self) -> str:
        config = self.gate.config
        raw = self.headers.get("X-Guardian-Workspace")
        workspace = None
        if raw is not None:
            workspace = raw.strip()
            if not workspace or not WORKSPACE_RE.match(workspace):
                raise HttpError(400, "invalid workspace identity header")
        if config.allowed_workspaces is not None:
            if workspace is None:
                raise HttpError(403, "workspace identity header is required")
            if workspace not in config.allowed_workspaces:
                raise HttpError(403, "workspace is not in the allowed workspace list")
            return workspace
        return workspace or "default"

    def _require_admin(self) -> None:
        config = self.gate.config
        if config.admin_token is not None:
            supplied = None
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
            if supplied is None:
                supplied = self.headers.get("X-Guardian-Admin-Token")
            if not supplied or not hmac.compare_digest(supplied, config.admin_token):
                raise HttpError(
                    401,
                    "admin authentication required",
                    {"WWW-Authenticate": "Bearer"},
                )
            return
        try:
            address = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            raise HttpError(403, "admin endpoints are limited to loopback")
        mapped = getattr(address, "ipv4_mapped", None)
        if mapped is not None:
            address = mapped
        if not address.is_loopback:
            raise HttpError(403, "admin token is required for non-loopback clients")

    def _serve_artifact_result(self, result, filename: str, *, head: bool) -> None:
        if result.served and result.path is not None:
            path = Path(result.path)
            try:
                resolved = path.resolve(strict=True)
                cache_root = self.gate.cache.root.resolve()
                if not str(resolved).startswith(str(cache_root) + "/"):
                    raise HttpError(500, "cache path check failed")
                if not resolved.is_file():
                    raise FileNotFoundError
                size = resolved.stat().st_size
                handle = open(resolved, "rb")
            except (OSError, HttpError):
                self._send_error_text(503, "cached artifact is no longer available; please retry")
                return
            try:
                self.send_response(200)
                self.send_header("Content-Type", _content_type_for(filename))
                self.send_header("Content-Length", str(size))
                self.send_header("X-Guardian-Package-Gate", "1")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                for key, value in result.headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.close_connection = True
                if not head:
                    while True:
                        chunk = handle.read(64 * 1024)
                        if not chunk:
                            break
                        try:
                            self.wfile.write(chunk)
                        except (BrokenPipeError, ConnectionResetError):
                            break
            finally:
                handle.close()
            return
        status = result.http_status if result.http_status != 200 else 502
        self._send_error_text(
            status,
            result.decision.explanation,
            result.headers,
            head=head,
        )

    def _dispatch(self, method: str) -> None:
        head = method == "HEAD"
        parsed = urlsplit(self.path)
        raw_path = parsed.path
        query = parse_qs(parsed.query, max_num_fields=20, strict_parsing=False)
        if not raw_path.startswith("/"):
            raise HttpError(400, "invalid request path")
        if len(raw_path) > 2048:
            raise HttpError(414, "request path too long")

        if method in {"GET", "HEAD"}:
            if raw_path == "/healthz":
                self._send_json(200, self.gate.health(), head=head)
                return
            if raw_path in {"/pypi/simple", "/pypi/simple/"}:
                self._workspace()
                body, content_type = self.gate.handle_pypi_simple()
                self._send_bytes(200, body, content_type, head=head)
                return
            if raw_path.startswith("/pypi/simple/"):
                self._workspace()
                rest = raw_path[len("/pypi/simple/") :].strip("/")
                if not rest or "/" in rest:
                    raise HttpError(400, "invalid PyPI project path")
                project = unquote(rest)
                body, content_type = self.gate.handle_pypi_simple(project)
                self._send_bytes(200, body, content_type, head=head)
                return
            if raw_path.startswith("/pypi/files/"):
                rest = raw_path[len("/pypi/files/") :]
                if not rest or "/" in rest:
                    raise HttpError(400, "invalid PyPI file path")
                filename = unquote(rest)
                token = (query.get("token") or [""])[0]
                if not token:
                    raise HttpError(400, "missing signed token")
                workspace = self._workspace()
                result = self.gate.handle_pypi_file(
                    filename, token, workspace_id=workspace
                )
                self._serve_artifact_result(result, filename, head=head)
                return
            if raw_path.startswith("/apt/"):
                rest = raw_path[len("/apt/") :]
                if not rest:
                    raise HttpError(400, "invalid apt path")
                workspace = self._workspace()
                rel = unquote(rest)
                if rel.startswith("dists/"):
                    body, content_type = self.gate.handle_apt_metadata(rel)
                    self._send_bytes(200, body, content_type, head=head)
                    return
                if rel.startswith("pool/"):
                    filename = rel.rsplit("/", 1)[-1]
                    result = self.gate.handle_apt_package(
                        rel, workspace_id=workspace
                    )
                    self._serve_artifact_result(result, filename, head=head)
                    return
                raise HttpError(404, "not found")
            if raw_path.startswith("/npm/"):
                rest = raw_path[len("/npm/") :]
                if not rest:
                    raise HttpError(400, "invalid npm path")
                if "/-/" in rest:
                    package_part, filename_part = rest.split("/-/", 1)
                    if "/" in filename_part or not filename_part:
                        raise HttpError(400, "invalid npm tarball path")
                    package = unquote(package_part)
                    filename = unquote(filename_part)
                    token = (query.get("token") or [""])[0]
                    if not token:
                        raise HttpError(400, "missing signed token")
                    workspace = self._workspace()
                    result = self.gate.handle_npm_tarball(
                        package, filename, token, workspace_id=workspace
                    )
                    self._serve_artifact_result(result, filename, head=head)
                    return
                if not rest.strip("/"):
                    raise HttpError(400, "invalid npm package path")
                self._workspace()
                project = unquote(rest.strip("/"))
                body, content_type = self.gate.handle_npm_metadata(project)
                self._send_bytes(200, body, content_type, head=head)
                return
            if raw_path == "/admin/v1/cache":
                self._require_admin()
                limit = self._int_query(query, "limit", 200, 1, 500)
                self._send_json(200, self.gate.inspect_cache(limit), head=head)
                return
            if raw_path == "/admin/v1/decisions":
                self._require_admin()
                workspace = self._query_workspace(query)
                limit = self._int_query(query, "limit", 200, 1, 1000)
                self._send_json(
                    200,
                    self.gate.inspect_decisions(workspace, limit),
                    head=head,
                )
                return
            if raw_path == "/admin/v1/inventory":
                self._require_admin()
                workspace = self._query_workspace(query)
                self._send_json(
                    200,
                    {"workspace_id": workspace, "inventory": self.gate.storage.list_inventory(workspace)},
                    head=head,
                )
                return
            if raw_path == "/admin/v1/events":
                self._require_admin()
                workspace = self._query_workspace(query)
                limit = self._int_query(query, "limit", 200, 1, 1000)
                self._send_json(
                    200,
                    {"workspace_id": workspace, "events": self.gate.storage.list_events(workspace, limit)},
                    head=head,
                )
                return
            if raw_path == "/admin/v1/rescan":
                raise HttpError(405, "use POST for rescan", {"Allow": "POST"})
            raise HttpError(404, "not found")

        if method == "POST":
            if raw_path != "/admin/v1/rescan":
                if raw_path.startswith("/admin/"):
                    self._require_admin()
                raise HttpError(404, "not found")
            self._require_admin()
            body = self._read_json_body()
            allowed = {"workspace_id", "force"}
            extra = set(body) - allowed
            if extra:
                raise HttpError(400, "unsupported rescan fields")
            workspace = body.get("workspace_id")
            if workspace is not None:
                if not isinstance(workspace, str) or not WORKSPACE_RE.match(workspace):
                    raise HttpError(400, "invalid workspace_id")
            force = body.get("force", False)
            if not isinstance(force, bool):
                raise HttpError(400, "force must be true or false")
            result = self.gate.rescan(workspace_id=workspace, force=force)
            self._send_json(200, result)
            return

        raise HttpError(405, "method not allowed", {"Allow": "GET, HEAD, POST"})

    @staticmethod
    def _int_query(query, name: str, default: int, minimum: int, maximum: int) -> int:
        raw = (query.get(name) or [None])[0]
        if raw is None:
            return default
        try:
            value = int(raw)
        except ValueError:
            raise HttpError(400, f"{name} must be an integer")
        if value < minimum or value > maximum:
            raise HttpError(400, f"{name} is out of range")
        return value

    @staticmethod
    def _query_workspace(query) -> str:
        workspace = (query.get("workspace") or ["default"])[0]
        if not WORKSPACE_RE.match(workspace):
            raise HttpError(400, "invalid workspace identifier")
        return workspace

    def _read_json_body(self) -> dict:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            return {}
        try:
            length = int(length_header)
        except ValueError:
            raise HttpError(400, "invalid Content-Length")
        if length < 0 or length > MAX_ADMIN_BODY:
            raise HttpError(413, "request body too large")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise HttpError(400, "body must be JSON")
        if not isinstance(payload, dict):
            raise HttpError(400, "body must be a JSON object")
        return payload

    def _handle(self, method: str) -> None:
        try:
            self._dispatch(method)
        except ProtocolError as exc:
            self._send_error_text(400, str(exc), head=method == "HEAD")
        except AptDenied as exc:
            self._send_error_text(exc.status_code, str(exc), head=method == "HEAD")
        except TokenError:
            self._send_error_text(403, "invalid or expired signed token", head=method == "HEAD")
        except HttpError as exc:
            self._send_error_text(exc.status, exc.message, exc.headers, head=method == "HEAD")
        except UpstreamError as exc:
            if exc.status_code == 404:
                status = 404
            elif exc.code in {"artifact_too_large", "upstream_too_large"}:
                status = 413
            else:
                status = 502
            self._send_error_text(status, str(exc), head=method == "HEAD")
        except FeedUnavailable:
            self._send_error_text(
                503,
                "package scanning feed is unavailable; new artifacts are held",
                head=method == "HEAD",
            )
        except GateError as exc:
            self._send_error_text(502, str(exc), head=method == "HEAD")
        except Exception:
            log.exception("unexpected package gate error")
            try:
                self._send_error_text(500, "internal package gate error", head=method == "HEAD")
            except Exception:
                pass

    def do_GET(self):
        self._handle("GET")

    def do_HEAD(self):
        self._handle("HEAD")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._send_error_text(405, "method not allowed", {"Allow": "GET, HEAD, POST"})

    def do_DELETE(self):
        self._send_error_text(405, "method not allowed", {"Allow": "GET, HEAD, POST"})

    def do_PATCH(self):
        self._send_error_text(405, "method not allowed", {"Allow": "GET, HEAD, POST"})


class PackageGateHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, gate: Gate):
        self.gate = gate
        super().__init__(address, PackageGateHandler)


class PackageGateService:
    def __init__(self, gate: Gate, *, host: str | None = None, port: int | None = None):
        self.gate = gate
        self.host = host if host is not None else gate.config.host
        self.port = port if port is not None else gate.config.port
        self._server: PackageGateHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._url: str | None = None

    @property
    def url(self) -> str:
        if self._url is None:
            raise RuntimeError("service has not been started")
        return self._url

    def start(self) -> "PackageGateService":
        if self._server is not None:
            return self
        server = PackageGateHTTPServer((self.host, self.port), self.gate)
        self._server = server
        actual_port = server.server_address[1]
        connect_host = self.host
        if connect_host in {"0.0.0.0", ""}:
            connect_host = "127.0.0.1"
        if ":" in connect_host and not connect_host.startswith("["):
            connect_host = f"[{connect_host}]"
        self._url = f"http://{connect_host}:{actual_port}"
        if self.gate.config.public_base_url is None:
            self.gate.public_base_url = self._url
        self._thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.05),
            name="guardian-package-gate-http",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None

    def __enter__(self) -> "PackageGateService":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
