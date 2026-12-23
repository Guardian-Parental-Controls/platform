"""Loopback-only HTTP skeleton for the review runner.

Only two endpoints exist: ``GET /healthz`` and ``POST /analyze``. There is no
shell endpoint and the handler makes no outbound network requests. Binding is
restricted to loopback addresses.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .contextual import ContextualNoteError
from .runner import ValidationError
from .runtime import RuntimeUnavailable, RuntimeValidationError
from .service import ReviewRunnerService

DEFAULT_MAX_BODY_BYTES = 262_144
DEFAULT_SOCKET_TIMEOUT = 30.0


def resolve_loopback_host(host: str) -> str:
    """Return a loopback bind address or raise ValueError for non-loopback hosts."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("bind host must be a loopback address")
    normalized = host.strip().lower()
    if normalized == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError as exc:
        raise ValueError(f"bind host must be a loopback IP address, got {host!r}") from exc
    if not address.is_loopback:
        raise ValueError(f"refusing to bind to non-loopback address {host!r}")
    return str(address)


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ReviewHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        service: ReviewRunnerService,
        *,
        token: str | None,
        max_body_bytes: int,
        socket_timeout: float = DEFAULT_SOCKET_TIMEOUT,
    ) -> None:
        self.address_family = socket.AF_INET6 if ":" in server_address[0] else socket.AF_INET
        self.service = service
        self.token = token
        self.max_body_bytes = max_body_bytes
        self.socket_timeout = socket_timeout
        super().__init__(server_address, _ReviewRequestHandler)


class _ReviewRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ReviewHTTPServer

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.server.socket_timeout)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep the prototype quiet; callers can enable logging externally.
        return

    def _send_json(self, status: int, payload: Any, *, extra_headers: dict[str, str] | None = None) -> None:
        body = _json_bytes(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def _check_auth(self) -> bool:
        token = self.server.token
        if token is None:
            return True
        supplied = self.headers.get("X-Guardian-Token")
        if supplied is None:
            return False
        return hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/healthz":
            self._send_json(200, self.server.service.health())
        elif path == "/analyze":
            self._send_json(405, {"error": "method_not_allowed"}, extra_headers={"Allow": "POST"})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/healthz":
            self._send_json(405, {"error": "method_not_allowed"}, extra_headers={"Allow": "GET"})
            return
        if path != "/analyze":
            self._send_json(404, {"error": "not_found"})
            return
        if not self._check_auth():
            self._send_json(401, {"error": "unauthorized"})
            return
        content_type = self.headers.get("Content-Type", "")
        if not content_type.lower().split(";")[0].strip() == "application/json":
            self._send_json(415, {"error": "content_type_must_be_application_json"})
            return
        if self.headers.get("Transfer-Encoding") is not None:
            self._send_json(411, {"error": "content_length_required"})
            return
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self._send_json(411, {"error": "content_length_required"})
            return
        try:
            length = int(raw_length, 10)
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if length < 0:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if length > self.server.max_body_bytes:
            self._send_json(413, {"error": "payload_too_large"})
            return
        try:
            body = self.rfile.read(length)
        except (TimeoutError, socket.timeout, OSError):
            self._send_json(408, {"error": "request_timeout"})
            return
        if len(body) != length:
            self._send_json(400, {"error": "incomplete_body"})
            return
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "payload_must_be_object"})
            return
        try:
            result = self.server.service.analyze(payload)
        except ValidationError as exc:
            self._send_json(400, {"error": "validation_error", "message": str(exc)})
            return
        except (RuntimeUnavailable, RuntimeValidationError) as exc:
            self._send_json(503, {"error": "runtime_unavailable", "message": str(exc)})
            return
        except ContextualNoteError as exc:
            self._send_json(500, {"error": "context_error", "message": str(exc)})
            return
        except Exception:
            self._send_json(500, {"error": "internal_error"})
            return
        self._send_json(200, result)


def create_server(
    service: ReviewRunnerService,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    token: str | None = None,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    socket_timeout: float = DEFAULT_SOCKET_TIMEOUT,
) -> ReviewHTTPServer:
    """Create a loopback-bound server. Call ``serve_forever`` or use as a context manager."""
    bind_host = resolve_loopback_host(host)
    if not isinstance(service, ReviewRunnerService):
        raise TypeError("service must be a ReviewRunnerService")
    if token is not None:
        if not isinstance(token, str) or not token:
            raise ValueError("token must be a non-empty string or None")
    if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes <= 0:
        raise ValueError("max_body_bytes must be a positive integer")
    if not isinstance(socket_timeout, (int, float)) or socket_timeout <= 0:
        raise ValueError("socket_timeout must be positive")
    return ReviewHTTPServer(
        (bind_host, port),
        service,
        token=token,
        max_body_bytes=max_body_bytes,
        socket_timeout=float(socket_timeout),
    )
