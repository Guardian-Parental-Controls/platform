"""Shared test helpers: fake upstreams, background servers and HTTP clients."""

from __future__ import annotations

import base64
import contextlib
import json
import socket
import socketserver
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from guardian_gateway import (
    Gateway,
    GatewayConfig,
    PolicySnapshot,
    wait_for_background_server,
)

GATEWAY_TOKEN = "gw_test_token_0123456789abcdefghijklmnopqrstuvwxyz"
ADMIN_TOKEN = "admin_test_token_0123456789abcdefghijklmnopqrstuvwxyz"


class FakeClock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def make_gateway(
    tmp_path: Path,
    *,
    policy: Optional[PolicySnapshot] = None,
    clock: Optional[FakeClock] = None,
    **overrides: Any,
) -> Gateway:
    params: dict[str, Any] = {
        "gateway_token": GATEWAY_TOKEN,
        "admin_token": ADMIN_TOKEN,
        "workspace_id": "ws-test",
        "audit_db_path": str(tmp_path / "audit.sqlite3"),
        "clock": clock or FakeClock(),
    }
    if policy is not None:
        params["initial_policy"] = policy
    params.update(overrides)
    return Gateway(GatewayConfig(**params))


# ----------------------------------------------------------------------
# Fake upstream HTTP server
# ----------------------------------------------------------------------
class FakeUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rbufsize = 0
    wbufsize = 0

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = b""
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(remaining)
            if not chunk:
                break
            body += chunk
            remaining -= len(chunk)
        self.server.records.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": list(self.headers.items()),
                "body": body,
            }
        )
        response_body = self.server.response_body
        self.close_connection = True
        self.send_response(self.server.response_status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(response_body)))
        for name, value in self.server.response_headers:
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response_body)
        self.wfile.flush()


class FakeUpstreamHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), FakeUpstreamHandler)
        self.records: list[dict[str, Any]] = []
        self.response_status = 200
        self.response_body = b"fake-upstream-ok"
        self.response_headers: list[tuple[str, str]] = []

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        return


@contextlib.contextmanager
def running_http_upstream() -> Iterator[tuple[FakeUpstreamHTTPServer, int, threading.Thread]]:
    server = FakeUpstreamHTTPServer()
    thread = wait_for_background_server(server)
    try:
        yield server, int(server.server_address[1]), thread
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def header_values(record: dict[str, Any], name: str) -> list[str]:
    lname = name.lower()
    return [value for key, value in record["headers"] if key.lower() == lname]


def header_value(record: dict[str, Any], name: str) -> Optional[str]:
    values = header_values(record, name)
    return values[0] if values else None


# ----------------------------------------------------------------------
# Fake TCP tunnel echo server
# ----------------------------------------------------------------------
class EchoTunnelHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        while True:
            try:
                data = self.request.recv(65536)
            except OSError:
                break
            if not data:
                try:
                    self.request.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                break
            self.server.received.append(data)
            try:
                self.request.sendall(data)
            except OSError:
                break


class EchoTunnelServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), EchoTunnelHandler)
        self.received: list[bytes] = []

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        return


@contextlib.contextmanager
def running_tunnel_server() -> Iterator[tuple[EchoTunnelServer, int, threading.Thread]]:
    server = EchoTunnelServer()
    thread = wait_for_background_server(server)
    try:
        yield server, int(server.server_address[1]), thread
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


# ----------------------------------------------------------------------
# Proxy/admin server context managers
# ----------------------------------------------------------------------
@contextlib.contextmanager
def running_proxy(gateway: Gateway, lane: str) -> Iterator[tuple[Any, int, threading.Thread]]:
    server = gateway.create_proxy_server(lane, "127.0.0.1", 0)
    thread = wait_for_background_server(server)
    try:
        yield server, int(server.server_address[1]), thread
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@contextlib.contextmanager
def running_admin(gateway: Gateway) -> Iterator[tuple[Any, int, threading.Thread]]:
    server = gateway.create_admin_server("127.0.0.1", 0)
    thread = wait_for_background_server(server)
    try:
        yield server, int(server.server_address[1]), thread
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


# ----------------------------------------------------------------------
# Raw HTTP clients
# ----------------------------------------------------------------------
def parse_http_response(raw: bytes) -> tuple[int, dict[str, str], bytes]:
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise AssertionError(f"incomplete HTTP response: {raw!r}")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers[name.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    return status, headers, body


def _exchange(sock: socket.socket, payload: bytes, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    sock.sendall(payload)
    chunks: list[bytes] = []
    while True:
        try:
            data = sock.recv(65536)
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
    sock.close()
    return b"".join(chunks)


def raw_http_request(
    port: int, payload: bytes, *, host: str = "127.0.0.1", timeout: float = 5.0
) -> bytes:
    sock = socket.create_connection((host, port), timeout=timeout)
    return _exchange(sock, payload, timeout=timeout)


def raw_unix_http_request(path: str | Path, payload: bytes, timeout: float = 5.0) -> bytes:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect(str(path))
    return _exchange(sock, payload, timeout=timeout)


def build_proxy_headers(
    *,
    token: Optional[str] = GATEWAY_TOKEN,
    headers: Optional[dict[str, str]] = None,
) -> list[str]:
    result: list[str] = []
    if token is not None:
        basic = base64.b64encode(f"workspace:{token}".encode()).decode()
        result.append(f"Proxy-Authorization: Basic {basic}")
    if headers:
        for key, value in headers.items():
            result.append(f"{key}: {value}")
    return result


def proxy_http_request(
    port: int,
    method: str,
    target: str,
    *,
    token: Optional[str] = GATEWAY_TOKEN,
    headers: Optional[dict[str, str]] = None,
    body: bytes = b"",
    host_header: Optional[str] = None,
    include_host: bool = True,
    add_connection_close: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    lines = [f"{method} {target} HTTP/1.1"]
    if include_host:
        if host_header is None:
            host_header = urllib.parse.urlsplit(target).netloc
        lines.append(f"Host: {host_header}")
    supplied_headers = headers or {}
    lines.extend(build_proxy_headers(token=token, headers=supplied_headers))
    has_cl = any(key.lower() == "content-length" for key in supplied_headers)
    if not has_cl and (body or method in ("POST", "PUT", "PATCH")):
        lines.append(f"Content-Length: {len(body)}")
    has_connection = any(key.lower() == "connection" for key in supplied_headers)
    if add_connection_close and not has_connection:
        lines.append("Connection: close")
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
    raw = raw_http_request(port, payload)
    return parse_http_response(raw)


def connect_request(
    port: int,
    authority: str,
    *,
    token: Optional[str] = GATEWAY_TOKEN,
    extra_headers: Optional[dict[str, str]] = None,
    timeout: float = 5.0,
) -> tuple[socket.socket, int, dict[str, str], bytes]:
    lines = [f"CONNECT {authority} HTTP/1.1", "Host: " + authority]
    lines.extend(build_proxy_headers(token=token, headers=extra_headers))
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(payload)
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(1)
        if not chunk:
            break
        head += chunk
    raw_head, _, leftover = head.partition(b"\r\n\r\n")
    lines_out = raw_head.split(b"\r\n")
    status = int(lines_out[0].split()[1])
    headers: dict[str, str] = {}
    for line in lines_out[1:]:
        name, _, value = line.partition(b":")
        headers[name.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    return sock, status, headers, leftover


def recv_exact(sock: socket.socket, length: int, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            break
        data += chunk
    return data


def admin_request(
    port: int,
    method: str,
    path: str,
    *,
    token: Optional[str] = ADMIN_TOKEN,
    json_body: Any = None,
    raw_body: Optional[bytes] = None,
    headers: Optional[dict[str, str]] = None,
    content_type: Optional[str] = "application/json",
    auth_style: str = "bearer",
    extra_request_headers: Optional[list[str]] = None,
) -> tuple[int, dict[str, str], bytes]:
    lines = [f"{method} {path} HTTP/1.1", "Host: localhost"]
    if token is not None:
        if auth_style == "bearer":
            lines.append(f"Authorization: Bearer {token}")
        elif auth_style == "x-token":
            lines.append(f"X-Guardian-Admin-Token: {token}")
        else:
            raise ValueError(auth_style)
    body: Optional[bytes]
    if raw_body is not None:
        body = raw_body
    elif json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
    else:
        body = None
    if content_type is not None and (body is not None or method in ("POST", "PUT")):
        lines.append(f"Content-Type: {content_type}")
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    if headers:
        for key, value in headers.items():
            lines.append(f"{key}: {value}")
    if extra_request_headers:
        lines.extend(extra_request_headers)
    lines.append("Connection: close")
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b"")
    raw = raw_http_request(port, payload)
    return parse_http_response(raw)


def admin_json(response: tuple[int, dict[str, str], bytes]) -> dict[str, Any]:
    _status, _headers, body = response
    return json.loads(body.decode("utf-8"))


def audit_events(gateway: Gateway) -> list[dict[str, Any]]:
    return gateway.tail_audit(0, 500)["events"]


def wait_for_events(
    gateway: Gateway,
    predicate: Callable[[list[dict[str, Any]]], bool],
    *,
    timeout: float = 2.0,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    events = audit_events(gateway)
    while not predicate(events) and time.monotonic() < deadline:
        time.sleep(0.01)
        events = audit_events(gateway)
    return events
