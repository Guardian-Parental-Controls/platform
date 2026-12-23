"""HTTP(S) forward proxy core for one workspace lane.

This is a plain HTTP forward proxy plus an opaque CONNECT tunnel.  TLS is never
terminated or intercepted; CONNECT bytes are relayed unchanged.
"""

from __future__ import annotations

import http.client
import ipaddress
import select
import socket
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

from .gateway import Gateway, ProxyDecision
from .netguard import connect_tcp

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
REQUEST_SKIP_HEADERS = HOP_BY_HOP_HEADERS | frozenset({"host", "content-length"})


class ProxyRequestError(Exception):
    def __init__(self, reason: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.status = status


class UpstreamFailure(Exception):
    def __init__(self, reason: str, message: str, status: int) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.status = status


@dataclass(frozen=True)
class ParsedTarget:
    host: str
    port: int
    path: str
    origin_form: str
    netloc: str


def _normalize_request_host(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError("empty host")
    if raw != raw.strip():
        raise ValueError("host has surrounding whitespace")
    if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in raw):
        raise ValueError("host contains invalid characters")
    if any(ch in raw for ch in "/?#@\\%"):
        raise ValueError("host contains invalid characters")
    text = raw
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.lower()
    if text.endswith("."):
        text = text[:-1]
    if not text or ".." in text:
        raise ValueError("invalid host")
    return text


def _split_hostport(value: str, *, default_port: Optional[int]) -> tuple[str, int]:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("invalid authority")
    if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in value):
        raise ValueError("invalid authority")
    if any(ch in value for ch in "/?#@\\"):
        raise ValueError("invalid authority")

    if value.startswith("["):
        closing = value.find("]")
        if closing == -1:
            raise ValueError("unterminated IPv6 literal")
        raw_host = value[1:closing]
        rest = value[closing + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("invalid authority")
            port_text = rest[1:]
            if not port_text:
                raise ValueError("empty port")
        else:
            port_text = ""
    else:
        if value.count(":") > 1:
            raise ValueError("IPv6 literals must be bracketed")
        if ":" in value:
            raw_host, port_text = value.rsplit(":", 1)
            if not port_text:
                raise ValueError("empty port")
        else:
            raw_host, port_text = value, ""

    if not raw_host:
        raise ValueError("empty host")
    if port_text:
        if not port_text.isdigit():
            raise ValueError("invalid port")
        port = int(port_text)
    else:
        if default_port is None:
            raise ValueError("port is required")
        port = default_port
    if not (1 <= port <= 65535):
        raise ValueError("port out of range")
    return raw_host, port


def parse_connect_authority(authority: str) -> tuple[str, int]:
    if not isinstance(authority, str) or not authority:
        raise ProxyRequestError("invalid_target", "CONNECT target is missing", 400)
    if any(ord(ch) < 32 or ord(ch) >= 127 or ch.isspace() for ch in authority):
        raise ProxyRequestError("invalid_target", "CONNECT authority is invalid", 400)
    if "://" in authority or "/" in authority:
        raise ProxyRequestError(
            "invalid_target", "CONNECT target must be host:port authority form", 400
        )
    try:
        raw_host, port = _split_hostport(authority, default_port=None)
    except ValueError as exc:
        raise ProxyRequestError("invalid_target", f"invalid CONNECT target: {exc}", 400) from exc
    try:
        host = _normalize_request_host(raw_host)
    except ValueError as exc:
        raise ProxyRequestError("invalid_target", f"invalid CONNECT host: {exc}", 400) from exc
    return host, port


def parse_http_proxy_target(target: str) -> ParsedTarget:
    if not isinstance(target, str) or not target:
        raise ProxyRequestError("invalid_target", "request target is missing", 400)
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in target):
        raise ProxyRequestError("invalid_target", "request target contains invalid characters", 400)
    if "\\" in target:
        raise ProxyRequestError("invalid_target", "backslashes are not allowed in request targets", 400)
    if target.startswith("/") or "://" not in target:
        raise ProxyRequestError(
            "origin_form_not_allowed",
            "proxy requests must use absolute-form http:// URLs",
            400,
        )
    lower = target.lower()
    if lower.startswith("https://"):
        raise ProxyRequestError(
            "scheme_not_supported",
            "HTTPS requests must use CONNECT",
            400,
        )
    if not lower.startswith("http://"):
        raise ProxyRequestError(
            "scheme_not_supported",
            "only http and https (via CONNECT) are supported",
            400,
        )
    parts = urllib.parse.urlsplit(target)
    if parts.scheme.lower() != "http":
        raise ProxyRequestError("scheme_not_supported", "unsupported request scheme", 400)
    if parts.fragment:
        raise ProxyRequestError("fragment_not_allowed", "URL fragments are not allowed", 400)
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ProxyRequestError(
            "userinfo_not_allowed", "userinfo in proxy request URLs is not allowed", 400
        )
    if not parts.netloc:
        raise ProxyRequestError("invalid_target", "request URL has no host", 400)
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ProxyRequestError("invalid_target", "request URL has an invalid host or port", 400) from exc
    if not hostname:
        raise ProxyRequestError("invalid_target", "request URL has no host", 400)
    if port is None:
        port = 80
    if not (1 <= port <= 65535):
        raise ProxyRequestError("invalid_target", "request URL port is out of range", 400)
    try:
        host = _normalize_request_host(hostname)
    except ValueError as exc:
        raise ProxyRequestError("invalid_target", f"invalid destination host: {exc}", 400) from exc
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    origin_form = path + ("?" + parts.query if parts.query else "")
    return ParsedTarget(
        host=host,
        port=port,
        path=path,
        origin_form=origin_form,
        netloc=parts.netloc,
    )


class _PreconnectedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        sock: socket.socket,
        host: str,
        port: int,
        timeout: float,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._preconnected_sock = sock

    def connect(self) -> None:
        self.sock = self._preconnected_sock
        self.sock.settimeout(self.timeout)


class ProxyHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], gateway: Gateway, lane: str) -> None:
        self.gateway = gateway
        self.lane = lane
        super().__init__(server_address, ProxyRequestHandler)

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        # Suppress noisy per-connection tracebacks from client disconnects.
        return


class ProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rbufsize = 0
    wbufsize = 0
    server_version = "GuardianGatewayProxy"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.server.gateway.config.io_timeout)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._handle_http
        raise AttributeError(name)

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if not hasattr(self.headers, "raw_items"):
            host, port, protocol = self._best_effort_target()
            method = getattr(self, "command", "") or ""
            self._audit(
                action="block",
                reason="http_version_not_supported",
                host=host,
                port=port,
                protocol=protocol,
                method=method,
                status=400,
                bytes_count=0,
            )
            self._send_proxy_error(
                400,
                "http_version_not_supported",
                "HTTP/0.9 requests are not supported",
            )
            return False
        gateway: Gateway = self.server.gateway
        cfg = gateway.config
        total = len(self.requestline.encode("latin-1", "ignore")) + 2
        for name, value in self.headers.raw_items():
            total += len(name) + len(value) + 4
            if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
                host, port, protocol = self._best_effort_target()
                method = getattr(self, "command", "") or ""
                self._audit(
                    action="block",
                    reason="invalid_header",
                    host=host,
                    port=port,
                    protocol=protocol,
                    method=method,
                    status=400,
                    bytes_count=0,
                )
                self._send_proxy_error(
                    400, "invalid_header", "request headers contain an invalid line break"
                )
                return False
        if total > cfg.max_request_header_bytes:
            host, port, protocol = self._best_effort_target()
            method = getattr(self, "command", "") or ""
            self._audit(
                action="block",
                reason="header_too_large",
                host=host,
                port=port,
                protocol=protocol,
                method=method,
                status=431,
                bytes_count=0,
                detail={"limit": cfg.max_request_header_bytes},
            )
            self._send_proxy_error(
                431, "header_too_large", "request headers exceed the configured limit"
            )
            return False
        return True

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        # BaseHTTPRequestHandler uses send_error for malformed request lines
        # and headers. Record those failures before returning its error reply.
        try:
            host, port, protocol = self._best_effort_target()
            self._audit(
                action="block",
                reason="malformed_request",
                host=host,
                port=port,
                protocol=protocol,
                method=getattr(self, "command", None) or "",
                status=int(code),
                bytes_count=0,
            )
        except Exception:
            pass
        super().send_error(code, message, explain)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _lane(self) -> str:
        return self.server.lane

    def _audit(
        self,
        *,
        action: str,
        reason: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
        method: Optional[str] = None,
        status: Optional[int] = None,
        bytes_count: int = 0,
        grant_id: Optional[str] = None,
        policy_version: Optional[int] = None,
        detail: Optional[dict[str, Any]] = None,
    ) -> None:
        self.server.gateway.record_network(
            lane=self._lane(),
            action=action,
            reason=reason,
            host=host,
            port=port,
            protocol=protocol,
            method=method,
            status=status,
            bytes=bytes_count,
            grant_id=grant_id,
            detail=detail,
            policy_version=policy_version,
        )

    def _send_proxy_error(
        self,
        status: int,
        reason: str,
        message: str,
        *,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        body = message or reason
        text = body.encode("utf-8", "replace")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(text)))
            self.send_header("Connection", "close")
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            if getattr(self, "command", "") != "HEAD":
                self.wfile.write(text)
                self.wfile.flush()
        except OSError:
            pass
        finally:
            self.close_connection = True

    def _block(
        self,
        *,
        status: int,
        reason: str,
        message: str,
        host: Optional[str],
        port: Optional[int],
        protocol: Optional[str],
        method: Optional[str],
        grant_id: Optional[str] = None,
        policy_version: Optional[int] = None,
        extra_headers: Optional[dict[str, str]] = None,
        detail: Optional[dict[str, Any]] = None,
    ) -> None:
        self._audit(
            action="block",
            reason=reason,
            host=host,
            port=port,
            protocol=protocol,
            method=method,
            status=status,
            bytes_count=0,
            grant_id=grant_id,
            policy_version=policy_version,
            detail=detail,
        )
        self._send_proxy_error(status, reason, message, extra_headers=extra_headers)

    def _best_effort_target(self) -> tuple[Optional[str], Optional[int], Optional[str]]:
        command = getattr(self, "command", "") or ""
        raw_target = getattr(self, "path", "") or ""
        if command == "CONNECT":
            try:
                host, port = parse_connect_authority(raw_target)
                return host, port, "https"
            except ProxyRequestError:
                return None, None, "https"
        try:
            parsed = parse_http_proxy_target(raw_target)
            return parsed.host, parsed.port, "http"
        except ProxyRequestError:
            pass
        headers = getattr(self, "headers", None)
        if headers is not None and hasattr(headers, "get_all"):
            host_values = headers.get_all("Host") or []
            if len(host_values) == 1:
                try:
                    raw_host, port = _split_hostport(host_values[0].strip(), default_port=80)
                    host = _normalize_request_host(raw_host)
                    return host, port, "http"
                except ValueError:
                    pass
        return None, None, "http"

    def _client_is_loopback(self) -> bool:
        try:
            address = self.client_address[0]
            if not address:
                return False
            return ipaddress.ip_address(address).is_loopback
        except (ValueError, IndexError, TypeError):
            return False

    def _check_proxy_auth(self) -> tuple[bool, str]:
        gateway: Gateway = self.server.gateway
        if gateway.config.trust_loopback_clients and self._client_is_loopback():
            return True, ""
        return gateway.authenticate_proxy_header(self.headers.get("Proxy-Authorization"))

    def _read_exact(self, length: int) -> bytes:
        chunks: list[bytes] = []
        remaining = length
        try:
            while remaining > 0:
                chunk = self.rfile.read(remaining)
                if not chunk:
                    raise ProxyRequestError(
                        "request_body_incomplete",
                        "request body ended before Content-Length bytes were received",
                        400,
                    )
                chunks.append(chunk)
                remaining -= len(chunk)
        except (OSError, TimeoutError) as exc:
            raise ProxyRequestError(
                "request_body_incomplete", "request body could not be read", 400
            ) from exc
        return b"".join(chunks)

    def _content_length(self) -> tuple[bool, int]:
        cfg = self.server.gateway.config
        if self.headers.get("Transfer-Encoding") is not None:
            raise ProxyRequestError(
                "transfer_encoding_not_supported",
                "Transfer-Encoding request bodies are not supported",
                400,
            )
        values = self.headers.get_all("Content-Length") or []
        if len(values) > 1:
            raise ProxyRequestError(
                "duplicate_content_length", "multiple Content-Length headers are not allowed", 400
            )
        if not values:
            return False, 0
        raw = values[0].strip()
        if not raw.isdigit():
            raise ProxyRequestError(
                "invalid_content_length", "Content-Length must be a non-negative integer", 400
            )
        length = int(raw)
        if length > cfg.max_request_body_bytes:
            raise ProxyRequestError(
                "body_too_large",
                f"request body exceeds {cfg.max_request_body_bytes} bytes",
                413,
            )
        return True, length

    def _host_header_value(self, target: ParsedTarget) -> str:
        values = self.headers.get_all("Host") or []
        if len(values) > 1:
            raise ProxyRequestError(
                "duplicate_host_header", "multiple Host headers are not allowed", 400
            )
        if not values:
            return target.netloc
        raw_value = values[0].strip()
        try:
            raw_host, header_port = _split_hostport(raw_value, default_port=80)
            header_host = _normalize_request_host(raw_host)
        except ValueError as exc:
            raise ProxyRequestError(
                "invalid_host_header", f"invalid Host header: {exc}", 400
            ) from exc
        if header_host != target.host or header_port != target.port:
            raise ProxyRequestError(
                "host_header_mismatch",
                "Host header does not match the absolute request URL",
                400,
            )
        return raw_value

    # ------------------------------------------------------------------
    # HTTP absolute-form forwarding
    # ------------------------------------------------------------------
    def _handle_http(self) -> None:
        gateway: Gateway = self.server.gateway
        cfg = gateway.config
        method = self.command
        be_host, be_port, be_protocol = self._best_effort_target()

        ok, auth_reason = self._check_proxy_auth()
        if not ok:
            self._block(
                status=407,
                reason=auth_reason,
                message="workspace gateway authentication required",
                host=be_host,
                port=be_port,
                protocol=be_protocol,
                method=method,
                extra_headers={
                    "Proxy-Authenticate": 'Basic realm="Guardian Workspace Gateway"'
                },
            )
            return

        try:
            target = parse_http_proxy_target(self.path)
            host_header_value = self._host_header_value(target)
            has_content_length, content_length = self._content_length()
        except ProxyRequestError as exc:
            self._block(
                status=exc.status,
                reason=exc.reason,
                message=exc.message,
                host=be_host,
                port=be_port,
                protocol="http",
                method=method,
            )
            return

        decision = gateway.authorize(
            lane=self._lane(),
            protocol="http",
            host=target.host,
            port=target.port,
            method=method,
            path=target.path,
        )
        if not decision.allowed:
            extra_headers: dict[str, str] = {}
            if decision.status == 405:
                extra_headers["Allow"] = ", ".join(
                    sorted(cfg.allowed_http_methods)
                )
            if decision.status == 429 and decision.retry_after is not None:
                extra_headers["Retry-After"] = str(
                    max(1, int(decision.retry_after + 0.999))
                )
            self._block(
                status=decision.status or 403,
                reason=decision.reason or "denied",
                message=decision.message,
                host=target.host,
                port=target.port,
                protocol="http",
                method=method,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
                extra_headers=extra_headers or None,
            )
            return

        try:
            req_body = self._read_exact(content_length) if content_length else b""
        except ProxyRequestError as exc:
            self._block(
                status=exc.status,
                reason=exc.reason,
                message=exc.message,
                host=target.host,
                port=target.port,
                protocol="http",
                method=method,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
            )
            return

        self.close_connection = True
        upstream_sock: Optional[socket.socket] = None
        try:
            upstream_sock = connect_tcp(
                decision.connect_host or "",
                decision.connect_port or 0,
                cfg.connect_timeout,
                cfg.io_timeout,
            )
        except (TimeoutError, socket.timeout):
            self._block(
                status=504,
                reason="upstream_timeout",
                message="upstream connection timed out",
                host=target.host,
                port=target.port,
                protocol="http",
                method=method,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
            )
            return
        except OSError:
            self._block(
                status=502,
                reason="upstream_error",
                message="could not connect to upstream destination",
                host=target.host,
                port=target.port,
                protocol="http",
                method=method,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
            )
            return

        try:
            try:
                status, reason, headers, resp_body = self._exchange_upstream(
                    upstream_sock,
                    decision,
                    method=method,
                    target=target,
                    host_header_value=host_header_value,
                    req_body=req_body,
                    has_content_length=has_content_length,
                )
            except UpstreamFailure as exc:
                self._block(
                    status=exc.status,
                    reason=exc.reason,
                    message=exc.message,
                    host=target.host,
                    port=target.port,
                    protocol="http",
                    method=method,
                    grant_id=decision.grant_id,
                    policy_version=decision.policy_version,
                )
                return
            except (TimeoutError, socket.timeout):
                self._block(
                    status=504,
                    reason="upstream_timeout",
                    message="upstream response timed out",
                    host=target.host,
                    port=target.port,
                    protocol="http",
                    method=method,
                    grant_id=decision.grant_id,
                    policy_version=decision.policy_version,
                )
                return
            except (OSError, http.client.HTTPException):
                self._block(
                    status=502,
                    reason="upstream_error",
                    message="upstream request failed",
                    host=target.host,
                    port=target.port,
                    protocol="http",
                    method=method,
                    grant_id=decision.grant_id,
                    policy_version=decision.policy_version,
                )
                return

            total_bytes = len(req_body) + len(resp_body)
            self._audit(
                action="allow",
                host=target.host,
                port=target.port,
                protocol="http",
                method=method,
                status=status,
                bytes_count=total_bytes,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
                detail={"route": decision.route or "direct"},
            )
            self._send_upstream_response(
                status=status,
                reason=reason,
                headers=headers,
                body=resp_body,
                method=method,
            )
        finally:
            if upstream_sock is not None:
                try:
                    upstream_sock.close()
                except OSError:
                    pass

    def _exchange_upstream(
        self,
        upstream_sock: socket.socket,
        decision: ProxyDecision,
        *,
        method: str,
        target: ParsedTarget,
        host_header_value: str,
        req_body: bytes,
        has_content_length: bool,
    ) -> tuple[int, str, list[tuple[str, str]], bytes]:
        cfg = self.server.gateway.config
        conn = _PreconnectedHTTPConnection(
            upstream_sock,
            decision.connect_host or "",
            decision.connect_port or 0,
            timeout=cfg.io_timeout,
        )
        try:
            conn.connect()
            conn.putrequest(
                method,
                target.origin_form,
                skip_host=True,
                skip_accept_encoding=True,
            )

            connection_tokens: set[str] = set()
            for header_name in ("Connection", "Proxy-Connection"):
                for value in self.headers.get_all(header_name) or []:
                    for token in value.split(","):
                        token = token.strip().lower()
                        if token:
                            connection_tokens.add(token)
            skip_headers = REQUEST_SKIP_HEADERS | connection_tokens

            for name, value in self.headers.items():
                lname = name.lower()
                if lname in skip_headers:
                    continue
                if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
                    raise UpstreamFailure(
                        "invalid_header", "request header is invalid", 400
                    )
                conn.putheader(name, value)

            conn.putheader("Host", host_header_value)
            if has_content_length or req_body or method in ("POST", "PUT", "PATCH"):
                conn.putheader("Content-Length", str(len(req_body)))
            conn.putheader("Connection", "close")
            conn.endheaders(req_body if req_body else None)

            response = conn.getresponse()
            status = int(response.status)
            reason = response.reason or ""
            raw_headers = list(response.getheaders())
            header_bytes = len(f"HTTP/1.1 {status} {reason}\r\n") + 2
            for name, value in raw_headers:
                header_bytes += len(name) + len(value) + 4
            if header_bytes > cfg.max_response_header_bytes:
                raise UpstreamFailure(
                    "upstream_response_headers_too_large",
                    "upstream response headers exceed the configured limit",
                    502,
                )
            try:
                body = response.read(cfg.max_response_body_bytes + 1)
            except http.client.IncompleteRead as exc:
                raise UpstreamFailure(
                    "upstream_incomplete_response",
                    "upstream response ended unexpectedly",
                    502,
                ) from exc
            if body is None:
                body = b""
            if len(body) > cfg.max_response_body_bytes:
                raise UpstreamFailure(
                    "upstream_response_too_large",
                    "upstream response body exceeds the configured limit",
                    502,
                )
            return status, reason, raw_headers, body
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _send_upstream_response(
        self,
        *,
        status: int,
        reason: str,
        headers: list[tuple[str, str]],
        body: bytes,
        method: str,
    ) -> None:
        connection_tokens: set[str] = set()
        for name, value in headers:
            if name.lower() in ("connection", "proxy-connection"):
                for token in value.split(","):
                    token = token.strip().lower()
                    if token:
                        connection_tokens.add(token)
        skip_headers = HOP_BY_HOP_HEADERS | connection_tokens
        upstream_content_length: Optional[str] = None
        try:
            self.send_response(status, reason if reason else None)
            for name, value in headers:
                lname = name.lower()
                if lname in skip_headers:
                    continue
                if lname == "content-length":
                    candidate = value.strip()
                    if candidate.isdigit():
                        upstream_content_length = candidate
                    continue
                if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
                    continue
                self.send_header(name, value)
            no_body_status = status in (204, 304) or 100 <= status < 200
            if method == "HEAD" or no_body_status:
                if upstream_content_length is not None:
                    self.send_header("Content-Length", upstream_content_length)
            else:
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD" and not no_body_status and body:
                self.wfile.write(body)
                self.wfile.flush()
        except OSError:
            pass
        finally:
            self.close_connection = True

    # ------------------------------------------------------------------
    # CONNECT tunnel
    # ------------------------------------------------------------------
    def do_CONNECT(self) -> None:  # noqa: N802
        gateway: Gateway = self.server.gateway
        cfg = gateway.config
        method = "CONNECT"
        be_host, be_port, _ = self._best_effort_target()

        ok, auth_reason = self._check_proxy_auth()
        if not ok:
            self._block(
                status=407,
                reason=auth_reason,
                message="workspace gateway authentication required",
                host=be_host,
                port=be_port,
                protocol="https",
                method=method,
                extra_headers={
                    "Proxy-Authenticate": 'Basic realm="Guardian Workspace Gateway"'
                },
            )
            return

        try:
            host, port = parse_connect_authority(self.path)
        except ProxyRequestError as exc:
            self._block(
                status=exc.status,
                reason=exc.reason,
                message=exc.message,
                host=be_host,
                port=be_port,
                protocol="https",
                method=method,
            )
            return

        decision = gateway.authorize(
            lane=self._lane(),
            protocol="https",
            host=host,
            port=port,
            method=method,
            path="/",
        )
        if not decision.allowed:
            extra_headers: dict[str, str] = {}
            if decision.status == 429 and decision.retry_after is not None:
                extra_headers["Retry-After"] = str(
                    max(1, int(decision.retry_after + 0.999))
                )
            self._block(
                status=decision.status or 403,
                reason=decision.reason or "denied",
                message=decision.message,
                host=host,
                port=port,
                protocol="https",
                method=method,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
                extra_headers=extra_headers or None,
            )
            return

        try:
            upstream = connect_tcp(
                decision.connect_host or "",
                decision.connect_port or 0,
                cfg.connect_timeout,
                cfg.io_timeout,
            )
        except (TimeoutError, socket.timeout):
            self._block(
                status=504,
                reason="upstream_timeout",
                message="upstream connection timed out",
                host=host,
                port=port,
                protocol="https",
                method=method,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
            )
            return
        except OSError:
            self._block(
                status=502,
                reason="upstream_error",
                message="could not connect to upstream destination",
                host=host,
                port=port,
                protocol="https",
                method=method,
                grant_id=decision.grant_id,
                policy_version=decision.policy_version,
            )
            return

        self.close_connection = True
        try:
            try:
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()
            except OSError:
                self._block(
                    status=400,
                    reason="client_disconnected",
                    message="client disconnected before tunnel started",
                    host=host,
                    port=port,
                    protocol="https",
                    method=method,
                    grant_id=decision.grant_id,
                    policy_version=decision.policy_version,
                )
                return
            total_bytes = self._relay_tunnel(upstream, cfg.tunnel_idle_timeout)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

        self._audit(
            action="allow",
            host=host,
            port=port,
            protocol="https",
            method=method,
            status=200,
            bytes_count=total_bytes,
            grant_id=decision.grant_id,
            policy_version=decision.policy_version,
            detail={"route": decision.route or "direct", "tunnel": True},
        )

    def _relay_tunnel(self, upstream: socket.socket, idle_timeout: float) -> int:
        client = self.connection
        client_eof = False
        upstream_eof = False
        total = 0
        while not (client_eof and upstream_eof):
            read_list: list[socket.socket] = []
            if not client_eof:
                read_list.append(client)
            if not upstream_eof:
                read_list.append(upstream)
            if not read_list:
                break
            try:
                readable, _, _ = select.select(read_list, [], [], idle_timeout)
            except (OSError, ValueError):
                break
            if not readable:
                break
            if client in readable:
                try:
                    data = client.recv(65536)
                except (OSError, TimeoutError):
                    break
                if not data:
                    client_eof = True
                    try:
                        upstream.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                else:
                    try:
                        upstream.sendall(data)
                    except OSError:
                        break
                    total += len(data)
            if upstream in readable:
                try:
                    data = upstream.recv(65536)
                except (OSError, TimeoutError):
                    break
                if not data:
                    upstream_eof = True
                    try:
                        client.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                else:
                    try:
                        client.sendall(data)
                    except OSError:
                        break
                    total += len(data)
        return total
