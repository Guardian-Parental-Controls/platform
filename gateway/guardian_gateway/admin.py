"""Local admin/status HTTP API for the Guardian Workspaces gateway.

The admin API is intended to bind only to loopback or a Unix domain socket and
requires the per-gateway admin token.  It supports bounded JSON bodies, strict
field validation and append-only audit tailing.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import stat
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

from .gateway import (
    Gateway,
    GrantConflictError,
    GrantNotFoundError,
)
from .policy import PolicyValidationError, parse_grant, parse_policy


class AdminRequestError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _object_pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


class AdminHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], gateway: Gateway) -> None:
        self.gateway = gateway
        super().__init__(server_address, AdminRequestHandler)

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        # Never print connection details or tracebacks to stdout/stderr.
        return


class AdminUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    address_family = socket.AF_UNIX

    def __init__(self, path: str | Path, gateway: Gateway) -> None:
        self.gateway = gateway
        self._socket_path = str(path)
        if os.path.lexists(self._socket_path):
            mode = os.lstat(self._socket_path).st_mode
            if not stat.S_ISSOCK(mode):
                raise ValueError("admin unix socket path exists and is not a socket")
            os.unlink(self._socket_path)
        super().__init__(self._socket_path, AdminRequestHandler)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            try:
                if os.path.lexists(self._socket_path) and stat.S_ISSOCK(
                    os.lstat(self._socket_path).st_mode
                ):
                    os.unlink(self._socket_path)
            except OSError:
                pass

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        return


class AdminRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rbufsize = 0
    wbufsize = 0
    server_version = "GuardianGatewayAdmin"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.server.gateway.config.io_timeout)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if not hasattr(self.headers, "raw_items"):
            self._error(
                400,
                "http_version_not_supported",
                "HTTP/0.9 requests are not supported",
            )
            return False
        cfg = self.server.gateway.config
        total = len(self.requestline.encode("latin-1", "ignore")) + 2
        for name, value in self.headers.raw_items():
            total += len(name) + len(value) + 4
        if total > cfg.admin_max_header_bytes:
            self._error(
                431,
                "header_too_large",
                "admin request headers exceed the configured limit",
            )
            return False
        return True

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------
    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        body = json.dumps(
            payload, separators=(",", ":"), sort_keys=True, allow_nan=False
        ).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            pass
        finally:
            self.close_connection = True

    def _error(
        self,
        status: int,
        code: str,
        message: str,
        *,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        self._send_json(
            status,
            {"error": code, "message": message},
            extra_headers=extra_headers,
        )

    def _method_not_allowed(self, allowed: list[str]) -> None:
        self._error(
            405,
            "method_not_allowed",
            "method not allowed for this endpoint",
            extra_headers={"Allow": ", ".join(allowed)},
        )

    # ------------------------------------------------------------------
    # Request helpers
    # ------------------------------------------------------------------
    def _read_json_object(self) -> dict[str, Any]:
        cfg = self.server.gateway.config
        if self.headers.get("Transfer-Encoding") is not None:
            raise AdminRequestError(
                400,
                "unsupported_transfer_encoding",
                "Transfer-Encoding is not supported for admin requests",
            )
        content_type = self.headers.get("Content-Type")
        if not content_type:
            raise AdminRequestError(
                415, "unsupported_media_type", "Content-Type: application/json is required"
            )
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            raise AdminRequestError(
                415, "unsupported_media_type", "Content-Type must be application/json"
            )
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            raise AdminRequestError(
                400, "invalid_content_length", "exactly one Content-Length header is required"
            )
        raw_length = lengths[0].strip()
        if not raw_length.isdigit():
            raise AdminRequestError(
                400, "invalid_content_length", "Content-Length must be a non-negative integer"
            )
        length = int(raw_length)
        if length > cfg.admin_max_body_bytes:
            raise AdminRequestError(
                413,
                "payload_too_large",
                f"admin request body exceeds {cfg.admin_max_body_bytes} bytes",
            )
        chunks: list[bytes] = []
        remaining = length
        try:
            while remaining > 0:
                chunk = self.rfile.read(remaining)
                if not chunk:
                    raise AdminRequestError(
                        400, "incomplete_body", "admin request body ended early"
                    )
                chunks.append(chunk)
                remaining -= len(chunk)
        except (OSError, TimeoutError) as exc:
            raise AdminRequestError(
                400, "incomplete_body", "admin request body could not be read"
            ) from exc
        raw = b"".join(chunks)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AdminRequestError(400, "invalid_json", "request body must be UTF-8 JSON") from exc
        try:
            parsed = json.loads(
                text,
                object_pairs_hook=_object_pairs_no_duplicates,
                parse_constant=_reject_constant,
            )
        except (ValueError, json.JSONDecodeError) as exc:
            raise AdminRequestError(400, "invalid_json", "request body is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise AdminRequestError(
                422, "validation_error", "admin request JSON body must be an object"
            )
        return parsed

    @staticmethod
    def _parse_audit_query(query: str) -> tuple[int, int]:
        if not query:
            return 0, 100
        try:
            params = urllib.parse.parse_qs(
                query, keep_blank_values=True, strict_parsing=True, max_num_fields=10
            )
        except ValueError as exc:
            raise AdminRequestError(422, "validation_error", "invalid audit query") from exc
        unknown = sorted(set(params) - {"after", "limit"})
        if unknown:
            raise AdminRequestError(
                422,
                "validation_error",
                f"unknown audit query parameter(s): {', '.join(unknown)}",
            )
        values: dict[str, str] = {}
        for key, items in params.items():
            if len(items) != 1:
                raise AdminRequestError(
                    422, "validation_error", f"audit query parameter {key} must appear once"
                )
            values[key] = items[0]
        after = 0
        limit = 100
        if "after" in values:
            if not values["after"].isdigit():
                raise AdminRequestError(
                    422, "validation_error", "audit 'after' must be a non-negative integer"
                )
            after = int(values["after"])
            if after < 0:
                raise AdminRequestError(
                    422, "validation_error", "audit 'after' must be a non-negative integer"
                )
        if "limit" in values:
            if not values["limit"].isdigit():
                raise AdminRequestError(
                    422, "validation_error", "audit 'limit' must be an integer"
                )
            limit = int(values["limit"])
            if not (1 <= limit <= 500):
                raise AdminRequestError(
                    422, "validation_error", "audit 'limit' must be between 1 and 500"
                )
        return after, limit

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------
    def _dispatch(self) -> None:
        try:
            self._dispatch_inner()
        except AdminRequestError as exc:
            self._error(exc.status, exc.code, exc.message)
        except PolicyValidationError as exc:
            self._error(422, "validation_error", str(exc))
        except GrantConflictError as exc:
            self._error(409, "grant_exists", str(exc))
        except GrantNotFoundError as exc:
            message = exc.args[0] if exc.args else "grant not found"
            self._error(404, "grant_not_found", str(message))
        except Exception:
            self._error(500, "internal_error", "internal error")

    def _dispatch_inner(self) -> None:
        gateway: Gateway = self.server.gateway
        auth_header = self.headers.get("Authorization")
        x_token = self.headers.get("X-Guardian-Admin-Token")
        authorized = gateway.authenticate_admin_authorization(auth_header)
        if not authorized and x_token is not None:
            authorized = gateway.authenticate_admin_token(x_token.strip())
        if not authorized:
            self._error(
                401,
                "unauthorized",
                "admin token required",
                extra_headers={"WWW-Authenticate": 'Bearer realm="Guardian Gateway Admin"'},
            )
            return

        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        method = self.command

        if path == "/health":
            if method != "GET":
                self._method_not_allowed(["GET"])
                return
            self._send_json(200, gateway.health())
            return

        if path == "/stats":
            if method != "GET":
                self._method_not_allowed(["GET"])
                return
            self._send_json(200, gateway.stats())
            return

        if path == "/policy":
            if method == "GET":
                self._send_json(200, gateway.policy_dict())
                return
            if method in ("PUT", "POST"):
                body = self._read_json_object()
                policy = parse_policy(
                    body, gateway.config.package_gate_upstreams.keys()
                )
                gateway.replace_policy(policy)
                self._send_json(200, gateway.policy_dict())
                return
            self._method_not_allowed(["GET", "PUT", "POST"])
            return

        if path == "/grants":
            if method == "GET":
                policy = gateway.policy_dict()
                self._send_json(
                    200,
                    {
                        "grants": policy["grants"],
                        "policy_version": policy["policy_version"],
                    },
                )
                return
            if method == "POST":
                body = self._read_json_object()
                grant = parse_grant(body)
                installed = gateway.install_grant(grant)
                self._send_json(
                    201,
                    {
                        "grant": installed.to_dict(),
                        "policy_version": gateway.policy_version,
                    },
                )
                return
            self._method_not_allowed(["GET", "POST"])
            return

        if path.startswith("/grants/"):
            grant_id = urllib.parse.unquote(path[len("/grants/") :])
            if not grant_id or "/" in grant_id:
                self._error(404, "not_found", "unknown admin endpoint")
                return
            if method != "DELETE":
                self._method_not_allowed(["DELETE"])
                return
            revoked = gateway.revoke_grant(grant_id)
            self._send_json(
                200,
                {
                    "revoked": revoked.to_dict(),
                    "policy_version": gateway.policy_version,
                },
            )
            return

        if path == "/audit":
            if method != "GET":
                self._method_not_allowed(["GET"])
                return
            after, limit = self._parse_audit_query(parsed.query)
            self._send_json(200, gateway.tail_audit(after_seq=after, limit=limit))
            return

        self._error(404, "not_found", "unknown admin endpoint")
