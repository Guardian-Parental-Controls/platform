"""HTTP adapter for the pull-through OCI registry mirror."""

from __future__ import annotations

import hmac
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs

from .errors import AuthError, MirrorError, ValidationError
from .mirror import RegistryMirror
from .util import strict_json_loads, validate_safe_request_path

VERSION = "0.1.0"
MAX_ADMIN_BODY = 256 * 1024
_LOOPBACK_REMOTES = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})


class MirrorHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address: tuple[str, int], mirror: RegistryMirror):
        self.mirror = mirror
        self.address_family = socket.AF_INET6 if ":" in server_address[0] else socket.AF_INET
        super().__init__(server_address, MirrorHandler)


class MirrorHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"guardian-registry-mirror/{VERSION}"
    sys_version = ""

    @property
    def mirror(self) -> RegistryMirror:
        return self.server.mirror  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    # ------------------------------------------------------------- helpers
    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str = "application/json",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Docker-Distribution-API-Version", "registry/2.0")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(
        self, status: int, payload: Any, *, headers: dict[str, str] | None = None
    ) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, headers=headers)

    def _oci_code(self, exc: MirrorError) -> str:
        mapping = {
            "manifest_not_found": "MANIFEST_UNKNOWN",
            "blob_not_found": "BLOB_UNKNOWN",
            "repo_denied": "DENIED",
            "redirect_blocked": "DENIED",
            "path_invalid": "NAME_INVALID",
            "name_invalid": "NAME_INVALID",
            "tag_invalid": "TAG_INVALID",
            "reference_invalid": "TAG_INVALID",
            "digest_invalid": "DIGEST_INVALID",
            "manifest_invalid": "MANIFEST_INVALID",
            "manifest_media_type_invalid": "MANIFEST_INVALID",
            "unsupported": "UNSUPPORTED",
            "unauthorized": "UNAUTHORIZED",
            "auth_failed": "UNAUTHORIZED",
        }
        lowered = exc.code.lower()
        return mapping.get(lowered, exc.code.upper())

    def _send_error(
        self,
        exc: MirrorError,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        error: dict[str, Any] = {"code": self._oci_code(exc), "message": exc.message}
        if exc.detail is not None:
            error["detail"] = exc.detail
        self._send_json(exc.status, {"errors": [error]}, headers=headers)

    def _read_json_body(self, max_bytes: int = MAX_ADMIN_BODY) -> Any:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise ValidationError("BODY_INVALID", "Content-Length is required for this request")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValidationError("BODY_INVALID", "Content-Length is invalid") from exc
        if length < 0:
            raise ValidationError("BODY_INVALID", "Content-Length is invalid")
        if length > max_bytes:
            raise ValidationError("REQUEST_TOO_LARGE", "request body exceeds limit", status=413)
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValidationError("BODY_INVALID", "request body was truncated")
        if not data:
            raise ValidationError("BODY_INVALID", "request body is empty")
        return strict_json_loads(data, max_bytes=max_bytes, max_depth=16, what="request body")

    def _remote_is_loopback(self) -> bool:
        return self.client_address[0] in _LOOPBACK_REMOTES

    # --------------------------------------------------------------- auth
    def _require_workspace(self) -> str | None:
        try:
            return self.mirror.authenticate(self.headers.get("Authorization"))
        except AuthError as exc:
            self.mirror.audit_blocked(
                workspace=None,
                repository=None,
                reference=None,
                digest=None,
                reason="auth_failed",
                data={"detail": exc.message},
            )
            self._send_error(
                exc, headers={"WWW-Authenticate": 'Bearer realm="guardian-registry-mirror"'}
            )
            return None

    def _require_admin(self) -> bool:
        if not self._remote_is_loopback():
            self.mirror.audit_blocked(
                workspace="admin",
                repository=None,
                reference=None,
                digest=None,
                reason="admin_loopback_required",
            )
            self._send_json(403, {"error": "admin endpoints require a loopback connection"})
            return False
        expected = self.mirror.config.admin_token
        if expected is None:
            self._send_json(403, {"error": "admin API is disabled"})
            return False
        token = self.headers.get("X-Admin-Token")
        if token is None:
            authorization = self.headers.get("Authorization") or ""
            if authorization.lower().startswith("bearer "):
                token = authorization[7:].strip()
        if not token or not hmac.compare_digest(token, expected):
            self.mirror.audit_blocked(
                workspace="admin",
                repository=None,
                reference=None,
                digest=None,
                reason="admin_auth_failed",
            )
            self._send_json(
                401,
                {"error": "admin authentication required"},
                headers={"WWW-Authenticate": 'Bearer realm="guardian-registry-mirror-admin"'},
            )
            return False
        return True

    # ------------------------------------------------------------ dispatch
    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._method_not_allowed()

    def _method_not_allowed(self) -> None:
        exc = MirrorError("unsupported", "method is not supported by this pull-through mirror", status=405)
        self._send_error(exc, headers={"Allow": "GET, HEAD"})

    def _dispatch(self, method: str) -> None:
        raw = self.path
        if not isinstance(raw, str):
            self._send_json(400, {"error": "invalid request target"})
            return
        path, sep, query = raw.partition("?")
        if path == "/healthz":
            self._handle_healthz(method, query, sep)
            return
        if path.startswith("/admin/"):
            self._handle_admin(method, path, query, sep)
            return
        if path == "/v2" or path == "/v2/" or path.startswith("/v2/"):
            self._handle_registry(method, path, query, sep)
            return
        self._send_error(MirrorError("not_found", "not found", status=404))

    # ------------------------------------------------------------ registry
    def _handle_registry(self, method: str, path: str, query: str, sep: str) -> None:
        workspace = self._require_workspace()
        if workspace is None:
            return
        if sep or query:
            self._audit_and_error(
                workspace=workspace,
                repository=None,
                reference=None,
                digest=None,
                exc=ValidationError("PATH_INVALID", "registry requests must not include a query string"),
            )
            return
        if method not in {"GET", "HEAD"}:
            self._send_error(MirrorError("unsupported", "only GET and HEAD are supported", status=405), headers={"Allow": "GET, HEAD"})
            return
        try:
            validate_safe_request_path(path)
        except ValidationError as exc:
            self._audit_and_error(
                workspace=workspace, repository=None, reference=None, digest=None, exc=exc
            )
            return
        if path in {"/v2", "/v2/"}:
            self._send_json(200, {})
            return
        rest = path[len("/v2/"):]
        parts = rest.split("/")
        if len(parts) < 3 or parts[-2] not in {"manifests", "blobs"}:
            self._audit_and_error(
                workspace=workspace,
                repository=None,
                reference=None,
                digest=None,
                exc=MirrorError("unsupported", "unsupported registry route", status=404),
            )
            return
        marker = parts[-2]
        reference = parts[-1]
        repository = "/".join(parts[:-2])
        digest = reference if marker == "blobs" else (reference if reference.startswith("sha256:") else None)
        try:
            if marker == "manifests":
                result = self.mirror.get_manifest(repository, reference, workspace)
                headers = {
                    "Docker-Content-Digest": result.digest,
                    "ETag": f'"{result.digest}"',
                }
                self._send_bytes(200, result.body, content_type=result.media_type, headers=headers)
            else:
                result = self.mirror.get_blob(repository, reference, workspace)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(result.size))
                    self.send_header("Docker-Content-Digest", result.digest)
                    self.send_header("ETag", f'"{result.digest}"')
                    self.send_header("Docker-Distribution-API-Version", "registry/2.0")
                    self.end_headers()
                    if method != "HEAD":
                        while True:
                            chunk = result.file.read(64 * 1024)
                            if not chunk:
                                break
                            try:
                                self.wfile.write(chunk)
                            except (BrokenPipeError, ConnectionResetError):
                                break
                finally:
                    result.file.close()
        except MirrorError as exc:
            self._audit_and_error(
                workspace=workspace,
                repository=repository if _valid_repo_for_audit(repository) else None,
                reference=reference,
                digest=digest,
                exc=exc,
                data={"repository": repository} if not _valid_repo_for_audit(repository) else None,
            )

    def _audit_and_error(
        self,
        *,
        workspace: str | None,
        repository: str | None,
        reference: str | None,
        digest: str | None,
        exc: MirrorError,
        data: dict[str, Any] | None = None,
    ) -> None:
        payload = dict(data or {})
        if exc.detail is not None:
            payload["detail"] = exc.detail
        try:
            self.mirror.audit_blocked(
                workspace=workspace,
                repository=repository,
                reference=reference,
                digest=digest,
                reason=exc.code.lower(),
                data=payload,
            )
        except Exception:
            pass
        self._send_error(exc)

    # -------------------------------------------------------------- health
    def _handle_healthz(self, method: str, query: str, sep: str) -> None:
        if not self._remote_is_loopback():
            self._send_json(403, {"error": "healthz is loopback only"})
            return
        if method != "GET":
            self._send_json(405, {"error": "method not allowed"})
            return
        if sep:
            self._send_json(400, {"error": "healthz does not accept query parameters"})
            return
        stats = self.mirror.stats()
        self._send_json(
            200,
            {
                "status": "ok",
                "service": "guardian-registry-mirror",
                "version": VERSION,
                "provenance_required": stats["provenance_required"],
                "cache": {
                    "blob_count": stats["blob_count"],
                    "manifest_count": stats["manifest_count"],
                },
                "events": stats["events"],
            },
        )

    # --------------------------------------------------------------- admin
    def _handle_admin(self, method: str, path: str, query: str, sep: str) -> None:
        if not self._remote_is_loopback():
            self.mirror.audit_blocked(
                workspace="admin",
                repository=None,
                reference=None,
                digest=None,
                reason="admin_loopback_required",
            )
            self._send_json(403, {"error": "admin endpoints require a loopback connection"})
            return
        try:
            validate_safe_request_path(path)
        except ValidationError as exc:
            self._send_json(exc.status, {"error": exc.message})
            return
        if not self._require_admin():
            return
        try:
            if path == "/admin/v1/stats":
                self._require_no_query(sep)
                if method != "GET":
                    raise MirrorError("unsupported", "method not allowed", status=405)
                self._send_json(200, self.mirror.stats())
                return
            if path == "/admin/v1/cache":
                self._require_no_query(sep)
                if method != "GET":
                    raise MirrorError("unsupported", "method not allowed", status=405)
                self._send_json(200, self.mirror.cache_listing())
                return
            if path == "/admin/v1/events":
                if method != "GET":
                    raise MirrorError("unsupported", "method not allowed", status=405)
                after, limit = self._parse_events_query(query if sep else "")
                events = self.mirror.list_events(after=after, limit=limit)
                next_after = events[-1]["id"] if events else after
                self._send_json(
                    200,
                    {"events": events, "after": after, "limit": limit, "next_after": next_after},
                )
                return
            if path == "/admin/v1/policy":
                self._require_no_query(sep)
                if method == "GET":
                    self._send_json(200, self.mirror.policy())
                    return
                if method == "POST":
                    body = self._read_json_body()
                    if not isinstance(body, dict) or not body:
                        raise ValidationError("POLICY_INVALID", "policy update must be a non-empty JSON object")
                    unknown = set(body) - {"provenance_required", "allowed_repositories"}
                    if unknown:
                        raise ValidationError("POLICY_INVALID", f"unknown policy fields: {sorted(unknown)}")
                    policy = self.mirror.update_policy(
                        provenance_required=body.get("provenance_required"),
                        allowed_repositories=body.get("allowed_repositories"),
                    )
                    self._send_json(200, policy)
                    return
                raise MirrorError("unsupported", "method not allowed", status=405)
            if path == "/admin/v1/provenance":
                self._require_no_query(sep)
                if method != "POST":
                    raise MirrorError("unsupported", "method not allowed", status=405)
                body = self._read_json_body()
                if isinstance(body, dict) and "provenance" in body:
                    unknown = set(body) - {"provenance", "repository"}
                    if unknown:
                        raise ValidationError("PROVENANCE_INVALID", "unknown fields in provenance attach body")
                    document = body["provenance"]
                    repository = body.get("repository")
                    if repository is not None and not isinstance(repository, str):
                        raise ValidationError("PROVENANCE_INVALID", "repository must be a string")
                else:
                    document = body
                    repository = None
                result = self.mirror.attach_provenance(document, repository=repository)
                self._send_json(201, result)
                return
            if path == "/admin/v1/repositories":
                self._require_no_query(sep)
                if method == "GET":
                    self._send_json(200, {"allowed_repositories": self.mirror.policy()["allowed_repositories"]})
                    return
                if method == "POST":
                    body = self._read_json_body()
                    if not isinstance(body, dict) or set(body) != {"allowed_repositories"}:
                        raise ValidationError(
                            "POLICY_INVALID", "body must contain only allowed_repositories"
                        )
                    policy = self.mirror.update_policy(allowed_repositories=body["allowed_repositories"])
                    self._send_json(200, {"allowed_repositories": policy["allowed_repositories"]})
                    return
                raise MirrorError("unsupported", "method not allowed", status=405)
            self._send_json(404, {"error": "unknown admin endpoint"})
        except MirrorError as exc:
            self._send_json(exc.status, {"error": exc.message, "code": exc.code})

    def _require_no_query(self, sep: str) -> None:
        if sep:
            raise ValidationError("QUERY_INVALID", "this endpoint does not accept query parameters")

    def _parse_events_query(self, query: str) -> tuple[int, int]:
        if not query:
            return 0, 100
        try:
            parsed = parse_qs(query, keep_blank_values=True, strict_parsing=True)
        except ValueError as exc:
            raise ValidationError("QUERY_INVALID", "invalid query string") from exc
        if set(parsed) - {"after", "limit"}:
            raise ValidationError("QUERY_INVALID", "unknown query parameters")
        after = 0
        limit = 100
        if "after" in parsed:
            raw = parsed["after"]
            if len(raw) != 1:
                raise ValidationError("QUERY_INVALID", "after must be a single integer")
            try:
                after = int(raw[0])
            except ValueError as exc:
                raise ValidationError("QUERY_INVALID", "after must be an integer") from exc
            if after < 0:
                raise ValidationError("QUERY_INVALID", "after must be non-negative")
        if "limit" in parsed:
            raw = parsed["limit"]
            if len(raw) != 1:
                raise ValidationError("QUERY_INVALID", "limit must be a single integer")
            try:
                limit = int(raw[0])
            except ValueError as exc:
                raise ValidationError("QUERY_INVALID", "limit must be an integer") from exc
            if not (1 <= limit <= 1000):
                raise ValidationError("QUERY_INVALID", "limit must be between 1 and 1000")
        return after, limit


def _valid_repo_for_audit(repository: str) -> bool:
    try:
        from .util import validate_repository

        validate_repository(repository)
        return True
    except Exception:
        return False


class MirrorService:
    """Run the mirror HTTP server on a background daemon thread."""

    def __init__(self, mirror: RegistryMirror):
        self.mirror = mirror
        self.httpd = MirrorHTTPServer((mirror.config.host, mirror.config.port), mirror)
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[0], self.httpd.server_address[1]
        if host == "0.0.0.0":
            host = "127.0.0.1"
        display = f"[{host}]" if ":" in host else host
        return f"http://{display}:{port}"

    def start(self) -> "MirrorService":
        self._thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="guardian-registry-mirror",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
