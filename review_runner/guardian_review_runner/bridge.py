"""Narrow control-plane bridge for the Guardian review runner.

This module contains the only client code in the review-runner package that
talks to the Guardian Workspaces supervisor API. It deliberately uses the
standard library only, disables proxies and redirects, accepts plain HTTP only
for loopback development servers, and never logs or returns the bearer token.

It also projects a local ``ReviewRunnerService.analyze`` result into the
bounded advisory analysis payload accepted by
``server/src/workspaces/review.py::attach_review_analysis``. The server stores
metadata and advisory analysis evidence only; the worker must be given a local
source copy of the project being reviewed.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping

from .contextual import DISCLAIMER
from .runner import ANALYZER_VERSION

TOKEN_PREFIX = "gws_sup_"
WORKSPACE_ID_RE = re.compile(r"^ws_[A-Za-z0-9_-]{12,32}$")
MAX_TOKEN_CHARS = 256
MIN_TOKEN_CHARS = len(TOKEN_PREFIX) + 16

DEFAULT_TIMEOUT = 15.0
MAX_RESPONSE_BYTES = 2_000_000

# Server-side bounds enforced by Workspaces review.attach_review_analysis.
MAX_ANALYSIS_BYTES = 32_768
MAX_TEXT_CHARS = 4_000
MAX_LIST_ITEMS = 50
MAX_OBJECT_KEYS = 50
MAX_NESTING_DEPTH = 6
MAX_ANALYZER_VERSION_CHARS = 64
MAX_MANIFEST_DIGEST_CHARS = 128
MAX_ERROR_CHARS = 500
MAX_FIELD_NAME_CHARS = 80
MAX_KEY_CHARS = 120

ALLOWED_STATUSES = frozenset({"completed", "timed_out", "failed"})
ALLOWED_ANALYSIS_KEYS = frozenset(
    {
        "analyzer_version",
        "status",
        "exit_code",
        "timed_out",
        "duration_ms",
        "observations",
        "contextual_notes",
        "teaching_matches",
        "filesystem_diff",
        "metadata",
        "command",
        "disclaimer",
        "source_manifest_digest",
    }
)

_TOKEN_VALUE_RE = re.compile(r"gws_sup_[A-Za-z0-9._~+/=-]+")
_BEARER_VALUE_RE = re.compile(r"(?i)\bbearer\s+\S+")


class ReviewBridgeError(RuntimeError):
    """A validation, configuration, transport or API failure in the bridge."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        transient: bool | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self._explicit_transient = transient

    @property
    def transient(self) -> bool:
        if self._explicit_transient is not None:
            return bool(self._explicit_transient)
        return self.status is None or self.status >= 500 or self.status == 429


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        # Never forward a workspace token to another location.
        return None


def _read_bounded(stream: Any, limit: int) -> bytes:
    """Read at most ``limit + 1`` bytes, tolerating simple fake streams."""
    try:
        value = stream.read(limit + 1)
    except TypeError:
        value = stream.read()
    if isinstance(value, str):
        value = value.encode("utf-8")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise ReviewBridgeError(
        "Review bridge returned an invalid response body.",
        code="invalid_response",
        transient=False,
    )


def _safe_text(value: Any) -> str:
    text = str(value)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = text.encode("utf-8", errors="replace").decode("utf-8")
    return text


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def analysis_payload_bytes(payload: Mapping[str, Any]) -> int:
    return len(canonical_json(payload).encode("utf-8"))


def _is_loopback_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_server_url(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReviewBridgeError(
            "A Guardian server URL is required.",
            code="invalid_server_url",
            transient=False,
        )
    raw = value.strip().rstrip("/")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in raw):
        raise ReviewBridgeError(
            "Server URL must not contain whitespace or control characters.",
            code="invalid_server_url",
            transient=False,
        )
    try:
        parsed = urllib.parse.urlsplit(raw)
        parsed.port  # force validation of an invalid port
    except ValueError as exc:
        raise ReviewBridgeError(
            "Server URL is not a valid URL.",
            code="invalid_server_url",
            transient=False,
        ) from exc
    if (
        parsed.scheme not in {"https", "http"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or not parsed.hostname
    ):
        raise ReviewBridgeError(
            "Server URL must be an http(s) URL without embedded credentials.",
            code="invalid_server_url",
            transient=False,
        )
    if parsed.query or parsed.fragment:
        raise ReviewBridgeError(
            "Server URL must not contain a query or fragment.",
            code="invalid_server_url",
            transient=False,
        )
    if "\\" in parsed.netloc:
        raise ReviewBridgeError(
            "Server URL is not a valid URL.",
            code="invalid_server_url",
            transient=False,
        )
    if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise ReviewBridgeError(
            "Plain http is allowed only for loopback development servers; use https.",
            code="invalid_server_url",
            transient=False,
        )
    return raw


def validate_workspace_id(value: Any) -> str:
    if not isinstance(value, str) or not WORKSPACE_ID_RE.fullmatch(value):
        raise ReviewBridgeError(
            "Workspace id must look like ws_<12-32 id characters>.",
            code="invalid_workspace_id",
            transient=False,
        )
    return value


def validate_token(token: Any, *, require_prefix: bool = False) -> str:
    if not isinstance(token, str) or not token.strip():
        raise ReviewBridgeError(
            "A workspace supervisor token is required.",
            code="invalid_token",
            transient=False,
        )
    value = token.strip()
    if (
        len(value) > MAX_TOKEN_CHARS
        or any(ord(ch) < 33 or ord(ch) > 126 for ch in value)
    ):
        raise ReviewBridgeError(
            "The workspace supervisor token has an unexpected format.",
            code="invalid_token",
            transient=False,
        )
    if require_prefix and (
        not value.startswith(TOKEN_PREFIX) or len(value) < MIN_TOKEN_CHARS
    ):
        raise ReviewBridgeError(
            "The workspace supervisor token has an unexpected format.",
            code="invalid_token",
            transient=False,
        )
    return value


def read_token_file(path: Any) -> str:
    """Read a private mode-0600 workspace token file without following symlinks."""
    token_path = Path(path)
    try:
        info = token_path.lstat()
    except OSError as exc:
        raise ReviewBridgeError(
            "Could not read the workspace token file.",
            code="invalid_token_file",
            transient=False,
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ReviewBridgeError(
            "The workspace token file must be a regular file, not a symlink.",
            code="invalid_token_file",
            transient=False,
        )
    if info.st_mode & 0o077:
        raise ReviewBridgeError(
            "The workspace token file must be private (mode 0600).",
            code="invalid_token_file",
            transient=False,
        )
    if info.st_size > 4096:
        raise ReviewBridgeError(
            "The workspace token file is empty or too large.",
            code="invalid_token_file",
            transient=False,
        )
    try:
        raw = token_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReviewBridgeError(
            "Could not read the workspace token file.",
            code="invalid_token_file",
            transient=False,
        ) from exc
    token = raw.strip()
    if not token or len(token) > MAX_TOKEN_CHARS:
        raise ReviewBridgeError(
            "The workspace token file is empty or too large.",
            code="invalid_token_file",
            transient=False,
        )
    return validate_token(token, require_prefix=True)


def resolve_workspace_token(
    *,
    token: str | None = None,
    token_file: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve a workspace token from explicit values, a 0600 file, or env."""
    environment = os.environ if env is None else env
    if token is not None:
        return validate_token(token, require_prefix=True)
    selected_file = token_file or environment.get("GUARDIAN_WORKSPACE_TOKEN_FILE")
    if selected_file:
        return read_token_file(selected_file)
    env_token = environment.get("GUARDIAN_WORKSPACE_TOKEN")
    if env_token is None or not str(env_token).strip():
        raise ReviewBridgeError(
            "A workspace token is required via --token-file, "
            "GUARDIAN_WORKSPACE_TOKEN_FILE or GUARDIAN_WORKSPACE_TOKEN.",
            code="invalid_token",
            transient=False,
        )
    return validate_token(env_token, require_prefix=True)


def sanitize_error_message(value: Any, *, max_chars: int = MAX_ERROR_CHARS) -> str:
    """Render an untrusted error string as bounded plain text with secrets redacted."""
    text = _safe_text(value)
    text = _BEARER_VALUE_RE.sub("Bearer [redacted]", text)
    text = _TOKEN_VALUE_RE.sub("[redacted-token]", text)
    text = "".join(
        ch if ch == "\t" or ord(ch) >= 32 else " "
        for ch in text
    )
    text = re.sub(r"\s+", " ", text).strip()
    if max_chars <= 0:
        return ""
    if len(text) > max_chars:
        text = text[: max_chars - 1] + "…" if max_chars > 1 else text[:max_chars]
    return text


def _quote_review_ref(review_ref: Any) -> str:
    if isinstance(review_ref, bool):
        raise ReviewBridgeError(
            "review_ref must be a positive id or request id string.",
            code="invalid_review_ref",
            transient=False,
        )
    if isinstance(review_ref, int):
        if review_ref < 1:
            raise ReviewBridgeError(
                "review_ref must be a positive id or request id string.",
                code="invalid_review_ref",
                transient=False,
            )
        ref = str(review_ref)
    elif isinstance(review_ref, str):
        ref = review_ref.strip()
        if (
            not ref
            or len(ref) > 240
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in ref)
        ):
            raise ReviewBridgeError(
                "review_ref must be a non-empty printable string up to 240 characters.",
                code="invalid_review_ref",
                transient=False,
            )
    else:
        raise ReviewBridgeError(
            "review_ref must be a positive id or request id string.",
            code="invalid_review_ref",
            transient=False,
        )
    return urllib.parse.quote(ref, safe="")


class SupervisorReviewClient:
    """Minimal no-proxy, no-redirect client for supervisor review endpoints."""

    def __init__(
        self,
        server_url: str,
        workspace_id: str,
        token: str,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        opener: Any = None,
    ) -> None:
        self.server_url = validate_server_url(server_url)
        self.workspace_id = validate_workspace_id(workspace_id)
        self._token = validate_token(token)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or float(timeout) <= 0
        ):
            raise ReviewBridgeError(
                "timeout must be a positive finite number of seconds.",
                code="invalid_timeout",
                transient=False,
            )
        self.timeout = float(timeout)
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )

    def __repr__(self) -> str:
        return (
            f"SupervisorReviewClient(server_url={self.server_url!r}, "
            f"workspace_id={self.workspace_id!r})"
        )

    def redact(self, text: Any) -> str:
        value = _safe_text(text)
        if self._token:
            value = value.replace(self._token, "[redacted]")
        return value

    def _base_path(self) -> str:
        workspace = urllib.parse.quote(self.workspace_id, safe="")
        return f"/api/workspaces/supervisor/{workspace}/reviews"

    def _parse_json(self, raw: bytes, *, status: int) -> dict[str, Any]:
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ReviewBridgeError(
                "Review bridge returned a non-JSON response.",
                status=status,
                code="invalid_response",
                transient=status >= 500,
            ) from exc
        if not isinstance(parsed, dict):
            raise ReviewBridgeError(
                "Review bridge returned an invalid response.",
                status=status,
                code="invalid_response",
                transient=status >= 500,
            )
        return parsed

    def _request(
        self,
        method: str,
        path: str,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        data = None
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._token}",
        }
        if payload is not None:
            try:
                data = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise ReviewBridgeError(
                    "Analysis payload is not JSON-serializable.",
                    code="invalid_analysis_payload",
                    transient=False,
                ) from exc
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.server_url + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status = int(getattr(response, "status", 0))
                raw = _read_bounded(response, MAX_RESPONSE_BYTES)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            message = f"Review bridge returned HTTP {status}."
            code = None
            try:
                error_raw = _read_bounded(exc, MAX_RESPONSE_BYTES)
                if len(error_raw) <= MAX_RESPONSE_BYTES:
                    parsed_error = json.loads(error_raw.decode("utf-8"))
                    if isinstance(parsed_error, dict):
                        message = parsed_error.get("message") or message
                        code = parsed_error.get("code")
            except (ValueError, OSError, UnicodeDecodeError, ReviewBridgeError):
                pass
            raise ReviewBridgeError(
                sanitize_error_message(self.redact(message), max_chars=500),
                status=status,
                code=code if isinstance(code, str) else None,
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ReviewBridgeError(
                "Review bridge server is not reachable.",
                code="network_error",
                transient=True,
            ) from exc

        if len(raw) > MAX_RESPONSE_BYTES:
            raise ReviewBridgeError(
                "Review bridge response is too large.",
                status=status,
                code="response_too_large",
                transient=False,
            )
        parsed = self._parse_json(raw, status=status)
        if status >= 300 or parsed.get("success") is False:
            message = parsed.get("message") or f"Review bridge returned HTTP {status}."
            code = parsed.get("code")
            raise ReviewBridgeError(
                sanitize_error_message(self.redact(message), max_chars=500),
                status=status,
                code=code if isinstance(code, str) else None,
            )
        return parsed

    def get_review(self, review_ref: str | int) -> dict[str, Any]:
        ref = _quote_review_ref(review_ref)
        parsed = self._request("GET", f"{self._base_path()}/{ref}")
        review = parsed.get("review")
        if not isinstance(review, dict):
            raise ReviewBridgeError(
                "Review bridge returned an invalid review payload.",
                code="invalid_response",
                transient=False,
            )
        return review

    def attach_analysis(
        self,
        review_ref: str | int,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ReviewBridgeError(
                "Analysis payload must be an object.",
                code="invalid_analysis_payload",
                transient=False,
            )
        ref = _quote_review_ref(review_ref)
        parsed = self._request(
            "POST", f"{self._base_path()}/{ref}/analysis", payload
        )
        review = parsed.get("review")
        if not isinstance(review, dict):
            raise ReviewBridgeError(
                "Review bridge returned an invalid review payload.",
                code="invalid_response",
                transient=False,
            )
        return review


class _PayloadBounds:
    """Apply the server's per-value bounds while tracking truncated fields."""

    def __init__(self) -> None:
        self.truncated = False
        self.fields: set[str] = set()

    def mark(self, field: str) -> None:
        self.truncated = True
        self.fields.add(field[:MAX_FIELD_NAME_CHARS])

    def value(self, value: Any, field: str, depth: int = 1) -> Any:
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            if not math.isfinite(value):
                self.mark(field)
                return None
            return value
        if isinstance(value, str):
            text = _safe_text(value)
            if len(text) > MAX_TEXT_CHARS:
                self.mark(field)
                return text[: MAX_TEXT_CHARS - 1] + "…"
            return text
        if isinstance(value, Mapping):
            if depth > MAX_NESTING_DEPTH:
                self.mark(field)
                return "[truncated]"
            items = list(value.items())
            if len(items) > MAX_OBJECT_KEYS:
                self.mark(field)
                items = items[:MAX_OBJECT_KEYS]
            result: dict[str, Any] = {}
            for key, item in items:
                key_text = _safe_text(key)
                if len(key_text) > MAX_KEY_CHARS:
                    self.mark(field)
                    key_text = key_text[: MAX_KEY_CHARS - 1] + "…"
                result[key_text] = self.value(item, field, depth + 1)
            return result
        if isinstance(value, (list, tuple)):
            if depth > MAX_NESTING_DEPTH:
                self.mark(field)
                return "[truncated]"
            items = list(value)
            if len(items) > MAX_LIST_ITEMS:
                self.mark(field)
                items = items[:MAX_LIST_ITEMS]
            return [self.value(item, field, depth + 1) for item in items]
        self.mark(field)
        return self.value(_safe_text(value), field, depth)


def _mark_truncated(payload: dict[str, Any], fields: set[str]) -> None:
    meta = payload.get("metadata")
    if not isinstance(meta, dict):
        meta = {}
        payload["metadata"] = meta
        fields = set(fields)
        fields.add("metadata")
    reserved = {"payload_truncated", "payload_truncated_fields"}
    extras = [(key, value) for key, value in meta.items() if key not in reserved]
    max_extra = MAX_OBJECT_KEYS - len(reserved)
    if len(extras) > max_extra:
        extras = extras[:max_extra]
        fields = set(fields)
        fields.add("metadata")
    new_meta: dict[str, Any] = {str(key): value for key, value in extras}
    new_meta["payload_truncated"] = True
    field_list = sorted(
        {
            _safe_text(field)[:MAX_FIELD_NAME_CHARS]
            for field in fields
            if _safe_text(field)
        }
    )[:MAX_LIST_ITEMS]
    if field_list:
        new_meta["payload_truncated_fields"] = field_list
    meta.clear()
    meta.update(new_meta)


def _truncate_strings(
    payload: dict[str, Any], cap: int, skip_fields: set[str]
) -> set[str]:
    changed: set[str] = set()

    def truncate(text: str) -> str:
        if len(text) <= cap:
            return text
        if cap <= 0:
            return ""
        if cap == 1:
            return "…"
        return text[: cap - 1] + "…"

    def walk(value: Any, top_field: str) -> Any:
        if isinstance(value, str):
            if top_field in skip_fields:
                return value
            if len(value) > cap:
                changed.add(top_field)
                return truncate(value)
            return value
        if isinstance(value, list):
            return [walk(item, top_field) for item in value]
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for key, item in value.items():
                new_key = key
                if (
                    top_field not in skip_fields
                    and isinstance(key, str)
                    and len(key) > max(cap, MAX_KEY_CHARS)
                ):
                    new_key = truncate(key) if len(key) > cap else key
                    changed.add(top_field)
                out[new_key] = walk(item, top_field)
            return out
        return value

    for key, value in list(payload.items()):
        payload[key] = walk(value, key)
    return changed


def _fit_payload_to_size(payload: dict[str, Any]) -> dict[str, Any]:
    if analysis_payload_bytes(payload) <= MAX_ANALYSIS_BYTES:
        return payload

    truncated_fields: set[str] = set()
    meta = payload.get("metadata")
    if isinstance(meta, dict):
        existing = meta.get("payload_truncated_fields")
        if isinstance(existing, list):
            for item in existing:
                if isinstance(item, str) and item:
                    truncated_fields.add(item[:MAX_FIELD_NAME_CHARS])

    def mark(*fields: str) -> None:
        for field in fields:
            if field:
                truncated_fields.add(field[:MAX_FIELD_NAME_CHARS])
        _mark_truncated(payload, truncated_fields)

    mark("payload")

    for field in ("teaching_matches", "contextual_notes", "observations"):
        while field in payload and analysis_payload_bytes(payload) > MAX_ANALYSIS_BYTES:
            value = payload.get(field)
            if not isinstance(value, list) or not value:
                payload.pop(field, None)
                mark(field)
                break
            half = len(value) // 2
            if half <= 0:
                payload.pop(field, None)
            else:
                payload[field] = value[:half]
            mark(field)

    while "filesystem_diff" in payload and analysis_payload_bytes(payload) > MAX_ANALYSIS_BYTES:
        diff = payload.get("filesystem_diff")
        changed = False
        if isinstance(diff, dict):
            for volume in ("workspace", "output"):
                volume_diff = diff.get(volume)
                if isinstance(volume_diff, dict):
                    for action in ("created", "modified", "deleted"):
                        items = volume_diff.get(action)
                        if isinstance(items, list) and items:
                            half = len(items) // 2
                            volume_diff[action] = items[:half] if half > 0 else []
                            changed = True
            errors = diff.get("errors")
            if isinstance(errors, list) and errors:
                half = len(errors) // 2
                diff["errors"] = errors[:half] if half > 0 else []
                changed = True
        mark("filesystem_diff")
        if not changed:
            payload.pop("filesystem_diff", None)
            break

    for cap in (1000, 500, 256, 128, 64):
        if analysis_payload_bytes(payload) <= MAX_ANALYSIS_BYTES:
            break
        changed = _truncate_strings(
            payload,
            cap,
            {"analyzer_version", "status", "source_manifest_digest"},
        )
        if changed:
            mark(*changed)

    if analysis_payload_bytes(payload) > MAX_ANALYSIS_BYTES:
        current_meta = payload.get("metadata")
        if isinstance(current_meta, dict):
            flags = {
                key: value
                for key, value in current_meta.items()
                if key in {"payload_truncated", "payload_truncated_fields"}
            }
            payload["metadata"] = flags
            mark("metadata")

    for field in (
        "teaching_matches",
        "contextual_notes",
        "observations",
        "filesystem_diff",
        "command",
        "disclaimer",
        "duration_ms",
        "exit_code",
        "timed_out",
        "metadata",
    ):
        if analysis_payload_bytes(payload) <= MAX_ANALYSIS_BYTES:
            break
        if field in payload:
            payload.pop(field, None)
            mark(field)

    if analysis_payload_bytes(payload) > MAX_ANALYSIS_BYTES:
        version = payload.get("analyzer_version", ANALYZER_VERSION)
        if not isinstance(version, str) or not version:
            version = ANALYZER_VERSION
        status = payload.get("status", "failed")
        if status not in ALLOWED_STATUSES:
            status = "failed"
        payload = {
            "analyzer_version": version[:MAX_ANALYZER_VERSION_CHARS],
            "status": status,
        }
        mark("payload")
    return payload


def build_analysis_payload(
    result: Mapping[str, Any], *, analyzer_version: str | None = None
) -> dict[str, Any]:
    """Project a runner result into the server's bounded analysis payload shape.

    Stdout/stderr and the full source manifest are intentionally omitted. The
    server accepts only ``source_manifest_digest`` rather than the full
    manifest, plus bounded advisory observations and notes.
    """
    if not isinstance(result, Mapping):
        raise ReviewBridgeError(
            "Review runner result must be an object.",
            code="invalid_runner_result",
            transient=False,
        )
    bounds = _PayloadBounds()
    payload: dict[str, Any] = {}

    version = analyzer_version
    if version is None:
        version = result.get("analyzer_version")
    if not isinstance(version, str) or not version.strip():
        version = ANALYZER_VERSION
    version_text = _safe_text(version.strip())
    if len(version_text) > MAX_ANALYZER_VERSION_CHARS:
        bounds.mark("analyzer_version")
        version_text = version_text[: MAX_ANALYZER_VERSION_CHARS - 1] + "…"
    payload["analyzer_version"] = version_text or ANALYZER_VERSION

    raw_status = result.get("status")
    timed_out = result.get("timed_out")
    if not isinstance(timed_out, bool):
        timed_out = raw_status == "timed_out"
    status = raw_status if raw_status in ALLOWED_STATUSES else (
        "timed_out" if timed_out else "completed"
    )
    if status == "completed" and timed_out:
        status = "timed_out"
    payload["status"] = status
    payload["timed_out"] = bool(timed_out)

    exit_code = result.get("exit_code")
    if exit_code is None:
        payload["exit_code"] = None
    elif isinstance(exit_code, int) and not isinstance(exit_code, bool):
        payload["exit_code"] = exit_code
    elif isinstance(exit_code, float) and math.isfinite(exit_code) and exit_code.is_integer():
        payload["exit_code"] = int(exit_code)

    duration = result.get("duration_ms")
    if (
        isinstance(duration, (int, float))
        and not isinstance(duration, bool)
        and math.isfinite(float(duration))
        and duration >= 0
    ):
        payload["duration_ms"] = duration

    if result.get("command") is not None:
        payload["command"] = bounds.value(result["command"], "command")

    for field in (
        "observations",
        "contextual_notes",
        "teaching_matches",
        "filesystem_diff",
        "metadata",
        "disclaimer",
    ):
        if field not in result or result.get(field) is None:
            continue
        value = result.get(field)
        if field in {"observations", "contextual_notes", "teaching_matches"} and not isinstance(
            value, (list, tuple)
        ):
            bounds.mark(field)
            continue
        if field == "filesystem_diff" and not isinstance(value, Mapping):
            bounds.mark(field)
            continue
        if field == "metadata" and not isinstance(value, Mapping):
            bounds.mark(field)
            continue
        if field == "disclaimer" and not isinstance(value, str):
            value = _safe_text(value)
        payload[field] = bounds.value(value, field, depth=1)

    manifest = result.get("source_manifest")
    digest: Any = None
    if isinstance(manifest, Mapping):
        digest = manifest.get("manifest_sha256")
    if not isinstance(digest, str) or not digest.strip():
        digest = result.get("source_manifest_digest")
    if isinstance(digest, str) and digest.strip():
        digest_text = _safe_text(digest.strip())
        if len(digest_text) > MAX_MANIFEST_DIGEST_CHARS:
            bounds.mark("source_manifest_digest")
            digest_text = digest_text[: MAX_MANIFEST_DIGEST_CHARS - 1] + "…"
        payload["source_manifest_digest"] = digest_text

    if bounds.truncated:
        _mark_truncated(payload, bounds.fields)
    return _fit_payload_to_size(payload)


def build_failed_analysis_payload(
    error: Any,
    *,
    error_type: str = "AnalysisError",
    analyzer_version: str = ANALYZER_VERSION,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a bounded failed analysis payload with a sanitized error message."""
    safe_type = sanitize_error_message(error_type or "AnalysisError", max_chars=80) or "AnalysisError"
    message = sanitize_error_message(error, max_chars=MAX_ERROR_CHARS)
    if not message:
        message = "Dynamic analysis failed before a result was recorded."
    observation_message = sanitize_error_message(
        f"Dynamic analysis failed before a result was recorded ({safe_type}): {message}",
        max_chars=MAX_ERROR_CHARS,
    )
    merged_metadata: dict[str, Any] = {
        "network": "disabled_by_construction",
        "host_execution": False,
        "isolation": "os_level_rootless_container_prototype_not_vm",
        "failure_type": safe_type,
    }
    if isinstance(metadata, Mapping):
        for key, value in metadata.items():
            merged_metadata[str(key)] = value
    merged_metadata["failure_type"] = safe_type
    result = {
        "analyzer_version": analyzer_version,
        "status": "failed",
        "timed_out": False,
        "observations": [
            {
                "id": "obs-0001",
                "kind": "analysis_failure",
                "severity": "error",
                "message": observation_message,
                "evidence": [],
            }
        ],
        "contextual_notes": [],
        "teaching_matches": [],
        "metadata": merged_metadata,
        "disclaimer": DISCLAIMER,
    }
    return build_analysis_payload(result)


# Friendly aliases for callers that use a more explicit conversion name.
result_to_analysis_payload = build_analysis_payload


def __getattr__(name: str) -> Any:
    """Lazily expose ReviewAnalysisWorker for callers importing it from bridge."""
    if name == "ReviewAnalysisWorker":
        from .worker import ReviewAnalysisWorker

        return ReviewAnalysisWorker
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
