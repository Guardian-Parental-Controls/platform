"""Direct stdlib HTTP client for configured upstream registries.

Uses ``http.client`` directly so environment proxy variables are not honoured.
Redirects are disabled by default; when enabled they are capped and must stay
on the configured upstream origin. Upstream credentials are only ever sent to
the configured upstream.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import os
import socket
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

from .config import MirrorConfig, Upstream, validate_upstream_privacy
from .errors import UpstreamError
from .util import validate_digest, validate_repository, validate_tag

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CHUNK = 64 * 1024
_USER_AGENT = "guardian-registry-mirror/0.1"


@dataclass(frozen=True)
class UpstreamManifest:
    body: bytes
    headers: dict[str, str]
    status: int
    final_path: str


class UpstreamClient:
    def __init__(self, config: MirrorConfig):
        self.config = config

    def _auth_headers(self, upstream: Upstream) -> dict[str, str]:
        headers = {"User-Agent": _USER_AGENT}
        if upstream.bearer_token is not None:
            headers["Authorization"] = f"Bearer {upstream.bearer_token}"
        elif upstream.basic_username is not None:
            token = base64.b64encode(
                f"{upstream.basic_username}:{upstream.basic_password}".encode("utf-8")
            ).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        return headers

    def _validate_resolution(self, upstream: Upstream) -> None:
        if self.config.allow_private_upstreams:
            return
        parsed = urlsplit(upstream.url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UpstreamError("upstream_unavailable", "upstream registry name could not be resolved") from exc
        import ipaddress

        for info in infos:
            addr = info[4][0]
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if not ip.is_global:
                raise UpstreamError(
                    "upstream_blocked",
                    "upstream registry resolved to a non-public address",
                )

    def _open(
        self,
        upstream: Upstream,
        path: str,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        parsed = urlsplit(upstream.url)
        host = parsed.hostname or ""
        if ":" in host:
            # http.client expects the raw IPv6 address without brackets.
            host = host.strip("[]")
        port = parsed.port
        timeout = self.config.timeout_seconds
        if parsed.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host,
                port=port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(host, port=port, timeout=timeout)
        req_headers = self._auth_headers(upstream)
        if headers:
            req_headers.update(headers)
        try:
            conn.request("GET", path, headers=req_headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            conn.close()
            raise UpstreamError("upstream_unavailable", "upstream registry request failed") from exc
        return conn, resp

    def _request(
        self,
        upstream: Upstream,
        path: str,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse, str]:
        self._validate_resolution(upstream)
        parsed_base = urlsplit(upstream.url)
        origin = (
            parsed_base.scheme,
            (parsed_base.hostname or "").lower(),
            parsed_base.port or (443 if parsed_base.scheme == "https" else 80),
        )
        current_path = path
        redirects = 0
        while True:
            conn, resp = self._open(upstream, current_path, headers)
            if resp.status in _REDIRECT_STATUSES:
                location = resp.getheader("Location")
                try:
                    resp.read(4096)
                except Exception:
                    pass
                conn.close()
                if self.config.max_redirects <= 0:
                    raise UpstreamError("redirect_blocked", "upstream redirects are not allowed")
                if redirects >= self.config.max_redirects:
                    raise UpstreamError("redirect_blocked", "too many upstream redirects")
                if not location or len(location) > 2048 or any(ord(ch) < 32 for ch in location):
                    raise UpstreamError("redirect_blocked", "upstream redirect location is invalid")
                if location.startswith("//") or "://" in location:
                    target = urlsplit(location)
                    if target.scheme not in {"http", "https"}:
                        raise UpstreamError("redirect_blocked", "upstream redirect scheme is not allowed")
                    try:
                        validate_upstream_privacy(location, self.config.allow_private_upstreams, what="redirect")
                    except Exception as exc:
                        raise UpstreamError("redirect_blocked", "upstream redirect target is not allowed") from exc
                    target_origin = (
                        target.scheme.lower(),
                        (target.hostname or "").lower(),
                        target.port or (443 if target.scheme.lower() == "https" else 80),
                    )
                    if target.username is not None or target.password is not None or target_origin != origin:
                        raise UpstreamError("redirect_blocked", "cross-origin upstream redirect bypass is blocked")
                    if target.query or target.fragment:
                        raise UpstreamError("redirect_blocked", "upstream redirect must not contain a query")
                    next_path = target.path or "/"
                else:
                    if not location.startswith("/"):
                        raise UpstreamError("redirect_blocked", "relative upstream redirect is not allowed")
                    next_path = location
                if not next_path.startswith("/v2/") or ".." in next_path.split("/"):
                    raise UpstreamError("redirect_blocked", "upstream redirect left the registry API")
                current_path = next_path
                redirects += 1
                continue
            return conn, resp, current_path

    def _raise_for_status(self, status: int, *, not_found_code: str, not_found_status: int) -> None:
        if status == 404:
            raise UpstreamError(not_found_code, "upstream registry returned not found", status=not_found_status)
        if status in (401, 403):
            raise UpstreamError("upstream_auth_failed", "upstream registry rejected configured credentials")
        if status == 429 or status >= 500:
            raise UpstreamError("upstream_unavailable", "upstream registry is unavailable")
        if status != 200:
            raise UpstreamError("upstream_error", f"upstream registry returned status {status}")

    def _read_bounded(self, resp: http.client.HTTPResponse, cap: int, too_large_code: str) -> bytes:
        length_header = resp.getheader("Content-Length")
        if length_header is not None:
            try:
                length = int(length_header)
            except ValueError:
                raise UpstreamError("upstream_error", "upstream returned an invalid Content-Length")
            if length < 0 or length > cap:
                raise UpstreamError(too_large_code, "upstream response exceeds the size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = resp.read(_CHUNK)
            except (OSError, http.client.HTTPException, TimeoutError) as exc:
                raise UpstreamError("upstream_unavailable", "failed reading upstream response") from exc
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise UpstreamError(too_large_code, "upstream response exceeds the size limit")
            chunks.append(chunk)
        return b"".join(chunks)

    def _base_path(self, upstream: Upstream) -> str:
        return (urlsplit(upstream.url).path or "").rstrip("/")

    def fetch_manifest(self, repository: str, reference: str) -> UpstreamManifest:
        validate_repository(repository)
        if reference.startswith("sha256:"):
            validate_digest(reference, "manifest reference")
        else:
            validate_tag(reference)
        errors: list[UpstreamError] = []
        accept = ", ".join(
            [
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.list.v2+json",
                "application/vnd.oci.artifact.manifest.v1+json",
            ]
        )
        for upstream in self.config.upstreams:
            try:
                path = f"{self._base_path(upstream)}/v2/{repository}/manifests/{reference}"
                conn, resp, final_path = self._request(upstream, path, {"Accept": accept})
                try:
                    self._raise_for_status(
                        resp.status, not_found_code="manifest_not_found", not_found_status=404
                    )
                    headers = {k.lower(): v for k, v in resp.getheaders()}
                    body = self._read_bounded(resp, self.config.max_manifest_bytes, "manifest_too_large")
                finally:
                    conn.close()
                return UpstreamManifest(body=body, headers=headers, status=resp.status, final_path=final_path)
            except UpstreamError as exc:
                errors.append(exc)
                if exc.code == "manifest_too_large":
                    raise
                if exc.code in {"redirect_blocked", "upstream_auth_failed", "upstream_blocked"}:
                    raise
                continue
        raise errors[-1] if errors else UpstreamError("upstream_unavailable", "no upstream registry available")

    def fetch_referrers(self, repository: str, digest: str) -> bytes | None:
        """Return referrers index bytes, or None when the upstream does not support the API."""

        validate_repository(repository)
        validate_digest(digest, "subject digest")
        errors: list[UpstreamError] = []
        for upstream in self.config.upstreams:
            try:
                path = f"{self._base_path(upstream)}/v2/{repository}/referrers/{digest}"
                conn, resp, _ = self._request(upstream, path, {"Accept": "application/vnd.oci.image.index.v1+json"})
                try:
                    if resp.status in (404, 405, 501):
                        try:
                            resp.read(4096)
                        except Exception:
                            pass
                        return None
                    if resp.status != 200:
                        self._raise_for_status(
                            resp.status, not_found_code="referrers_not_found", not_found_status=404
                        )
                    return self._read_bounded(resp, self.config.max_manifest_bytes, "referrers_too_large")
                finally:
                    conn.close()
            except UpstreamError as exc:
                errors.append(exc)
                if exc.code in {"redirect_blocked", "upstream_auth_failed", "upstream_blocked"}:
                    raise
                continue
        raise errors[-1] if errors else UpstreamError("upstream_unavailable", "no upstream registry available")

    def fetch_blob_to_file(self, repository: str, digest: str, target: Path, *, max_bytes: int) -> int:
        """Stream a blob directly to ``target`` (0600), verifying the digest."""

        validate_repository(repository)
        validate_digest(digest, "blob digest")
        target = Path(target)
        errors: list[UpstreamError] = []
        for upstream in self.config.upstreams:
            try:
                return self._fetch_blob_from(upstream, repository, digest, target, max_bytes)
            except UpstreamError as exc:
                errors.append(exc)
                if exc.code in {
                    "blob_too_large",
                    "digest_mismatch",
                    "redirect_blocked",
                    "upstream_auth_failed",
                    "upstream_blocked",
                }:
                    raise
                continue
        raise errors[-1] if errors else UpstreamError("upstream_unavailable", "no upstream registry available")

    def _fetch_blob_from(
        self,
        upstream: Upstream,
        repository: str,
        digest: str,
        target: Path,
        max_bytes: int,
    ) -> int:
        path = f"{self._base_path(upstream)}/v2/{repository}/blobs/{digest}"
        conn, resp, _ = self._request(upstream, path, {"Accept": "application/octet-stream"})
        try:
            self._raise_for_status(resp.status, not_found_code="blob_not_found", not_found_status=404)
            length_header = resp.getheader("Content-Length")
            declared: int | None = None
            if length_header is not None:
                try:
                    declared = int(length_header)
                except ValueError:
                    raise UpstreamError("upstream_error", "upstream returned an invalid Content-Length")
                if declared < 0 or declared > max_bytes:
                    raise UpstreamError("blob_too_large", "upstream blob exceeds the size limit")
            hasher = hashlib.sha256()
            total = 0
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    while True:
                        try:
                            chunk = resp.read(_CHUNK)
                        except (OSError, http.client.HTTPException, TimeoutError) as exc:
                            raise UpstreamError("upstream_unavailable", "failed reading upstream blob") from exc
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise UpstreamError("blob_too_large", "upstream blob exceeds the size limit")
                        hasher.update(chunk)
                        handle.write(chunk)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                try:
                    os.unlink(target)
                except OSError:
                    pass
                raise
            if declared is not None and total != declared:
                try:
                    os.unlink(target)
                except OSError:
                    pass
                raise UpstreamError("upstream_unavailable", "upstream blob was truncated")
            actual = "sha256:" + hasher.hexdigest()
            if actual != digest:
                try:
                    os.unlink(target)
                except OSError:
                    pass
                raise UpstreamError(
                    "digest_mismatch",
                    "upstream blob digest does not match the requested digest",
                    detail={"expected": digest, "actual": actual},
                )
            return total
        finally:
            conn.close()
