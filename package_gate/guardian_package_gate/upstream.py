"""Hardened HTTP client for configured upstream package registries.

Only origins in the operator-configured allowlist are fetched. Redirects are
re-validated against the same allowlist and capped. Public upstreams require
HTTPS and a globally routable resolved address; loopback/private upstreams are
permitted only when ``allow_private_upstreams=True`` is set explicitly for
local fixtures/tests. Upstream requests always use finite timeouts and byte
caps.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import os
import socket
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .config import GateConfig, origin_of
from .errors import UpstreamError
from .util import SUPPORTED_HASH_ALGORITHMS

CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True)
class QuarantineArtifact:
    path: Path
    size: int
    hashes: dict[str, str]


@dataclass(frozen=True)
class MetadataResponse:
    body: bytes
    content_type: str
    final_url: str


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, validate, max_redirects: int):
        super().__init__()
        self._validate = validate
        self.max_redirections = max_redirects
        self.max_repeats = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._validate(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class UpstreamClient:
    def __init__(self, config: GateConfig):
        self.config = config
        self._opener = urllib.request.build_opener(
            _SafeRedirectHandler(self.validate_url, config.max_redirects)
        )

    def validate_url(self, url: str) -> str:
        """Validate syntax, configured origin and address safety."""

        if not isinstance(url, str) or not url or len(url) > 4096:
            raise UpstreamError("invalid upstream URL", code="blocked_upstream")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url) or "\\" in url:
            raise UpstreamError("upstream URL contains control characters", code="blocked_upstream")
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise UpstreamError("unsupported upstream URL scheme", code="blocked_upstream")
        if parsed.username is not None or parsed.password is not None:
            raise UpstreamError("upstream URL credentials are not allowed", code="blocked_upstream")
        if not parsed.hostname:
            raise UpstreamError("upstream URL hostname is required", code="blocked_upstream")
        try:
            origin = origin_of(url)
        except Exception as exc:
            raise UpstreamError("invalid upstream URL", code="blocked_upstream") from exc
        if origin not in self.config.allowed_origins:
            raise UpstreamError("upstream origin is not configured", code="blocked_upstream")
        if not self.config.allow_private_upstreams:
            if parsed.scheme.lower() != "https":
                raise UpstreamError("public upstreams must use https", code="blocked_upstream")
            self._ensure_public_address(parsed.hostname, parsed.port)
        return url

    @staticmethod
    def _ensure_public_address(hostname: str, port: int | None) -> None:
        try:
            literal = ipaddress.ip_address(hostname)
            candidates = [literal]
        except ValueError:
            try:
                infos = socket.getaddrinfo(hostname, port or 443, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise UpstreamError("upstream hostname could not be resolved", code="upstream_dns_error") from exc
            candidates = []
            for info in infos:
                try:
                    candidates.append(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
                except ValueError:
                    continue
        if not candidates:
            raise UpstreamError("upstream hostname resolved to no addresses", code="blocked_upstream")
        for address in candidates:
            if not address.is_global:
                raise UpstreamError(
                    "upstream resolves to a private or non-routable address",
                    code="blocked_upstream",
                )

    @staticmethod
    def _strip_fragment(url: str) -> str:
        parsed = urlsplit(url)
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))

    def _request(self, url: str) -> urllib.response.addinfourl:
        self.validate_url(url)
        request = urllib.request.Request(
            self._strip_fragment(url),
            headers={
                "User-Agent": "GuardianPackageGate/0.1",
                "Accept-Encoding": "identity",
            },
            method="GET",
        )
        try:
            response = self._opener.open(request, timeout=self.config.timeout_seconds)
        except UpstreamError:
            raise
        except urllib.error.HTTPError as exc:
            raise UpstreamError(
                f"upstream returned HTTP {exc.code}",
                status_code=exc.code,
                code="upstream_http_error",
            ) from exc
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
            raise UpstreamError("upstream is unavailable or timed out", code="upstream_unavailable") from exc
        final_url = getattr(response, "geturl", lambda: url)()
        try:
            self.validate_url(final_url)
        except UpstreamError:
            response.close()
            raise
        return response

    @staticmethod
    def _content_length(response) -> int | None:
        header = response.headers.get("Content-Length") if response.headers else None
        if header is None:
            return None
        try:
            value = int(header.strip())
        except ValueError:
            return None
        return value if value >= 0 else None

    def fetch_metadata(self, url: str) -> MetadataResponse:
        response = self._request(url)
        try:
            declared = self._content_length(response)
            limit = self.config.max_metadata_bytes
            if declared is not None and declared > limit:
                raise UpstreamError("upstream metadata exceeds the size limit", code="upstream_too_large")
            chunks = []
            total = 0
            while True:
                chunk = response.read(CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise UpstreamError("upstream metadata exceeds the size limit", code="upstream_too_large")
                chunks.append(chunk)
            content_type = response.headers.get("Content-Type", "") if response.headers else ""
            return MetadataResponse(
                body=b"".join(chunks),
                content_type=content_type,
                final_url=getattr(response, "geturl", lambda: url)(),
            )
        except UpstreamError:
            raise
        except (socket.timeout, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise UpstreamError("upstream metadata download failed", code="upstream_unavailable") from exc
        finally:
            response.close()

    def fetch_artifact(
        self,
        url: str,
        quarantine_dir: Path,
        *,
        algorithms: set[str] | None = None,
    ) -> QuarantineArtifact:
        """Stream an artifact into quarantine, computing digests as it arrives."""

        wanted = {"sha256"} | set(algorithms or ())
        wanted = {name for name in wanted if name in SUPPORTED_HASH_ALGORITHMS}
        quarantine_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        response = self._request(url)
        fd, raw_path = tempfile.mkstemp(prefix="q-", suffix=".part", dir=str(quarantine_dir))
        path = Path(raw_path)
        os.fchmod(fd, 0o600)
        hashers = {name: hashlib.new(name) for name in sorted(wanted)}
        size = 0
        try:
            with os.fdopen(fd, "wb") as handle:
                declared = self._content_length(response)
                limit = self.config.max_artifact_bytes
                if declared is not None and declared > limit:
                    raise UpstreamError("upstream artifact exceeds the size limit", code="artifact_too_large")
                while True:
                    chunk = response.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > limit:
                        raise UpstreamError("upstream artifact exceeds the size limit", code="artifact_too_large")
                    for hasher in hashers.values():
                        hasher.update(chunk)
                    handle.write(chunk)
            hashes = {name: hasher.hexdigest() for name, hasher in hashers.items()}
            return QuarantineArtifact(path=path, size=size, hashes=hashes)
        except UpstreamError:
            path.unlink(missing_ok=True)
            raise
        except (socket.timeout, TimeoutError, OSError, http.client.HTTPException) as exc:
            path.unlink(missing_ok=True)
            raise UpstreamError("upstream artifact download failed", code="upstream_unavailable") from exc
        finally:
            response.close()
