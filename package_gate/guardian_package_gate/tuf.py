"""Small, self-contained TUF (The Update Framework) metadata verifier.

This is a real verifier for Ed25519-signed TUF repositories using only the
Python standard library plus ``cryptography``. It is deliberately scoped:

* root, timestamp, snapshot and targets metadata (no delegated targets and no
  custom roles);
* Ed25519 keys only, TUF-style keyids computed as SHA-256 of the canonical key
  object;
* canonical JSON signing payload (sorted keys, compact separators, UTF-8);
* threshold signatures per role, expiry checks, version rollups between
  timestamp -> snapshot -> targets, target hash/length checks, safe target
  paths and root rotation (new root signed by both old and new root roles);
* optional persistent rollback state (``state_path``) and optional HTTP
  fetching through an allowlisted base URL with no redirects and bounded reads.

It is not a claim of a live Guardian feed. ``TufFeedProvider`` only parses the
same signed JSON schema as the local fixture feed into a ``FeedSnapshot``.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import socket
import stat
import tempfile
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .errors import FeedUnavailable, GateError
from .models import FeedSnapshot
from .util import canonical_json, isoformat_z, sha256_hex, utc_now

SPEC_VERSION = "1.0.31"
DEFAULT_MAX_METADATA_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_TARGET_BYTES = 64 * 1024 * 1024
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+~-]*$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_SIG_RE = re.compile(r"^[0-9a-fA-F]{128}$")
_MAX_SIGNATURES = 64
_MAX_KEYS = 1024
_MAX_ROTATIONS = 32


class TufError(GateError):
    def __init__(self, message: str, *, code: str = "tuf_error"):
        super().__init__(message, code=code)


class TufNotFound(TufError):
    def __init__(self, message: str = "TUF metadata or target was not found"):
        super().__init__(message, code="tuf_not_found")


class TufVerificationError(TufError):
    def __init__(self, message: str):
        super().__init__(message, code="tuf_verification_failed")


def _safe_segments(value: str, *, label: str = "path", max_len: int = 512) -> tuple[str, ...]:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise TufVerificationError(f"invalid {label}")
    if value.startswith("/") or "\\" in value or "\x00" in value:
        raise TufVerificationError(f"invalid {label}")
    segments = value.split("/")
    for segment in segments:
        if (
            segment in {"", ".", ".."}
            or not _PATH_SEGMENT_RE.match(segment)
        ):
            raise TufVerificationError(f"invalid {label}")
    return tuple(segments)


def _parse_expiry(value: Any) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise TufVerificationError("metadata expiry is missing or invalid")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise TufVerificationError("metadata expiry is not a valid timestamp") from exc
    if parsed.tzinfo is None:
        raise TufVerificationError("metadata expiry must include a timezone")
    return parsed.astimezone(timezone.utc)


def _check_expiry(signed: dict, now: datetime, role: str) -> None:
    expiry = _parse_expiry(signed.get("expires"))
    if expiry <= now:
        raise TufVerificationError(f"{role} metadata is expired")


def _require_version(signed: dict, role: str) -> int:
    version = signed.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise TufVerificationError(f"{role} metadata has an invalid version")
    return version


def _parse_envelope(raw: bytes, expected_type: str) -> tuple[dict, list[dict]]:
    if not isinstance(raw, (bytes, bytearray)):
        raise TufVerificationError("TUF metadata is not bytes")
    try:
        document = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise TufVerificationError("TUF metadata is not valid JSON") from exc
    if not isinstance(document, dict):
        raise TufVerificationError("TUF metadata must be an object")
    if set(document) - {"signatures", "signed"}:
        raise TufVerificationError("TUF metadata has unexpected fields")
    signed = document.get("signed")
    signatures = document.get("signatures")
    if not isinstance(signed, dict) or not isinstance(signatures, list):
        raise TufVerificationError("TUF metadata envelope is malformed")
    if len(signatures) > _MAX_SIGNATURES:
        raise TufVerificationError("TUF metadata has too many signatures")
    if signed.get("_type") != expected_type:
        raise TufVerificationError("TUF metadata type mismatch")
    parsed_signatures = []
    for item in signatures:
        if not isinstance(item, dict):
            raise TufVerificationError("TUF signature entry is malformed")
        keyid = item.get("keyid")
        sig = item.get("sig")
        if not isinstance(keyid, str) or not keyid or len(keyid) > 200:
            raise TufVerificationError("TUF signature keyid is invalid")
        if not isinstance(sig, str) or not _SIG_RE.match(sig):
            raise TufVerificationError("TUF signature value is invalid")
        parsed_signatures.append({"keyid": keyid, "sig": sig})
    return signed, parsed_signatures


def _keyid_for_key_metadata(key_meta: dict) -> str:
    return sha256_hex(canonical_json(key_meta))


def _parse_public_key(key_meta: Any) -> Ed25519PublicKey:
    if not isinstance(key_meta, dict):
        raise TufVerificationError("TUF key metadata is malformed")
    if key_meta.get("keytype") != "ed25519" or key_meta.get("scheme") != "ed25519":
        raise TufVerificationError("only Ed25519 TUF keys are supported")
    keyval = key_meta.get("keyval")
    if not isinstance(keyval, dict):
        raise TufVerificationError("TUF key value is malformed")
    public = keyval.get("public")
    if not isinstance(public, str) or len(public) != 64 or not _HEX_RE.match(public):
        raise TufVerificationError("TUF Ed25519 public key is invalid")
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
    except ValueError as exc:
        raise TufVerificationError("TUF Ed25519 public key is invalid") from exc


def _role_keys(signed: dict, role: str) -> tuple[set[str], int]:
    roles = signed.get("roles")
    if not isinstance(roles, dict):
        raise TufVerificationError("root metadata roles are missing")
    definition = roles.get(role)
    if not isinstance(definition, dict):
        raise TufVerificationError(f"root metadata has no {role} role")
    keyids = definition.get("keyids")
    threshold = definition.get("threshold")
    if not isinstance(keyids, list) or not keyids or len(keyids) > _MAX_KEYS:
        raise TufVerificationError(f"{role} role has invalid keyids")
    if not all(isinstance(item, str) and item for item in keyids):
        raise TufVerificationError(f"{role} role has invalid keyids")
    unique = set(keyids)
    if (
        isinstance(threshold, bool)
        or not isinstance(threshold, int)
        or threshold < 1
        or threshold > len(unique)
    ):
        raise TufVerificationError(f"{role} role has an invalid threshold")
    keys = signed.get("keys")
    if not isinstance(keys, dict) or len(keys) > _MAX_KEYS:
        raise TufVerificationError("root metadata keys are missing")
    for keyid in unique:
        if keyid not in keys:
            raise TufVerificationError(f"{role} role references an unknown key")
    return unique, threshold


def _validate_root(signed: dict) -> None:
    _require_version(signed, "root")
    _parse_expiry(signed.get("expires"))
    if "consistent_snapshot" in signed and not isinstance(signed["consistent_snapshot"], bool):
        raise TufVerificationError("root consistent_snapshot must be true or false")
    keys = signed.get("keys")
    if not isinstance(keys, dict) or not keys or len(keys) > _MAX_KEYS:
        raise TufVerificationError("root metadata keys are missing")
    for keyid, key_meta in keys.items():
        if not isinstance(keyid, str) or not keyid or len(keyid) > 200:
            raise TufVerificationError("root metadata keyid is invalid")
        _parse_public_key(key_meta)
        if _keyid_for_key_metadata(key_meta) != keyid:
            raise TufVerificationError("root metadata keyid does not match key content")
    roles = signed.get("roles")
    if not isinstance(roles, dict):
        raise TufVerificationError("root metadata roles are missing")
    for role in ("root", "timestamp", "snapshot", "targets"):
        _role_keys(signed, role)


def _verify_role_signatures(
    signed: dict,
    signatures: list[dict],
    role: str,
    trusted_root: dict,
) -> None:
    keyids, threshold = _role_keys(trusted_root, role)
    keys = trusted_root.get("keys")
    if not isinstance(keys, dict):
        raise TufVerificationError("trusted root keys are missing")
    payload = canonical_json(signed).encode("utf-8")
    valid: set[str] = set()
    for signature in signatures:
        keyid = signature["keyid"]
        if keyid not in keyids or keyid in valid:
            continue
        key_meta = keys.get(keyid)
        if key_meta is None:
            continue
        try:
            public_key = _parse_public_key(key_meta)
            raw_signature = bytes.fromhex(signature["sig"])
        except (TufVerificationError, ValueError):
            continue
        if len(raw_signature) != 64:
            continue
        try:
            public_key.verify(raw_signature, payload)
        except InvalidSignature:
            continue
        valid.add(keyid)
    if len(valid) < threshold:
        raise TufVerificationError(f"{role} metadata signature threshold was not met")


@dataclass(frozen=True)
class TufSigningKey:
    """An Ed25519 key used to sign generated TUF metadata fixtures."""

    private_key: Ed25519PrivateKey
    public_hex: str
    keyid: str

    @classmethod
    def generate(cls) -> "TufSigningKey":
        private = Ed25519PrivateKey.generate()
        public_hex = private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        ).hex()
        meta = {
            "keytype": "ed25519",
            "scheme": "ed25519",
            "keyval": {"public": public_hex},
        }
        return cls(
            private_key=private,
            public_hex=public_hex,
            keyid=sha256_hex(canonical_json(meta)),
        )

    def key_metadata(self) -> dict:
        return {
            "keytype": "ed25519",
            "scheme": "ed25519",
            "keyval": {"public": self.public_hex},
        }

    def sign(self, data: bytes) -> str:
        return self.private_key.sign(data).hex()


generate_ed25519_key = TufSigningKey.generate


class LocalTufFetcher:
    """Read metadata/targets from a local repository directory safely."""

    def __init__(self, directory: str | os.PathLike):
        try:
            path = Path(directory)
        except TypeError as exc:
            raise TufError("TUF directory must be a path") from exc
        if not path.is_dir():
            raise TufError("TUF repository directory does not exist")
        self.directory = path
        self.root = path.resolve(strict=True)

    def fetch(self, relative_path: str, *, max_bytes: int) -> bytes:
        segments = _safe_segments(relative_path, label="TUF path")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise TufError("invalid TUF read limit")
        current = self.root
        for segment in segments:
            current = current / segment
            if current.is_symlink():
                raise TufVerificationError("symlinks are not allowed in TUF repositories")
        try:
            resolved = current.resolve(strict=True)
        except (FileNotFoundError, OSError) as exc:
            raise TufNotFound() from exc
        if resolved != current:
            raise TufVerificationError("symlinks are not allowed in TUF repositories")
        if not str(resolved).startswith(str(self.root) + os.sep) and resolved != self.root:
            raise TufVerificationError("TUF path escaped the repository directory")
        try:
            info = resolved.stat()
        except OSError as exc:
            raise TufNotFound() from exc
        if not stat.S_ISREG(info.st_mode):
            raise TufVerificationError("TUF entry is not a regular file")
        if info.st_size > max_bytes:
            raise TufVerificationError("TUF file exceeds the size limit")
        try:
            with open(resolved, "rb") as handle:
                data = handle.read(max_bytes + 1)
        except OSError as exc:
            raise TufError("TUF repository file could not be read") from exc
        if len(data) > max_bytes:
            raise TufVerificationError("TUF file exceeds the size limit")
        return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpTufFetcher:
    """Fetch TUF files over HTTP(S) from an allowlisted base repository URL.

    Redirects are never followed, reads are bounded, requests have a finite
    timeout and every URL is checked against the configured origin allowlist.
    """

    def __init__(
        self,
        base_url: str,
        *,
        allowed_origins=None,
        timeout: float = 15.0,
        max_bytes: int = DEFAULT_MAX_METADATA_BYTES,
        allow_private: bool = False,
    ):
        from .config import origin_of

        if not isinstance(base_url, str) or not base_url or len(base_url) > 2048:
            raise TufError("invalid TUF base URL")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in base_url) or "\\" in base_url:
            raise TufError("invalid TUF base URL")
        parsed = urlsplit(base_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise TufError("TUF base URL must be http or https")
        if parsed.username is not None or parsed.password is not None:
            raise TufError("TUF base URL credentials are not allowed")
        if parsed.query or parsed.fragment:
            raise TufError("TUF base URL must not have a query or fragment")
        try:
            origin = origin_of(base_url)
        except Exception as exc:
            raise TufError("invalid TUF base URL") from exc
        if not isinstance(allow_private, bool):
            raise TufError("allow_private must be true or false")
        if parsed.scheme.lower() != "https" and not allow_private:
            raise TufError("public TUF HTTP base URLs must use https")
        if allowed_origins is None:
            origins = {origin}
        else:
            origins = set()
            for item in allowed_origins:
                try:
                    origins.add(origin_of(item))
                except Exception as exc:
                    raise TufError("invalid allowed TUF origin") from exc
            if origin not in origins:
                raise TufError("TUF base origin is not in the allowed origin list")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (0 < timeout <= 3600):
            raise TufError("invalid TUF timeout")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise TufError("invalid TUF size limit")
        self.base_url = base_url.rstrip("/")
        self.allowed_origins = frozenset(origins)
        self.timeout = float(timeout)
        self.max_bytes = max_bytes
        self.allow_private = allow_private
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )

    def _validate_url(self, url: str) -> str:
        from .config import origin_of

        if not isinstance(url, str) or not url or len(url) > 4096:
            raise TufError("invalid TUF URL")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url) or "\\" in url:
            raise TufError("invalid TUF URL")
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise TufError("invalid TUF URL")
        if parsed.username is not None or parsed.password is not None:
            raise TufError("TUF URL credentials are not allowed")
        try:
            origin = origin_of(url)
        except Exception as exc:
            raise TufError("invalid TUF URL") from exc
        if origin not in self.allowed_origins:
            raise TufError("TUF URL origin is not allowed")
        if parsed.scheme.lower() != "https" and not self.allow_private:
            raise TufError("public TUF URLs must use https")
        return url

    def fetch(self, relative_path: str, *, max_bytes: int) -> bytes:
        segments = _safe_segments(relative_path, label="TUF path")
        quoted = "/".join(quote(segment, safe="-._~+") for segment in segments)
        url = f"{self.base_url}/{quoted}"
        self._validate_url(url)
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "GuardianPackageGate/0.1",
                "Accept-Encoding": "identity",
            },
            method="GET",
        )
        limit = min(int(max_bytes), self.max_bytes)
        try:
            response = self._opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise TufNotFound() from exc
            raise TufError(f"TUF upstream returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
            raise TufError("TUF upstream is unavailable or timed out") from exc
        try:
            status = getattr(response, "status", 200)
            if status != 200:
                raise TufError(f"TUF upstream returned HTTP {status}")
            final_url = response.geturl()
            self._validate_url(final_url)
            if final_url != url and final_url.rstrip("/") != url:
                # No redirects are followed; also reject unexpected rewrites.
                if urlsplit(final_url).path != urlsplit(url).path:
                    raise TufError("TUF upstream returned an unexpected URL")
            headers = response.headers
            declared = headers.get("Content-Length") if headers else None
            if declared is not None:
                try:
                    if int(declared.strip()) > limit:
                        raise TufError("TUF metadata exceeds the size limit")
                except ValueError:
                    pass
            chunks = []
            total = 0
            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise TufError("TUF metadata exceeds the size limit")
                chunks.append(chunk)
            return b"".join(chunks)
        except TufError:
            raise
        except (socket.timeout, TimeoutError, OSError) as exc:
            raise TufError("TUF upstream fetch failed") from exc
        finally:
            try:
                response.close()
            except Exception:
                pass


class TufRepository:
    """Verified local/HTTP TUF repository (root, timestamp, snapshot, targets)."""

    def __init__(
        self,
        source,
        *,
        trusted_root: bytes | str | os.PathLike | dict | None = None,
        state_path: str | os.PathLike | None = None,
        reference_time: datetime | None = None,
        max_metadata_bytes: int = DEFAULT_MAX_METADATA_BYTES,
        max_target_bytes: int = DEFAULT_MAX_TARGET_BYTES,
        timeout: float = 15.0,
        allowed_origins=None,
        allow_private_http: bool = False,
        fetcher=None,
    ):
        if fetcher is not None:
            self.fetcher = fetcher
        elif isinstance(source, (LocalTufFetcher, HttpTufFetcher)) and not isinstance(source, Path):
            self.fetcher = source
        elif hasattr(source, "fetch") and not isinstance(source, (str, bytes, os.PathLike)):
            self.fetcher = source
        elif isinstance(source, str) and source.lower().startswith(("http://", "https://")):
            self.fetcher = HttpTufFetcher(
                source,
                allowed_origins=allowed_origins,
                timeout=timeout,
                max_bytes=max(max_metadata_bytes, max_target_bytes),
                allow_private=allow_private_http,
            )
        else:
            self.fetcher = LocalTufFetcher(source)
        if (
            isinstance(max_metadata_bytes, bool)
            or not isinstance(max_metadata_bytes, int)
            or max_metadata_bytes <= 0
        ):
            raise TufError("invalid TUF metadata size limit")
        if (
            isinstance(max_target_bytes, bool)
            or not isinstance(max_target_bytes, int)
            or max_target_bytes <= 0
        ):
            raise TufError("invalid TUF target size limit")
        self.max_metadata_bytes = max_metadata_bytes
        self.max_target_bytes = max_target_bytes
        if reference_time is not None:
            if not isinstance(reference_time, datetime):
                raise TufError("reference_time must be a datetime")
            if reference_time.tzinfo is None:
                raise TufError("reference_time must be timezone-aware")
            reference_time = reference_time.astimezone(timezone.utc)
        self._reference_time = reference_time
        self._trusted_root_input = trusted_root
        self._state_path = Path(state_path) if state_path is not None else None
        self._lock = threading.RLock()
        self._root: dict | None = None
        self._root_env: dict | None = None
        self._timestamp_signed: dict | None = None
        self._snapshot_signed: dict | None = None
        self._targets_signed: dict | None = None
        self._reverse_lookup: dict[tuple[str, str], dict[str, str]] = {}
        self._state: dict[str, int] = self._read_state()
        self._loaded = False

    # -- state ------------------------------------------------------------
    def _read_state(self) -> dict[str, int]:
        if self._state_path is None:
            return {}
        try:
            raw = self._state_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise TufError("TUF rollback state could not be read") from exc
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise TufError("TUF rollback state is corrupted") from exc
        if not isinstance(data, dict):
            raise TufError("TUF rollback state is corrupted")
        state: dict[str, int] = {}
        for key in ("root_version", "timestamp_version", "snapshot_version", "targets_version"):
            if key in data:
                value = data[key]
                if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                    raise TufError("TUF rollback state is corrupted")
                state[key] = value
        return state

    def _write_state(self, state: dict[str, int]) -> None:
        if self._state_path is None:
            return
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, raw_tmp = tempfile.mkstemp(
                prefix="tuf-state-", suffix=".tmp", dir=str(self._state_path.parent)
            )
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(canonical_json(state))
                os.replace(raw_tmp, self._state_path)
            except Exception:
                try:
                    os.unlink(raw_tmp)
                except OSError:
                    pass
                raise
        except OSError as exc:
            raise TufError("TUF rollback state could not be persisted") from exc

    # -- helpers ----------------------------------------------------------
    def _now(self, now: datetime | None) -> datetime:
        if now is None:
            value = self._reference_time or utc_now()
        else:
            value = now
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise TufError("reference time must be timezone-aware")
        return value.astimezone(timezone.utc)

    def _fetch_metadata(self, name: str) -> bytes:
        try:
            data = self.fetcher.fetch(name, max_bytes=self.max_metadata_bytes)
        except TufError:
            raise
        except TypeError as exc:
            raise TufError("TUF fetcher does not accept bounds") from exc
        except Exception as exc:
            raise TufError("TUF fetch failed") from exc
        if not isinstance(data, (bytes, bytearray)):
            raise TufError("TUF fetcher returned invalid data")
        if len(data) > self.max_metadata_bytes:
            raise TufVerificationError("TUF metadata exceeds the size limit")
        return bytes(data)

    @staticmethod
    def _coerce_trusted_root(value) -> tuple[dict, list[dict]]:
        if isinstance(value, dict):
            # Accept either a signed envelope or bare signed root metadata.
            if "signed" in value and "signatures" in value:
                raw = canonical_json(value).encode("utf-8")
            else:
                raw = canonical_json({"signed": value, "signatures": []}).encode("utf-8")
        elif isinstance(value, (str, os.PathLike)):
            try:
                raw = Path(value).read_bytes()
            except OSError as exc:
                raise TufVerificationError("trusted root could not be read") from exc
        elif isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
        else:
            raise TufVerificationError("invalid trusted root input")
        if len(raw) > DEFAULT_MAX_METADATA_BYTES:
            raise TufVerificationError("trusted root is too large")
        signed, signatures = _parse_envelope(raw, "root")
        _validate_root(signed)
        _verify_role_signatures(signed, signatures, "root", signed)
        return signed, signatures

    def _resolve_root(self, now: datetime) -> tuple[dict, dict]:
        root = self._root
        if root is None:
            if self._trusted_root_input is not None:
                trusted_signed, _ = self._coerce_trusted_root(self._trusted_root_input)
                root = trusted_signed
                root_env = None
            else:
                raw = self._fetch_metadata("root.json")
                root_env = json.loads(raw.decode("utf-8"))
                signed, signatures = _parse_envelope(raw, "root")
                _validate_root(signed)
                _verify_role_signatures(signed, signatures, "root", signed)
                root = signed
        else:
            root_env = self._root_env
        rotations = 0
        while True:
            next_version = _require_version(root, "root") + 1
            try:
                raw = self._fetch_metadata(f"{next_version}.root.json")
            except TufNotFound:
                break
            rotations += 1
            if rotations > _MAX_ROTATIONS:
                raise TufVerificationError("too many TUF root rotations")
            candidate, signatures = _parse_envelope(raw, "root")
            _validate_root(candidate)
            if _require_version(candidate, "root") != next_version:
                raise TufVerificationError("TUF root rotation version mismatch")
            _verify_role_signatures(candidate, signatures, "root", root)
            _verify_role_signatures(candidate, signatures, "root", candidate)
            _check_expiry(candidate, now, "root")
            root = candidate
            root_env = json.loads(raw.decode("utf-8"))
        # A trusted root may be rotated by an unnumbered root.json without
        # numbered intermediate files. Only a single-step rotation is accepted.
        if self._trusted_root_input is not None:
            try:
                raw = self._fetch_metadata("root.json")
            except TufNotFound:
                raw = None
            if raw is not None:
                candidate, signatures = _parse_envelope(raw, "root")
                _validate_root(candidate)
                candidate_version = _require_version(candidate, "root")
                current_version = _require_version(root, "root")
                if candidate_version > current_version:
                    if candidate_version != current_version + 1:
                        raise TufVerificationError("TUF root rotation gap is not allowed")
                    _verify_role_signatures(candidate, signatures, "root", root)
                    _verify_role_signatures(candidate, signatures, "root", candidate)
                    _check_expiry(candidate, now, "root")
                    root = candidate
                    root_env = json.loads(raw.decode("utf-8"))
                elif candidate_version == current_version:
                    _verify_role_signatures(candidate, signatures, "root", root)
                    if canonical_json(candidate) != canonical_json(root):
                        raise TufVerificationError("conflicting root metadata for one version")
        _check_expiry(root, now, "root")
        return root, root_env

    def load(self, now: datetime | None = None) -> "TufRepository":
        """Fetch and verify the current metadata set (raising ``TufError``)."""

        with self._lock:
            current_time = self._now(now)
            root, root_env = self._resolve_root(current_time)
            root_version = _require_version(root, "root")
            previous = self._state
            if root_version < int(previous.get("root_version", 0)):
                raise TufVerificationError("TUF root rollback detected")
            _validate_root(root)

            timestamp_raw = self._fetch_metadata("timestamp.json")
            timestamp_signed, timestamp_signatures = _parse_envelope(timestamp_raw, "timestamp")
            _verify_role_signatures(timestamp_signed, timestamp_signatures, "timestamp", root)
            _check_expiry(timestamp_signed, current_time, "timestamp")
            timestamp_version = _require_version(timestamp_signed, "timestamp")
            snapshot_meta = timestamp_signed.get("snapshot_meta")
            if not isinstance(snapshot_meta, dict):
                raise TufVerificationError("timestamp metadata has no snapshot_meta")

            snapshot_raw = self._fetch_metadata("snapshot.json")
            snapshot_signed, snapshot_signatures = _parse_envelope(snapshot_raw, "snapshot")
            _verify_role_signatures(snapshot_signed, snapshot_signatures, "snapshot", root)
            _check_expiry(snapshot_signed, current_time, "snapshot")
            snapshot_version = _require_version(snapshot_signed, "snapshot")
            if snapshot_meta.get("version") != snapshot_version:
                raise TufVerificationError("timestamp/snapshot version rollup mismatch")
            _verify_file_meta(snapshot_raw, snapshot_meta, label="snapshot")

            meta = snapshot_signed.get("meta")
            if not isinstance(meta, dict):
                raise TufVerificationError("snapshot metadata has no meta")
            targets_meta = meta.get("targets.json")
            if not isinstance(targets_meta, dict):
                raise TufVerificationError("snapshot metadata has no targets entry")

            targets_raw = self._fetch_metadata("targets.json")
            targets_signed, targets_signatures = _parse_envelope(targets_raw, "targets")
            _verify_role_signatures(targets_signed, targets_signatures, "targets", root)
            _check_expiry(targets_signed, current_time, "targets")
            targets_version = _require_version(targets_signed, "targets")
            if targets_meta.get("version") != targets_version:
                raise TufVerificationError("snapshot/targets version rollup mismatch")
            _verify_file_meta(targets_raw, targets_meta, label="targets")
            targets_table = targets_signed.get("targets")
            if not isinstance(targets_table, dict):
                raise TufVerificationError("targets metadata has no targets table")

            checks = (
                ("root_version", root_version),
                ("timestamp_version", timestamp_version),
                ("snapshot_version", snapshot_version),
                ("targets_version", targets_version),
            )
            for key, value in checks:
                if value < int(previous.get(key, 0)):
                    raise TufVerificationError("TUF metadata rollback detected")
            new_state = dict(previous)
            for key, value in checks:
                new_state[key] = max(int(previous.get(key, 0)), value)
            self._state = new_state
            self._write_state(new_state)
            self._root = root
            self._root_env = root_env
            self._timestamp_signed = timestamp_signed
            self._snapshot_signed = snapshot_signed
            self._targets_signed = targets_signed
            self._targets_raw = targets_raw
            self._consistent_snapshot = bool(root.get("consistent_snapshot", False))
            self._loaded = True
            return self

    def refresh(self, now: datetime | None = None) -> "TufRepository":
        return self.load(now=now)

    # -- targets ----------------------------------------------------------
    def target_metadata(self, name: str) -> dict:
        with self._lock:
            if not self._loaded:
                self.load()
            segments = _safe_segments(name, label="TUF target name")
            canonical_name = "/".join(segments)
            if canonical_name != name:
                raise TufVerificationError("invalid TUF target name")
            table = self._targets_signed.get("targets") if self._targets_signed else None
            if not isinstance(table, dict) or name not in table:
                raise TufNotFound("TUF target is not listed in targets metadata")
            entry = table[name]
            if not isinstance(entry, dict):
                raise TufVerificationError("TUF target metadata is malformed")
            return entry

    def get_target(self, name: str, *, max_bytes: int | None = None) -> bytes:
        with self._lock:
            if not self._loaded:
                self.load()
            segments = _safe_segments(name, label="TUF target name")
            canonical_name = "/".join(segments)
            if canonical_name != name:
                raise TufVerificationError("invalid TUF target name")
            entry = self.target_metadata(name)
            length = entry.get("length")
            if isinstance(length, bool) or not isinstance(length, int) or length < 0:
                raise TufVerificationError("TUF target length is invalid")
            hashes = entry.get("hashes")
            if not isinstance(hashes, dict) or not hashes:
                raise TufVerificationError("TUF target hashes are missing")
            if "sha256" not in hashes:
                raise TufVerificationError("TUF target hashes must include sha256")
            expected_hashes: dict[str, str] = {}
            for algorithm in ("sha256", "sha512", "sha384"):
                if algorithm in hashes:
                    value = hashes[algorithm]
                    expected_len = {"sha256": 64, "sha512": 128, "sha384": 96}[algorithm]
                    if (
                        not isinstance(value, str)
                        or len(value) != expected_len
                        or not _HEX_RE.match(value)
                    ):
                        raise TufVerificationError("TUF target hash is invalid")
                    expected_hashes[algorithm] = value
            limit = self.max_target_bytes if max_bytes is None else max_bytes
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
                raise TufVerificationError("invalid TUF target read limit")
            if length > limit:
                raise TufVerificationError("TUF target exceeds the size limit")
            if getattr(self, "_consistent_snapshot", False):
                digest = expected_hashes["sha256"]
                hashed_first = f"{digest}.{segments[0]}"
                relative = "targets/" + "/".join([hashed_first, *segments[1:]])
            else:
                relative = f"targets/{canonical_name}"
            fetch_limit = min(limit, length + 1) if length < limit else limit
            try:
                data = self.fetcher.fetch(relative, max_bytes=fetch_limit)
            except TufNotFound as exc:
                raise TufVerificationError("TUF target file is missing") from exc
            except TufVerificationError as exc:
                if "size limit" in str(exc):
                    raise TufVerificationError("TUF target length mismatch") from exc
                raise
            if not isinstance(data, (bytes, bytearray)):
                raise TufVerificationError("TUF target data is invalid")
            if len(data) > fetch_limit:
                raise TufVerificationError("TUF target exceeds the size limit")
            if len(data) != length:
                raise TufVerificationError("TUF target length mismatch")
            import hashlib

            for algorithm, expected in expected_hashes.items():
                actual = hashlib.new(algorithm, data).hexdigest()
                if actual != expected:
                    raise TufVerificationError("TUF target hash mismatch")
            return data

    def metadata_versions(self) -> dict:
        with self._lock:
            if not self._loaded:
                self.load()
            return {
                "root": _require_version(self._root, "root"),
                "timestamp": _require_version(self._timestamp_signed, "timestamp"),
                "snapshot": _require_version(self._snapshot_signed, "snapshot"),
                "targets": _require_version(self._targets_signed, "targets"),
                "consistent_snapshot": bool(self._consistent_snapshot),
            }


def _verify_file_meta(data: bytes, meta: dict, *, label: str) -> None:
    if "length" in meta:
        length = meta["length"]
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise TufVerificationError(f"{label} metadata length is invalid")
        if len(data) != length:
            raise TufVerificationError(f"{label} metadata length mismatch")
    if "hashes" in meta:
        hashes = meta["hashes"]
        if not isinstance(hashes, dict):
            raise TufVerificationError(f"{label} metadata hashes are invalid")
        import hashlib

        verified = False
        for algorithm in ("sha256", "sha512", "sha384"):
            if algorithm in hashes:
                expected = hashes[algorithm]
                expected_len = {"sha256": 64, "sha512": 128, "sha384": 96}[algorithm]
                if (
                    not isinstance(expected, str)
                    or len(expected) != expected_len
                    or not _HEX_RE.match(expected)
                ):
                    raise TufVerificationError(f"{label} metadata hash is invalid")
                if hashlib.new(algorithm, data).hexdigest() != expected:
                    raise TufVerificationError(f"{label} metadata hash mismatch")
                verified = True
        if not verified:
            raise TufVerificationError(f"{label} metadata has no supported hash")


def load_tuf_repository(source, **kwargs) -> TufRepository:
    """Construct and verify a TUF repository; returns the loaded repository."""

    return TufRepository(source, **kwargs).load()


# ---------------------------------------------------------------------------
# Fixture/repository generation helpers (used by tests and the small CLI)
# ---------------------------------------------------------------------------


def _as_key_list(keys) -> list[TufSigningKey]:
    if isinstance(keys, TufSigningKey):
        return [keys]
    result = list(keys or [])
    if not result or not all(isinstance(item, TufSigningKey) for item in result):
        raise TufError("TUF signing keys must be TufSigningKey instances")
    return result


def sign_metadata(signed: dict, signing_keys) -> dict:
    keys = _as_key_list(signing_keys)
    payload = canonical_json(signed).encode("utf-8")
    signatures = []
    seen = set()
    for key in keys:
        if key.keyid in seen:
            continue
        seen.add(key.keyid)
        signatures.append({"keyid": key.keyid, "sig": key.sign(payload)})
    return {"signatures": signatures, "signed": signed}


def serialize_metadata(envelope: dict) -> bytes:
    return canonical_json(envelope).encode("utf-8")


def build_root_metadata(
    *,
    version: int,
    expires: str,
    root_keys,
    timestamp_keys,
    snapshot_keys,
    targets_keys,
    threshold: int | dict[str, int] = 1,
    consistent_snapshot: bool = False,
) -> dict:
    roles = {
        "root": _as_key_list(root_keys),
        "timestamp": _as_key_list(timestamp_keys),
        "snapshot": _as_key_list(snapshot_keys),
        "targets": _as_key_list(targets_keys),
    }
    all_keys: dict[str, dict] = {}
    for keys in roles.values():
        for key in keys:
            all_keys[key.keyid] = key.key_metadata()
    if not isinstance(consistent_snapshot, bool):
        raise TufError("consistent_snapshot must be true or false")
    role_defs = {}
    for role, keys in roles.items():
        keyids = []
        for key in keys:
            if key.keyid not in keyids:
                keyids.append(key.keyid)
        role_threshold = threshold.get(role, 1) if isinstance(threshold, dict) else threshold
        role_defs[role] = {"keyids": keyids, "threshold": role_threshold}
    return {
        "_type": "root",
        "spec_version": SPEC_VERSION,
        "version": version,
        "expires": expires,
        "consistent_snapshot": consistent_snapshot,
        "keys": all_keys,
        "roles": role_defs,
    }


def build_targets_metadata(
    *,
    version: int,
    expires: str,
    targets: dict[str, bytes | dict],
) -> dict:
    table = {}
    for name, value in targets.items():
        _safe_segments(name, label="TUF target name")
        custom = None
        if isinstance(value, dict):
            data = value.get("data")
            custom = value.get("custom")
        else:
            data = value
        if not isinstance(data, (bytes, bytearray)):
            raise TufError("TUF target data must be bytes")
        if custom is not None and not isinstance(custom, dict):
            raise TufError("TUF target custom metadata must be an object")
        entry = {
            "length": len(data),
            "hashes": {"sha256": sha256_hex(bytes(data))},
        }
        if custom:
            entry["custom"] = custom
        table[name] = entry
    return {
        "_type": "targets",
        "spec_version": SPEC_VERSION,
        "version": version,
        "expires": expires,
        "targets": table,
    }


def _format_expiry(now: datetime, days: int) -> str:
    if isinstance(days, bool) or not isinstance(days, (int, float)) or days < 0:
        raise TufError("expires_days must be a non-negative number")
    return isoformat_z(now + timedelta(days=days))


def _resolve_expires(now: datetime, expires, role: str, default_days: int) -> str:
    value = None
    if isinstance(expires, dict):
        value = expires.get(role)
    elif expires is not None:
        value = expires
    if value is None:
        return _format_expiry(now, default_days)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise TufError("expiry datetime must be timezone-aware")
        return isoformat_z(value)
    if isinstance(value, str):
        _parse_expiry(value)
        return value
    raise TufError("invalid expiry value")


def _write_bytes_safe(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_metadata(directory: str | os.PathLike, filename: str, envelope: dict) -> Path:
    directory = Path(directory)
    segments = _safe_segments(filename, label="metadata filename")
    if len(segments) != 1:
        raise TufError("metadata filename must be a single path component")
    data = serialize_metadata(envelope)
    path = directory / filename
    _write_bytes_safe(path, data)
    return path


def write_tuf_repository(
    directory: str | os.PathLike,
    targets: dict[str, bytes | dict],
    *,
    now: datetime | None = None,
    expires_days: int = 365,
    expires=None,
    root_keys=None,
    timestamp_keys=None,
    snapshot_keys=None,
    targets_keys=None,
    root_extra_signers=None,
    consistent_snapshot: bool = False,
    root_version: int = 1,
    metadata_version: int = 1,
    threshold: int | dict[str, int] = 1,
    write_numbered_root: bool = True,
) -> dict:
    """Generate and sign a complete small TUF repository fixture.

    The returned dict exposes the generated keys, metadata versions and target
    bytes so tests/operators can build rotation/tamper scenarios.
    """

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    base_time = now or utc_now()
    if base_time.tzinfo is None:
        raise TufError("now must be timezone-aware")
    base_time = base_time.astimezone(timezone.utc)
    root_keys = root_keys or TufSigningKey.generate()
    timestamp_keys = timestamp_keys or TufSigningKey.generate()
    snapshot_keys = snapshot_keys or TufSigningKey.generate()
    targets_keys = targets_keys or TufSigningKey.generate()
    root_key_list = _as_key_list(root_keys)
    timestamp_key_list = _as_key_list(timestamp_keys)
    snapshot_key_list = _as_key_list(snapshot_keys)
    targets_key_list = _as_key_list(targets_keys)

    root_signed = build_root_metadata(
        version=root_version,
        expires=_resolve_expires(base_time, expires, "root", expires_days),
        root_keys=root_key_list,
        timestamp_keys=timestamp_key_list,
        snapshot_keys=snapshot_key_list,
        targets_keys=targets_key_list,
        threshold=threshold,
        consistent_snapshot=consistent_snapshot,
    )
    root_signers = list(root_key_list)
    if root_extra_signers is not None:
        for extra in _as_key_list(root_extra_signers):
            if extra.keyid not in {key.keyid for key in root_signers}:
                root_signers.append(extra)
    root_envelope = sign_metadata(root_signed, root_signers)
    root_bytes = serialize_metadata(root_envelope)
    _write_bytes_safe(directory / "root.json", root_bytes)
    if write_numbered_root and root_version != 1:
        _write_bytes_safe(directory / f"{root_version}.root.json", root_bytes)

    targets_signed = build_targets_metadata(
        version=metadata_version,
        expires=_resolve_expires(base_time, expires, "targets", expires_days),
        targets=targets,
    )
    targets_envelope = sign_metadata(targets_signed, targets_key_list)
    targets_bytes = serialize_metadata(targets_envelope)
    _write_bytes_safe(directory / "targets.json", targets_bytes)

    snapshot_signed = {
        "_type": "snapshot",
        "spec_version": SPEC_VERSION,
        "version": metadata_version,
        "expires": _resolve_expires(base_time, expires, "snapshot", expires_days),
        "meta": {
            "targets.json": {
                "version": metadata_version,
                "length": len(targets_bytes),
                "hashes": {"sha256": sha256_hex(targets_bytes)},
            }
        },
    }
    snapshot_envelope = sign_metadata(snapshot_signed, snapshot_key_list)
    snapshot_bytes = serialize_metadata(snapshot_envelope)
    _write_bytes_safe(directory / "snapshot.json", snapshot_bytes)

    timestamp_signed = {
        "_type": "timestamp",
        "spec_version": SPEC_VERSION,
        "version": metadata_version,
        "expires": _resolve_expires(base_time, expires, "timestamp", expires_days),
        "snapshot_meta": {
            "version": metadata_version,
            "length": len(snapshot_bytes),
            "hashes": {"sha256": sha256_hex(snapshot_bytes)},
        },
    }
    timestamp_envelope = sign_metadata(timestamp_signed, timestamp_key_list)
    timestamp_bytes = serialize_metadata(timestamp_envelope)
    _write_bytes_safe(directory / "timestamp.json", timestamp_bytes)

    targets_dir = directory / "targets"
    for name, value in targets.items():
        segments = _safe_segments(name, label="TUF target name")
        data = value.get("data") if isinstance(value, dict) else value
        if not isinstance(data, (bytes, bytearray)):
            raise TufError("TUF target data must be bytes")
        if consistent_snapshot:
            digest = sha256_hex(bytes(data))
            hashed_first = f"{digest}.{segments[0]}"
            target_rel = "/".join([hashed_first, *segments[1:]])
        else:
            target_rel = name
        _write_bytes_safe(targets_dir / target_rel, bytes(data))

    return {
        "directory": directory,
        "keys": {
            "root": root_key_list,
            "timestamp": timestamp_key_list,
            "snapshot": snapshot_key_list,
            "targets": targets_key_list,
        },
        "root": root_envelope,
        "root_version": root_version,
        "metadata_version": metadata_version,
        "consistent_snapshot": consistent_snapshot,
    }


# Alias used in documentation/tests.
create_tuf_repository = write_tuf_repository


class TufFeedProvider:
    """FeedProvider backed by a verified signed TUF repository target.

    The target is parsed using the same fixture schema as ``JsonFeedProvider``
    (advisory_version, malicious_version, malicious, advisories). Any TUF
    verification, target or parse failure raises ``FeedUnavailable``.
    """

    def __init__(
        self,
        repository: TufRepository,
        target_name: str = "advisories.json",
        *,
        max_entries: int = 10_000,
    ):
        if repository is None or not hasattr(repository, "load") or not hasattr(repository, "get_target"):
            raise TufError("TufFeedProvider requires a TufRepository")
        _safe_segments(target_name, label="TUF target name")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
            raise TufError("max_entries must be a positive integer")
        self.repository = repository
        self.target_name = target_name
        self.max_entries = max_entries

    @staticmethod
    def _parse_feed(data: bytes, provenance: dict) -> FeedSnapshot:
        try:
            raw = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise FeedUnavailable("signed advisory feed is not valid JSON") from exc
        if not isinstance(raw, dict):
            raise FeedUnavailable("signed advisory feed must be an object")
        advisory_version = raw.get("advisory_version")
        malicious_version = raw.get("malicious_version")
        if (
            not isinstance(advisory_version, str)
            or not advisory_version
            or not isinstance(malicious_version, str)
            or not malicious_version
        ):
            raise FeedUnavailable("signed advisory feed versions are required")
        if len(advisory_version) > 200 or len(malicious_version) > 200:
            raise FeedUnavailable("signed advisory feed versions are too long")
        malicious = raw.get("malicious")
        advisories = raw.get("advisories")
        if malicious is None:
            malicious = []
        if advisories is None:
            advisories = []
        if not isinstance(malicious, list) or not isinstance(advisories, list):
            raise FeedUnavailable("signed advisory feed entries must be lists")
        if len(malicious) > 10_000 or len(advisories) > 10_000:
            raise FeedUnavailable("signed advisory feed is too large")
        if not all(isinstance(item, dict) for item in malicious) or not all(
            isinstance(item, dict) for item in advisories
        ):
            raise FeedUnavailable("signed advisory feed entries must be objects")
        if len(malicious) > 10_000 or len(advisories) > 10_000:
            raise FeedUnavailable("signed advisory feed is too large")
        return FeedSnapshot(
            advisory_version=advisory_version[:100],
            malicious_version=malicious_version[:100],
            malicious_packages=tuple(malicious),
            advisories=tuple(advisories),
            feed_provenance=dict(provenance),
        )

    def snapshot(self) -> FeedSnapshot:
        try:
            self.repository.load()
            data = self.repository.get_target(self.target_name)
            versions = self.repository.metadata_versions()
        except TufError as exc:
            raise FeedUnavailable("signed advisory feed failed verification") from exc
        except Exception as exc:
            raise FeedUnavailable("signed advisory feed is unavailable") from exc
        provenance = {
            "provider": "tuf",
            "target_name": self.target_name,
            "target_sha256": sha256_hex(data),
            "target_length": len(data),
            "metadata_versions": versions,
        }
        return self._parse_feed(data, provenance)
