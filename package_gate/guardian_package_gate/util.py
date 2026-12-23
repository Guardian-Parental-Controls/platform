"""Small shared helpers: time, canonical JSON, hashing and safe filenames."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

HEX_RE = re.compile(r"^[0-9a-f]+$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!~-]{0,254}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
WORKSPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")

SUPPORTED_HASH_ALGORITHMS = ("sha256", "sha512", "sha384", "sha1", "md5")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_z(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def now_iso() -> str:
    return isoformat_z(utc_now())


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def generate_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def validate_digest(value: str) -> str:
    if not isinstance(value, str) or not DIGEST_RE.match(value):
        raise ValueError("digest must be 64 lowercase hex characters")
    return value


def safe_filename(value: str) -> str:
    """Validate a package filename without accepting any path component."""

    if not isinstance(value, str) or not value or len(value) > 255:
        raise ValueError("invalid filename")
    if value in {".", ".."} or "/" in value or "\\" in value or "\x00" in value:
        raise ValueError("invalid filename")
    if not SAFE_FILENAME_RE.match(value):
        raise ValueError("invalid filename")
    return value


@dataclass(frozen=True)
class ExpectedHash:
    """An expected content hash parsed from upstream metadata."""

    algorithm: str
    value_hex: str
    source: str

    def __post_init__(self):
        algorithm = self.algorithm.lower()
        if algorithm not in SUPPORTED_HASH_ALGORITHMS:
            raise ValueError(f"unsupported hash algorithm: {self.algorithm}")
        if not isinstance(self.value_hex, str) or not HEX_RE.match(self.value_hex):
            raise ValueError("hash must be lowercase hex")
        expected_lengths = {"sha256": 64, "sha512": 128, "sha384": 96, "sha1": 40, "md5": 32}
        if len(self.value_hex) != expected_lengths[algorithm]:
            raise ValueError(f"invalid {algorithm} length")
        object.__setattr__(self, "algorithm", algorithm)


def parse_hash_fragment(fragment: str, *, source: str = "pypi-link") -> list[ExpectedHash]:
    """Parse PEP 503 style ``#sha256=<hex>`` fragments."""

    if not fragment:
        return []
    result: list[ExpectedHash] = []
    # urlparse strips the leading '#'.
    for item in fragment.split("&"):
        if "=" not in item:
            continue
        algorithm, value = item.split("=", 1)
        algorithm = algorithm.strip().lower().replace("-", "")
        if algorithm not in SUPPORTED_HASH_ALGORITHMS:
            continue
        value = value.strip().lower()
        try:
            result.append(ExpectedHash(algorithm, value, source))
        except ValueError:
            continue
    return result


def parse_sri(value: str, *, source: str = "npm-integrity") -> list[ExpectedHash]:
    """Parse Subresource Integrity strings (``sha512-<base64>``)."""

    if not isinstance(value, str) or len(value) > 1000:
        raise ValueError("invalid integrity value")
    result: list[ExpectedHash] = []
    for token in value.split():
        if "-" not in token:
            continue
        algorithm, encoded = token.split("-", 1)
        algorithm = algorithm.lower()
        if algorithm not in SUPPORTED_HASH_ALGORITHMS:
            continue
        try:
            decoded = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("invalid integrity encoding")
        result.append(ExpectedHash(algorithm, decoded.hex(), source))
    return result


def parse_hex_hash(value: str, algorithm: str, *, source: str) -> ExpectedHash:
    if not isinstance(value, str):
        raise ValueError("invalid hash")
    return ExpectedHash(algorithm, value.strip().lower(), source)


def hash_file(path, algorithms) -> dict[str, str]:
    hashers = {}
    for algorithm in algorithms:
        if algorithm not in SUPPORTED_HASH_ALGORITHMS:
            raise ValueError(f"unsupported hash algorithm: {algorithm}")
        hashers[algorithm] = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)
    return {algorithm: hasher.hexdigest() for algorithm, hasher in hashers.items()}


def verify_expected_hashes(
    computed: dict[str, str], expected: list[ExpectedHash]
) -> tuple[bool, bool, str | None]:
    """Return ``(checked, matched, detail)`` for expected upstream hashes.

    When several expected hashes exist (for example npm integrity plus shasum),
    every supported expected hash must match. Unsupported algorithms are ignored
    by the caller when parsing; if no supported expected hash remains this is
    reported as unchecked.
    """

    if not expected:
        return False, False, "no expected content hash was available"
    mismatches = []
    for item in expected:
        actual = computed.get(item.algorithm)
        if actual is None:
            mismatches.append(f"{item.algorithm} was not computed")
        elif actual != item.value_hex:
            mismatches.append(f"{item.algorithm} mismatch ({item.source})")
    if mismatches:
        return True, False, "; ".join(mismatches)
    return True, True, None
