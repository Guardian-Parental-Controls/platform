"""Debian/apt repository metadata parsing and path validation.

The gate does not implement OpenPGP verification of ``Release``/``InRelease``
signatures. It does parse the Release checksum list, verify the fetched
``Packages(.gz)`` index against that list when present, and verify each ``.deb``
against the SHA256/size fields in that index. Deployments that need an
authenticated root of trust can configure ``apt_trusted_release_sha256`` (an
operator-provisioned hash of the exact Release/InRelease file) or use the
TUF-signed advisory feed for supply-chain policy.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import re
from dataclasses import dataclass

from .config import GateConfig
from .errors import AptDenied

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~:%-]*$")
_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")
_APT_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$")
_ARCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,31}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA512_RE = re.compile(r"^[0-9a-f]{128}$")


def validate_relative_path(rel_path: str, *, max_len: int = 512) -> tuple[str, ...]:
    if not isinstance(rel_path, str) or not rel_path or len(rel_path) > max_len:
        raise AptDenied("invalid apt path", status_code=403)
    if rel_path.startswith("/") or "\\" in rel_path or "\x00" in rel_path:
        raise AptDenied("invalid apt path", status_code=403)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel_path):
        raise AptDenied("invalid apt path", status_code=403)
    segments = rel_path.split("/")
    for segment in segments:
        if segment in {"", ".", ".."} or not _SEGMENT_RE.match(segment):
            raise AptDenied("apt path is not allowed", status_code=403)
    return tuple(segments)


def parse_metadata_request(rel_path: str, config: GateConfig) -> dict:
    if config.apt_upstream_url is None:
        raise AptDenied("apt support is not configured", status_code=404)
    segments = validate_relative_path(rel_path)
    if not segments or segments[0] != "dists":
        raise AptDenied("invalid apt metadata path", status_code=404)
    if len(segments) == 3 and segments[2] in {"InRelease", "Release"}:
        suite = segments[1]
        if suite not in config.apt_distributions:
            raise AptDenied("apt distribution is not configured", status_code=403)
        return {"kind": "release", "suite": suite, "filename": segments[2]}
    if (
        len(segments) == 5
        and segments[0] == "dists"
        and segments[3].startswith("binary-")
        and segments[4] in {"Packages", "Packages.gz"}
        and segments[2] in config.apt_components
        and segments[3][len("binary-") :] in config.apt_architectures
    ):
        suite = segments[1]
        if suite not in config.apt_distributions:
            raise AptDenied("apt distribution is not configured", status_code=403)
        return {
            "kind": "packages",
            "suite": suite,
            "component": segments[2],
            "architecture": segments[3][len("binary-") :],
            "filename": segments[4],
        }
    if segments[0] == "dists" and len(segments) >= 2 and segments[1] not in config.apt_distributions:
        raise AptDenied("apt distribution is not configured", status_code=403)
    raise AptDenied("apt metadata path is not supported", status_code=404)


def parse_pool_request(rel_path: str, config: GateConfig) -> dict:
    if config.apt_upstream_url is None:
        raise AptDenied("apt support is not configured", status_code=404)
    segments = validate_relative_path(rel_path)
    if len(segments) < 5 or segments[0] != "pool":
        raise AptDenied("invalid apt pool path", status_code=404)
    component = segments[1]
    if component not in config.apt_components:
        raise AptDenied("apt component is not configured", status_code=403)
    filename = segments[-1]
    if not filename.endswith(".deb"):
        raise AptDenied("only .deb packages are served from apt pool", status_code=403)
    return {
        "kind": "pool",
        "component": component,
        "filename": filename,
        "path": rel_path,
    }


def trusted_release_hash(config: GateConfig, suite: str, filename: str) -> tuple[str | None, str | None]:
    specific = config.apt_trusted_release_sha256.get(f"{suite}/{filename}")
    generic = config.apt_trusted_release_sha256.get(suite)
    expected = specific or generic
    key = f"{suite}/{filename}" if specific else (suite if generic else None)
    return expected, key


def check_release_trust(
    config: GateConfig,
    *,
    suite: str,
    filename: str,
    body: bytes,
) -> dict:
    expected, key = trusted_release_hash(config, suite, filename)
    if expected is None:
        if config.apt_require_trusted_release:
            raise AptDenied(
                "a trusted Release/InRelease hash is required by configuration",
                status_code=403,
            )
        return {
            "release_trusted": False,
            "trusted_hash_key": None,
            "release_sha256": hashlib.sha256(body).hexdigest(),
            "release_signature_verified": False,
        }
    actual = hashlib.sha256(body).hexdigest()
    if actual != expected:
        raise AptDenied("apt Release/InRelease hash does not match trusted hash", status_code=502)
    return {
        "release_trusted": True,
        "trusted_hash_key": key,
        "release_sha256": actual,
        "release_signature_verified": False,
    }


def release_text(body: bytes, filename: str) -> bytes:
    """Return the Release text, unwrapping clearsigned InRelease if present."""

    if filename != "InRelease" or not body.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"):
        return body
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AptDenied("apt InRelease is not valid UTF-8", status_code=502) from exc
    lines = text.splitlines()
    if not lines or lines[0].strip() != "-----BEGIN PGP SIGNED MESSAGE-----":
        raise AptDenied("apt InRelease armor is malformed", status_code=502)
    index = 1
    # Armor headers (Hash: SHA256) until a blank line.
    while index < len(lines) and lines[index].strip() != "":
        index += 1
    if index >= len(lines):
        raise AptDenied("apt InRelease armor is malformed", status_code=502)
    index += 1
    payload_lines = []
    terminated = False
    for line in lines[index:]:
        if line.strip() == "-----BEGIN PGP SIGNATURE-----":
            terminated = True
            break
        if line.startswith("- "):
            line = line[2:]
        payload_lines.append(line)
    if not terminated:
        raise AptDenied("apt InRelease signature armor is malformed", status_code=502)
    return ("\n".join(payload_lines) + "\n").encode("utf-8")


def parse_release(body: bytes) -> dict:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AptDenied("apt Release metadata is not valid UTF-8", status_code=502) from exc
    if len(text) > 4 * 1024 * 1024:
        raise AptDenied("apt Release metadata is too large", status_code=502)
    fields: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in text.splitlines()[:200_000]:
        line = raw_line.rstrip("\r")
        if not line:
            current = None
            continue
        if line[0] in {" ", "\t"}:
            if current is None:
                raise AptDenied("apt Release metadata is malformed", status_code=502)
            fields[current].append(line.strip())
            continue
        if ":" not in line:
            raise AptDenied("apt Release metadata is malformed", status_code=502)
        key, value = line.split(":", 1)
        key = key.strip()
        if not key or not re.match(r"^[A-Za-z0-9-]+$", key):
            raise AptDenied("apt Release metadata is malformed", status_code=502)
        current = key
        fields[key] = [value.strip()] if value.strip() else []
    return fields


def parse_release_checksums(release_fields: dict) -> dict[str, dict[str, dict]]:
    """Parse SHA256/SHA512 sections into ``{algo: {rel_path: {hash,size}}}``."""

    checksums: dict[str, dict[str, dict]] = {"sha256": {}, "sha512": {}}
    for key, algorithm, pattern, length in (
        ("SHA256", "sha256", _SHA256_RE, 64),
        ("SHA512", "sha512", _SHA512_RE, 128),
    ):
        for entry in release_fields.get(key, []):
            if not entry.strip():
                continue
            parts = entry.split()
            if len(parts) != 3:
                raise AptDenied("apt Release checksum entry is malformed", status_code=502)
            digest, size_text, path = parts
            if not pattern.match(digest) or not size_text.isdigit():
                raise AptDenied("apt Release checksum entry is malformed", status_code=502)
            # Release paths are relative to dists/<suite>/ and must be safe.
            if path.startswith("/") or "\\" in path or "\x00" in path:
                raise AptDenied("apt Release checksum path is invalid", status_code=502)
            path = path[2:] if path.startswith("./") else path
            segments = path.split("/")
            if any(seg in {"", ".", ".."} or not _SEGMENT_RE.match(seg) for seg in segments):
                raise AptDenied("apt Release checksum path is invalid", status_code=502)
            checksums[algorithm][path] = {"hash": digest, "size": int(size_text)}
    return checksums


def verify_release_checksum(
    release_fields: dict,
    *,
    relative_path: str,
    data: bytes,
    algorithm: str = "sha256",
) -> dict:
    checksums = parse_release_checksums(release_fields)
    entry = checksums.get(algorithm, {}).get(relative_path)
    if entry is None:
        return {"present": False, "verified": False, "algorithm": algorithm, "path": relative_path}
    if len(data) != entry["size"]:
        raise AptDenied("apt metadata size does not match Release checksum", status_code=502)
    actual = hashlib.new(algorithm, data).hexdigest()
    if actual != entry["hash"]:
        raise AptDenied("apt metadata hash does not match Release checksum", status_code=502)
    return {
        "present": True,
        "verified": True,
        "algorithm": algorithm,
        "path": relative_path,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


def decompress_packages(raw: bytes, filename: str, *, max_bytes: int) -> bytes:
    if len(raw) > max_bytes:
        raise AptDenied("apt Packages metadata exceeds the size limit", status_code=502)
    if filename.endswith(".gz"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as handle:
                data = handle.read(max_bytes + 1)
        except (OSError, EOFError, ValueError) as exc:
            raise AptDenied("apt Packages.gz is malformed", status_code=502) from exc
    else:
        data = raw
    if len(data) > max_bytes:
        raise AptDenied("apt Packages metadata exceeds the size limit", status_code=502)
    return data


@dataclass(frozen=True)
class AptPackage:
    name: str
    version: str
    architecture: str
    filename: str
    size: int
    sha256: str
    sha512: str | None = None


def parse_packages(data: bytes, *, max_packages: int = 50_000) -> dict[str, AptPackage]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AptDenied("apt Packages metadata is not valid UTF-8", status_code=502) from exc
    packages: dict[str, AptPackage] = {}
    fields: dict[str, str] = {}
    last_field: str | None = None

    def finish() -> None:
        nonlocal fields, last_field
        if not fields:
            return
        if len(packages) >= max_packages:
            raise AptDenied("apt Packages index has too many entries", status_code=502)
        name = fields.get("Package", "")
        version = fields.get("Version", "")
        architecture = fields.get("Architecture", "")
        filename = fields.get("Filename", "")
        size_text = fields.get("Size", "")
        sha256 = fields.get("SHA256", "").lower()
        sha512 = fields.get("SHA512", "").lower() or None
        if not _PACKAGE_RE.match(name):
            raise AptDenied("apt Packages entry has an invalid package name", status_code=502)
        if not _APT_VERSION_RE.match(version):
            raise AptDenied("apt Packages entry has an invalid version", status_code=502)
        if not _ARCH_RE.match(architecture):
            raise AptDenied("apt Packages entry has an invalid architecture", status_code=502)
        if not size_text.isdigit():
            raise AptDenied("apt Packages entry has an invalid size", status_code=502)
        if not _SHA256_RE.match(sha256):
            raise AptDenied("apt Packages entry has an invalid SHA256", status_code=502)
        if sha512 is not None and not _SHA512_RE.match(sha512):
            raise AptDenied("apt Packages entry has an invalid SHA512", status_code=502)
        try:
            validate_relative_path(filename)
        except AptDenied as exc:
            raise AptDenied("apt Packages entry has an invalid Filename", status_code=502) from exc
        segments = filename.split("/")
        if segments[0] != "pool" or len(segments) < 5 or not filename.endswith(".deb"):
            raise AptDenied("apt Packages entry has an invalid Filename", status_code=502)
        package = AptPackage(
            name=name,
            version=version,
            architecture=architecture,
            filename=filename,
            size=int(size_text),
            sha256=sha256,
            sha512=sha512,
        )
        if filename in packages:
            raise AptDenied("apt Packages index has a duplicate Filename", status_code=502)
        packages[filename] = package
        fields = {}
        last_field = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            finish()
            continue
        if line[0] in {" ", "\t"}:
            if last_field is None:
                raise AptDenied("apt Packages metadata is malformed", status_code=502)
            fields[last_field] = fields[last_field] + "\n" + line.strip()
            continue
        if ":" not in line:
            raise AptDenied("apt Packages metadata is malformed", status_code=502)
        key, value = line.split(":", 1)
        key = key.strip()
        if not re.match(r"^[A-Za-z0-9-]+$", key):
            raise AptDenied("apt Packages metadata is malformed", status_code=502)
        fields[key] = value.strip()
        last_field = key
    finish()
    return packages
