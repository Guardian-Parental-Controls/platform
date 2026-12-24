"""Guardian Ed25519 provenance attestations for mirrored OCI artifacts.

This is a Guardian-specific attestation format, not Sigstore/cosign and not
Docker Content Trust/Notary. The signed payload is canonical JSON (sorted keys,
compact separators) of every document field except ``signature``.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .errors import ConfigError, ProvenanceError, ValidationError
from .util import (
    canonical_json_bytes,
    digest_bytes,
    strict_json_loads,
    validate_digest,
    validate_repository,
)

PROVENANCE_FORMAT = "guardian-registry-provenance-v1"
PROVENANCE_ARTIFACT_TYPE = "application/vnd.guardian.provenance.v1+json"
PROVENANCE_ANNOTATION = "dev.guardian.provenance.digest"
OCI_EMPTY_CONFIG_MEDIA_TYPE = "application/vnd.oci.empty.v1+json"
OCI_EMPTY_CONFIG_BYTES = b"{}"
OCI_EMPTY_CONFIG_DIGEST = digest_bytes(OCI_EMPTY_CONFIG_BYTES)

MAX_TRUSTED_KEYS_FILE_BYTES = 1024 * 1024
MAX_LAYERS = 4096
MAX_SIGNATURE_CHARS = 512
MAX_TEXT = 512

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

_REQUIRED_FIELDS = frozenset(
    {
        "format",
        "image",
        "repository",
        "reference",
        "manifest_digest",
        "config_digest",
        "layers",
        "sbom_digest",
        "base_image_digest",
        "builder",
        "source_identity",
        "created_at",
        "recipe_digest",
        "key_id",
        "signature",
    }
)


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    public_key: Ed25519PublicKey


def _decode_b64_strict(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
        raise ConfigError("invalid base64 in trusted public key") from exc


def _parse_public_key(value: Any) -> Ed25519PublicKey:
    if not isinstance(value, str) or not value or len(value) > 16_384:
        raise ConfigError("trusted public key must be a base64 or PEM string")
    stripped = value.strip()
    if stripped.startswith("-----BEGIN PUBLIC KEY-----"):
        try:
            key = serialization.load_pem_public_key(stripped.encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError) as exc:
            raise ConfigError("invalid PEM public key") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise ConfigError("trusted public key must be Ed25519")
        return key
    raw = _decode_b64_strict("".join(stripped.split()))
    if len(raw) != 32:
        raise ConfigError("raw Ed25519 public key must be exactly 32 bytes")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise ConfigError("invalid Ed25519 public key bytes") from exc


def parse_trusted_key_entries(entries: Any) -> tuple[TrustedKey, ...]:
    """Parse ``[{"key_id": ..., "public_key": ...}, ...]`` entries."""

    if not isinstance(entries, list) or not entries:
        raise ConfigError("trusted keys must be a non-empty list")
    if len(entries) > 128:
        raise ConfigError("too many trusted keys")
    seen: dict[str, TrustedKey] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ConfigError("trusted key entry must be an object")
        allowed = {"key_id", "public_key", "algorithm"}
        if set(entry) - allowed or "key_id" not in entry or "public_key" not in entry:
            raise ConfigError("trusted key entry has missing or unexpected fields")
        key_id = entry["key_id"]
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise ConfigError("trusted key_id is invalid")
        if "algorithm" in entry and entry["algorithm"] not in {"ed25519", "Ed25519"}:
            raise ConfigError("trusted key algorithm must be ed25519")
        if key_id in seen:
            raise ConfigError(f"duplicate trusted key_id: {key_id}")
        seen[key_id] = TrustedKey(key_id=key_id, public_key=_parse_public_key(entry["public_key"]))
    return tuple(seen[key_id] for key_id in sorted(seen))


def inspect_trusted_keys_file(path: str | os.PathLike[str]) -> Path:
    """Validate that a trusted-keys file is a plain, owner-only regular file."""

    path = Path(path)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ConfigError(f"trusted keys file cannot be read: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ConfigError("trusted keys file must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError("trusted keys file must be a regular file")
    if st.st_size > MAX_TRUSTED_KEYS_FILE_BYTES:
        raise ConfigError("trusted keys file is too large")
    if st.st_mode & 0o077:
        raise ConfigError("trusted keys file must not be accessible by group or others (chmod 600/400)")
    return path


def load_trusted_keys(path: str | os.PathLike[str]) -> dict[str, TrustedKey]:
    path = inspect_trusted_keys_file(path)
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_TRUSTED_KEYS_FILE_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"trusted keys file cannot be read: {exc.strerror or exc}") from exc
    try:
        parsed = strict_json_loads(data, max_bytes=MAX_TRUSTED_KEYS_FILE_BYTES, max_depth=8, what="trusted keys")
    except ValidationError as exc:
        raise ConfigError(f"trusted keys file is not valid JSON: {exc.message}") from exc
    if isinstance(parsed, dict):
        if set(parsed) != {"keys"}:
            raise ConfigError("trusted keys JSON object must contain only 'keys'")
        entries = parsed["keys"]
    else:
        entries = parsed
    keys = parse_trusted_key_entries(entries)
    return {key.key_id: key for key in keys}


def coerce_trusted_keys(
    trusted_keys: (
        Mapping[str, TrustedKey]
        | Iterable[TrustedKey]
        | str
        | os.PathLike[str]
        | None
    ),
) -> dict[str, TrustedKey]:
    if trusted_keys is None:
        raise ProvenanceError("provenance_untrusted", "no trusted provenance keys are configured")
    if isinstance(trusted_keys, (str, os.PathLike)):
        try:
            return load_trusted_keys(trusted_keys)
        except ConfigError as exc:
            raise ProvenanceError("provenance_untrusted", exc.message) from exc
    if isinstance(trusted_keys, Mapping):
        result: dict[str, TrustedKey] = {}
        for key_id, key in trusted_keys.items():
            if isinstance(key, TrustedKey):
                if key.key_id != key_id:
                    raise ProvenanceError("provenance_untrusted", "trusted key mapping key_id mismatch")
                result[key_id] = key
            elif isinstance(key, Ed25519PublicKey):
                result[key_id] = TrustedKey(key_id=key_id, public_key=key)
            else:
                raise ProvenanceError("provenance_untrusted", "unsupported trusted key entry")
        return result
    try:
        items = list(trusted_keys)
    except TypeError as exc:
        raise ProvenanceError("provenance_untrusted", "unsupported trusted keys value") from exc
    result = {}
    for key in items:
        if not isinstance(key, TrustedKey):
            raise ProvenanceError("provenance_untrusted", "unsupported trusted key entry")
        if key.key_id in result:
            raise ProvenanceError("provenance_untrusted", "duplicate trusted key_id")
        result[key.key_id] = key
    if not result:
        raise ProvenanceError("provenance_untrusted", "no trusted provenance keys are configured")
    return result


def _validate_text(value: Any, field: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > MAX_TEXT:
        raise ProvenanceError("provenance_invalid", f"provenance field {field} is invalid")
    if not allow_empty and not value.strip():
        raise ProvenanceError("provenance_invalid", f"provenance field {field} is empty")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ProvenanceError("provenance_invalid", f"provenance field {field} contains control characters")
    return value


def _validate_layer_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > MAX_LAYERS:
        raise ProvenanceError("provenance_invalid", "provenance layers must be a bounded list")
    result: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"digest", "size"}:
            raise ProvenanceError("provenance_invalid", "provenance layer entries require digest and size")
        digest = item["digest"]
        size = item["size"]
        if not isinstance(digest, str) or len(digest) != 71 or not digest.startswith("sha256:"):
            raise ProvenanceError("provenance_invalid", "provenance layer digest is invalid")
        try:
            validate_digest(digest, "layer digest")
        except ValidationError as exc:
            raise ProvenanceError("provenance_invalid", exc.message) from exc
        if isinstance(size, bool) or not isinstance(size, int) or not (0 <= size <= 2**63 - 1):
            raise ProvenanceError("provenance_invalid", "provenance layer size is invalid")
        result.append({"digest": digest, "size": size})
    return result


def _validate_digest_field(value: Any, field: str, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return ""
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise ProvenanceError("provenance_invalid", f"provenance field {field} must be a sha256 digest")
    try:
        return validate_digest(value, field)
    except ValidationError as exc:
        raise ProvenanceError("provenance_invalid", exc.message) from exc


def _validate_created_at(value: Any) -> str:
    if not isinstance(value, str) or not (1 <= len(value) <= 64):
        raise ProvenanceError("provenance_invalid", "created_at must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProvenanceError("provenance_invalid", "created_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ProvenanceError("provenance_invalid", "created_at must include a timezone")
    return value


def normalize_provenance_payload(document: Any) -> dict[str, Any]:
    """Validate document fields and return the unsigned canonical payload."""

    if not isinstance(document, dict):
        raise ProvenanceError("provenance_invalid", "provenance document must be a JSON object")
    allowed = _REQUIRED_FIELDS
    missing = allowed - set(document)
    if missing:
        raise ProvenanceError("provenance_invalid", f"provenance document is missing fields: {sorted(missing)}")
    extra = set(document) - allowed
    if extra:
        raise ProvenanceError("provenance_invalid", f"provenance document has unexpected fields: {sorted(extra)}")
    if document["format"] != PROVENANCE_FORMAT:
        raise ProvenanceError("provenance_invalid", "unsupported provenance format")
    repository = document["repository"]
    if not isinstance(repository, str):
        raise ProvenanceError("provenance_invalid", "provenance repository is invalid")
    try:
        validate_repository(repository)
    except ValidationError as exc:
        raise ProvenanceError("provenance_invalid", exc.message) from exc
    reference = _validate_text(document["reference"], "reference", allow_empty=True)
    if len(reference) > 256:
        raise ProvenanceError("provenance_invalid", "provenance reference is too long")
    image = _validate_text(document["image"], "image")
    manifest_digest = _validate_digest_field(document["manifest_digest"], "manifest_digest")
    config_digest = _validate_digest_field(document["config_digest"], "config_digest", allow_empty=True)
    layers = _validate_layer_list(document["layers"])
    sbom_digest = _validate_digest_field(document["sbom_digest"], "sbom_digest")
    base_image_digest = _validate_digest_field(document["base_image_digest"], "base_image_digest")
    builder = _validate_text(document["builder"], "builder")
    source_identity = _validate_text(document["source_identity"], "source_identity")
    created_at = _validate_created_at(document["created_at"])
    recipe_digest = _validate_digest_field(document["recipe_digest"], "recipe_digest")
    key_id = document["key_id"]
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise ProvenanceError("provenance_invalid", "provenance key_id is invalid")
    signature = document["signature"]
    if not isinstance(signature, str) or not (1 <= len(signature) <= MAX_SIGNATURE_CHARS):
        raise ProvenanceError("provenance_invalid", "provenance signature is invalid")
    payload = {field: document[field] for field in sorted(allowed - {"signature"})}
    return {
        "format": PROVENANCE_FORMAT,
        "image": image,
        "repository": repository,
        "reference": reference,
        "manifest_digest": manifest_digest,
        "config_digest": config_digest,
        "layers": layers,
        "sbom_digest": sbom_digest,
        "base_image_digest": base_image_digest,
        "builder": builder,
        "source_identity": source_identity,
        "created_at": created_at,
        "recipe_digest": recipe_digest,
        "key_id": key_id,
        "payload": payload,
        "signature": signature,
    }


def provenance_payload_bytes(document: Mapping[str, Any]) -> bytes:
    normalized = normalize_provenance_payload(dict(document))
    return canonical_json_bytes(normalized["payload"])


def provenance_digest(document: Mapping[str, Any]) -> str:
    """Digest of the canonical full document (including signature)."""

    return digest_bytes(canonical_json_bytes(dict(document)))


def create_signed_provenance(
    private_key: Ed25519PrivateKey,
    *,
    key_id: str,
    repository: str,
    reference: str,
    manifest_digest: str,
    config_digest: str,
    layers: Iterable[Mapping[str, Any]],
    sbom_digest: str,
    base_image_digest: str,
    builder: str,
    source_identity: str,
    recipe_digest: str,
    created_at: str | None = None,
    image: str | None = None,
) -> dict[str, Any]:
    """Create and sign a Guardian registry provenance document."""

    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    layer_list = []
    for item in layers:
        if not isinstance(item, Mapping) or "digest" not in item or "size" not in item:
            raise ProvenanceError("provenance_invalid", "layers must contain digest and size")
        layer_list.append({"digest": item["digest"], "size": item["size"]})
    if created_at is None:
        created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if image is None:
        image = f"{repository}@{manifest_digest}" if not reference else f"{repository}:{reference}"
    unsigned = {
        "format": PROVENANCE_FORMAT,
        "image": image,
        "repository": repository,
        "reference": reference,
        "manifest_digest": manifest_digest,
        "config_digest": config_digest,
        "layers": layer_list,
        "sbom_digest": sbom_digest,
        "base_image_digest": base_image_digest,
        "builder": builder,
        "source_identity": source_identity,
        "created_at": created_at,
        "recipe_digest": recipe_digest,
        "key_id": key_id,
        "signature": "AA==",  # placeholder validated then replaced below
    }
    normalized = normalize_provenance_payload(unsigned)
    payload_bytes = canonical_json_bytes(normalized["payload"])
    signature = private_key.sign(payload_bytes)
    document = dict(normalized["payload"])
    document["signature"] = base64.b64encode(signature).decode("ascii")
    return document


def verify_provenance(
    document: Any,
    trusted_keys: Mapping[str, TrustedKey]
    | Iterable[TrustedKey]
    | str
    | os.PathLike[str]
    | None,
    *,
    expected_manifest_digest: str | None = None,
    expected_config_digest: str | None = None,
    expected_layers: Iterable[Mapping[str, Any]] | None = None,
    expected_repository: str | None = None,
    expected_reference: str | None = None,
) -> dict[str, Any]:
    """Verify signature and field bindings. Returns the normalized payload."""

    normalized = normalize_provenance_payload(document)
    keys = coerce_trusted_keys(trusted_keys)
    key = keys.get(normalized["key_id"])
    if key is None:
        raise ProvenanceError("provenance_untrusted", "provenance key_id is not trusted")
    try:
        signature = base64.b64decode(normalized["signature"].encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
        raise ProvenanceError("provenance_invalid", "provenance signature is not valid base64") from exc
    if len(signature) != 64:
        raise ProvenanceError("provenance_invalid", "provenance signature must be 64 bytes")
    payload_bytes = canonical_json_bytes(normalized["payload"])
    try:
        key.public_key.verify(signature, payload_bytes)
    except InvalidSignature as exc:
        raise ProvenanceError("provenance_invalid", "provenance signature verification failed") from exc

    if expected_manifest_digest is not None:
        if normalized["manifest_digest"] != expected_manifest_digest:
            raise ProvenanceError("provenance_mismatch", "provenance manifest digest does not match")
    if expected_repository is not None:
        if normalized["repository"] != expected_repository:
            raise ProvenanceError("provenance_mismatch", "provenance repository does not match")
    if expected_reference is not None:
        if normalized["reference"] != expected_reference:
            raise ProvenanceError("provenance_mismatch", "provenance reference does not match")
    if expected_config_digest is not None:
        if normalized["config_digest"] != expected_config_digest:
            raise ProvenanceError("provenance_mismatch", "provenance config digest does not match")
    if expected_layers is not None:
        raw_expected = []
        for item in expected_layers:
            if not isinstance(item, Mapping) or "digest" not in item or "size" not in item:
                raise ProvenanceError("provenance_invalid", "expected layer descriptors are invalid")
            raw_expected.append({"digest": item["digest"], "size": item["size"]})
        wanted = _validate_layer_list(raw_expected)
        if normalized["layers"] != wanted:
            raise ProvenanceError("provenance_mismatch", "provenance layer descriptors do not match")
    return normalized["payload"]


def build_provenance_referrer_manifest(
    *,
    provenance_blob_digest: str,
    provenance_blob_size: int,
    subject_manifest_digest: str,
    subject_manifest_size: int,
    subject_media_type: str,
    subject_artifact_type: str | None = None,
    annotations: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build an OCI image-manifest-form referrer artifact for a provenance blob."""

    validate_digest(provenance_blob_digest, "provenance blob digest")
    validate_digest(subject_manifest_digest, "subject manifest digest")
    manifest: dict[str, Any] = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": PROVENANCE_ARTIFACT_TYPE,
        "config": {
            "mediaType": OCI_EMPTY_CONFIG_MEDIA_TYPE,
            "digest": OCI_EMPTY_CONFIG_DIGEST,
            "size": len(OCI_EMPTY_CONFIG_BYTES),
        },
        "layers": [
            {
                "mediaType": PROVENANCE_ARTIFACT_TYPE,
                "digest": provenance_blob_digest,
                "size": provenance_blob_size,
            }
        ],
        "subject": {
            "mediaType": subject_media_type,
            "digest": subject_manifest_digest,
            "size": subject_manifest_size,
        },
    }
    if subject_artifact_type:
        manifest["subject"]["artifactType"] = subject_artifact_type
    if annotations:
        manifest["annotations"] = dict(annotations)
    return manifest
