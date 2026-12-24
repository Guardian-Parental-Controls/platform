"""Ed25519 signing and verification compatible with the supervisor catalogue.

This module deliberately implements its own small crypto and canonicalization
helpers instead of importing ``guardian_supervisor``. The signed payload and
manifest schema match supervisor's
``guardian-workspace-image-catalogue-v1`` format byte-for-byte.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .errors import ConfigError, SignatureError
from .fsutils import atomic_write_text, check_private_mode, ensure_regular_file

CATALOGUE_FORMAT = 'guardian-workspace-image-catalogue-v1'
IMAGE_ID_PATTERN = re.compile(r'^sha256:[0-9a-f]{64}$')
KEY_ID_PATTERN = re.compile(r'^[A-Za-z0-9._-]{1,64}$')


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def b64decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise SignatureError('Base64 value must be a string.')
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise SignatureError('Invalid base64 encoding.') from exc


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def catalogue_signature_payload(key_id: str, entries: dict[str, str]) -> bytes:
    """Canonical signed bytes; must match supervisor.images.catalogue_signature_payload."""
    return canonical_json({
        'format': CATALOGUE_FORMAT,
        'key_id': key_id,
        'catalogue': entries,
    }).encode('utf-8')


def validate_entries(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise ConfigError('Image catalogue entries must be a JSON object.')
    entries: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or len(key) > 120 or '@' not in key:
            raise ConfigError('Image catalogue keys must be profile@version strings.')
        if not isinstance(value, str) or not IMAGE_ID_PATTERN.match(value):
            raise ConfigError('Image catalogue values must be local image IDs like sha256:<64 hex>.')
        entries[key] = value
    return entries


def sign_payload(private_key: Ed25519PrivateKey, payload: bytes) -> str:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SignatureError('Signing key must be an Ed25519 private key.')
    return b64encode(private_key.sign(payload))


def verify_signature(public_key_b64_text: str, payload: bytes, signature_b64: str) -> bool:
    try:
        raw_key = b64decode(public_key_b64_text)
        raw_signature = b64decode(signature_b64)
        public_key = Ed25519PublicKey.from_public_bytes(raw_key)
        public_key.verify(raw_signature, payload)
        return True
    except (InvalidSignature, ValueError, SignatureError, TypeError):
        return False


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64encode(raw)


def key_id_for(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return 'img-' + sha256_hex(raw)[:16]


def load_or_create_signing_key(path: str | os.PathLike[str]) -> Ed25519PrivateKey:
    """Load a private Ed25519 key PEM, creating it with mode 0600 when absent."""
    key_path = Path(path)
    if key_path.is_symlink():
        raise ConfigError('Signing key path must be a regular file, not a symlink.')
    if key_path.exists():
        if not key_path.is_file():
            raise ConfigError('Signing key path must be a regular file, not a symlink.')
        check_private_mode(key_path, label='Signing key file')
        try:
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        except Exception as exc:
            raise ConfigError('Could not read the signing key.') from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ConfigError('The signing key must be Ed25519.')
        return key

    if key_path.parent.is_symlink():
        raise ConfigError('Signing key directory must not be a symlink.')
    try:
        key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(key_path.parent, 0o700)
    except OSError as exc:
        raise ConfigError('Could not prepare the signing key directory.') from exc
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(key_path, flags, 0o600)
    except FileExistsError:
        return load_or_create_signing_key(key_path)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(pem)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key


def load_signing_key(path: str | os.PathLike[str]) -> Ed25519PrivateKey:
    """Load an existing private signing key without creating one."""
    key_path = ensure_regular_file(path, label='Signing key file')
    check_private_mode(key_path, label='Signing key file')
    try:
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except Exception as exc:
        raise ConfigError('Could not read the signing key.') from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigError('The signing key must be Ed25519.')
    return key


def load_trusted_keys(path: str | os.PathLike[str]) -> dict[str, str]:
    """Load and validate the local trusted Ed25519 public key map (mode 0600)."""
    file_path = ensure_regular_file(path, label='Trusted image catalogue key file')
    check_private_mode(file_path, label='Trusted image catalogue key file')
    try:
        raw = json.loads(file_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ConfigError('Trusted image catalogue key file is not valid JSON.') from exc
    if not isinstance(raw, dict) or not raw:
        raise ConfigError('Trusted image catalogue key file must contain at least one key.')
    keys: dict[str, str] = {}
    for key_id, public_key in raw.items():
        if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
            raise ConfigError('Trusted key ids must match the catalogue key id format.')
        if not isinstance(public_key, str):
            raise ConfigError('Trusted public keys must be base64 strings.')
        try:
            raw_key = b64decode(public_key)
            if len(raw_key) != 32:
                raise ValueError('wrong key length')
            Ed25519PublicKey.from_public_bytes(raw_key)
        except Exception as exc:
            raise ConfigError('Trusted public keys must be raw 32-byte Ed25519 keys in base64.') from exc
        keys[key_id] = public_key
    return keys


def write_trusted_keys(path: str | os.PathLike[str], keys: dict[str, str]) -> Path:
    if not isinstance(keys, dict) or not keys:
        raise ConfigError('Trusted image catalogue key map must contain at least one key.')
    text = json.dumps(keys, sort_keys=True, indent=2) + '\n'
    return atomic_write_text(path, text, mode=0o600, label='Trusted image catalogue key file')


def generate_keypair(
    key_file: str | os.PathLike[str],
    trusted_keys_file: str | os.PathLike[str],
    *,
    key_id: str | None = None,
) -> dict[str, str]:
    """Create/load a signing key and merge its public key into the trusted map."""
    key = load_or_create_signing_key(key_file)
    resolved_key_id = key_id if key_id is not None else key_id_for(key)
    if not isinstance(resolved_key_id, str) or not KEY_ID_PATTERN.match(resolved_key_id):
        raise ConfigError('Catalogue key_id may contain letters, numbers, dots, underscores and hyphens only.')
    trusted_path = Path(trusted_keys_file)
    if trusted_path.is_symlink():
        raise ConfigError('Trusted image catalogue key file must be a regular file, not a symlink.')
    keys: dict[str, str] = {}
    if trusted_path.exists():
        keys = load_trusted_keys(trusted_path)
    keys[resolved_key_id] = public_key_b64(key)
    write_trusted_keys(trusted_path, keys)
    return {
        'key_id': resolved_key_id,
        'key_file': os.fspath(key_file),
        'trusted_keys': os.fspath(trusted_keys_file),
        'public_key': keys[resolved_key_id],
    }


def ensure_trusted_signing_key(
    key_id: str,
    private_key: Ed25519PrivateKey,
    trusted_keys: dict[str, str],
) -> None:
    """Refuse a signing key whose id is absent or does not match trusted keys."""
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
        raise SignatureError('Catalogue key_id may contain letters, numbers, dots, underscores and hyphens only.')
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SignatureError('Catalogue signing key must be an Ed25519 private key.')
    trusted = trusted_keys.get(key_id)
    if trusted is None:
        raise SignatureError('Catalogue signing key id is not present in the trusted keys map.')
    if trusted != public_key_b64(private_key):
        raise SignatureError('Catalogue private key does not match the trusted public key for this key_id.')


def create_signed_manifest(entries: dict[str, str], key_id: str, private_key: Ed25519PrivateKey) -> dict[str, Any]:
    entries = validate_entries(entries)
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
        raise ConfigError('Catalogue key_id may contain letters, numbers, dots, underscores and hyphens only.')
    payload = catalogue_signature_payload(key_id, entries)
    return {
        'format': CATALOGUE_FORMAT,
        'key_id': key_id,
        'catalogue': entries,
        'signature': sign_payload(private_key, payload),
    }


def verify_manifest(manifest: Any, trusted_keys: dict[str, str]) -> dict[str, str]:
    if not isinstance(manifest, dict) or manifest.get('format') != CATALOGUE_FORMAT:
        raise SignatureError('Signed catalogue must use format guardian-workspace-image-catalogue-v1.')
    entries = validate_entries(manifest.get('catalogue'))
    key_id = manifest.get('key_id')
    signature = manifest.get('signature')
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
        raise SignatureError('Signed catalogue key_id is invalid.')
    if not isinstance(signature, str) or not signature:
        raise SignatureError('Signed catalogue is missing its signature.')
    trusted = trusted_keys.get(key_id)
    if trusted is None:
        raise SignatureError('Signed catalogue was signed by a key that is not locally trusted.')
    if not verify_signature(trusted, catalogue_signature_payload(key_id, entries), signature):
        raise SignatureError('Signed catalogue signature is invalid (manifest was tampered with or key mismatched).')
    return entries


def verify_manifest_file(
    manifest_path: str | os.PathLike[str],
    trusted_keys_path: str | os.PathLike[str],
) -> tuple[dict[str, Any], dict[str, str]]:
    path = ensure_regular_file(manifest_path, label='Signed catalogue')
    keys = load_trusted_keys(trusted_keys_path)
    try:
        manifest = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, ValueError) as exc:
        raise SignatureError('Signed catalogue is not valid JSON.') from exc
    entries = verify_manifest(manifest, keys)
    return manifest, entries
