"""Local security primitives shared with the control-plane audit format."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .errors import ConfigError, SupervisorError

GENESIS_HASH = '0' * 64
PUBLIC_ID_PATTERN = re.compile(r'^ws_[A-Za-z0-9_-]{12,32}$')
IMAGE_ID_PATTERN = re.compile(r'^sha256:[0-9a-f]{64}$')
SHA256_PATTERN = re.compile(r'^[0-9a-f]{64}$')
KEY_ID_PATTERN = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
EVENT_ID_PATTERN = re.compile(r'^[A-Za-z0-9_.-]{1,80}$')


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def isoformat_z(value: datetime) -> str:
    return ensure_utc(value).isoformat().replace('+00:00', 'Z')


def parse_iso_datetime(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError('timestamp is required')
    parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('timestamp must include a timezone')
    return parsed.astimezone(timezone.utc)


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def generate_event_id() -> str:
    return f'sup_{secrets.token_hex(12)}'


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def b64decode(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise ConfigError('Invalid base64 encoding.') from exc


def load_or_create_signing_key(path):
    """Load an Ed25519 private key or create one with mode 0600."""
    from pathlib import Path

    key_path = Path(path)
    if key_path.exists():
        if key_path.is_symlink() or not key_path.is_file():
            raise ConfigError('Signing key path must be a regular file, not a symlink.')
        mode = key_path.stat().st_mode & 0o777
        if mode & 0o077:
            raise ConfigError('Signing key file must not be readable by other users (mode 0600).')
        try:
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        except Exception as exc:
            raise ConfigError('Could not read the supervisor signing key.') from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ConfigError('The supervisor signing key must be Ed25519.')
        return key

    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(key_path.parent, 0o700)
    except OSError:
        pass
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
    return key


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
    return 'sup-' + sha256_hex(raw)[:16]


def sign_payload(private_key: Ed25519PrivateKey, payload: bytes) -> str:
    return b64encode(private_key.sign(payload))


def verify_signature(public_key_b64_text: str, payload: bytes, signature_b64: str) -> bool:
    try:
        public_key = Ed25519PublicKey.from_public_bytes(b64decode(public_key_b64_text))
        public_key.verify(b64decode(signature_b64), payload)
        return True
    except (InvalidSignature, ValueError, SupervisorError):
        return False


def load_control_trusted_keys(path):
    """Load and validate control-plane bootstrap signing trust keys."""
    key_path = Path(path)
    try:
        info = key_path.lstat()
    except OSError as exc:
        raise ConfigError('Control-plane trusted keys file could not be read.') from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ConfigError('Control-plane trusted keys file must be a regular file, not a symlink.')
    if info.st_mode & 0o022:
        raise ConfigError('Control-plane trusted keys file must not be writable by group or others.')
    try:
        raw = json.loads(key_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ConfigError('Control-plane trusted keys file is not valid JSON.') from exc
    if not isinstance(raw, dict) or not raw:
        raise ConfigError('Control-plane trusted keys file must map key ids to public keys.')
    trusted = {}
    for key_id, public_key in raw.items():
        if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
            raise ConfigError('Control-plane trusted key id has an invalid format.')
        if not isinstance(public_key, str):
            raise ConfigError('Control-plane trusted public key must be text.')
        try:
            decoded = base64.b64decode(public_key, validate=True)
        except Exception as exc:
            raise ConfigError('Control-plane trusted public key is not valid base64.') from exc
        if len(decoded) != 32:
            raise ConfigError('Control-plane trusted public key must be a raw 32-byte Ed25519 key.')
        trusted[key_id] = base64.b64encode(decoded).decode('ascii')
    return trusted
