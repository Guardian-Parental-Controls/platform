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

from .errors import BoundaryError, ConfigError, SupervisorError

GENESIS_HASH = '0' * 64
PUBLIC_ID_PATTERN = re.compile(r'^ws_[A-Za-z0-9_-]{12,32}$')
IMAGE_ID_PATTERN = re.compile(r'^sha256:[0-9a-f]{64}$')
SHA256_PATTERN = re.compile(r'^[0-9a-f]{64}$')
KEY_ID_PATTERN = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
EVENT_ID_PATTERN = re.compile(r'^[A-Za-z0-9_.-]{1,80}$')

# Independently duplicated from the control plane's fixed invariant map. The
# supervisor refuses to run if the control plane declares a weakened boundary.
REQUIRED_BOUNDARY = {
    'host_home_mounted': False,
    'host_device_access': False,
    'container_socket': False,
    'lan_access': False,
    'metadata_access': False,
    'direct_registry_egress': False,
    'package_gate_required': True,
    'gpu_access': False,
    'usb_access': False,
    'privilege_escalation': False,
    'raw_sockets': False,
    'nested_virtualization': False,
    'public_network_bypass': False,
}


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


def _check_private_posix_file(path: Path, field: str, *, forbid_group_writable: bool = False):
    try:
        info = path.lstat()
    except OSError as exc:
        raise ConfigError(f'{field} could not be read.') from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ConfigError(f'{field} must be a regular file, not a symlink.')
    # Windows does not expose POSIX permission bits through stat. The best
    # available cross-platform protection there is the local profile ACL; the
    # mode checks below apply where the host mode bits are meaningful.
    if os.name != 'nt':
        if forbid_group_writable:
            if info.st_mode & 0o022:
                raise ConfigError(f'{field} must not be writable by group or others.')
        elif info.st_mode & 0o077:
            raise ConfigError(f'{field} must be private (mode 0600).')
    return info


def load_or_create_signing_key(path):
    """Load an Ed25519 private key or create one with mode 0600."""
    key_path = Path(path)
    if key_path.exists() or key_path.is_symlink():
        _check_private_posix_file(key_path, 'Signing key file')
        try:
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        except Exception as exc:
            raise ConfigError('Could not read the supervisor signing key.') from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ConfigError('The supervisor signing key must be Ed25519.')
        return key

    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != 'nt':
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
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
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
    _check_private_posix_file(
        key_path,
        'Control-plane trusted keys file',
        forbid_group_writable=True,
    )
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
        try:
            Ed25519PublicKey.from_public_bytes(decoded)
        except ValueError as exc:
            raise ConfigError('Control-plane trusted public key is not a valid Ed25519 key.') from exc
        trusted[key_id] = base64.b64encode(decoded).decode('ascii')
    return trusted


def bootstrap_signature_payload(bootstrap: dict) -> bytes:
    """Canonical JSON of a bootstrap without its ``control_signature`` field."""
    unsigned = {key: value for key, value in bootstrap.items() if key != 'control_signature'}
    return canonical_json(unsigned).encode('utf-8')


def verify_bootstrap_control_signature(bootstrap, trusted_keys):
    """Verify the control-plane signature using locally pinned trust keys.

    This matches the server algorithm exactly: Ed25519 signature over canonical
    JSON of the bootstrap object with ``control_signature`` removed. Raises
    ``BoundaryError`` on any malformed, untrusted or tampered record.
    """
    if not isinstance(trusted_keys, dict) or not trusted_keys:
        raise BoundaryError('No trusted control-plane signing keys are configured.')
    if not isinstance(bootstrap, dict):
        raise BoundaryError('Control-plane bootstrap is invalid.')
    signature_block = bootstrap.get('control_signature')
    if not isinstance(signature_block, dict):
        raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
    if signature_block.get('algorithm') != 'ed25519':
        raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
    key_id = signature_block.get('key_id')
    if not isinstance(key_id, str) or key_id not in trusted_keys:
        raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
    trusted_public_key = trusted_keys[key_id]
    supplied_public_key = signature_block.get('public_key')
    if supplied_public_key is not None and supplied_public_key != trusted_public_key:
        raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
    signature = signature_block.get('signature')
    if not isinstance(signature, str):
        raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
    payload = bootstrap_signature_payload(bootstrap)
    if not verify_signature(trusted_public_key, payload, signature):
        raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
    return True


def validate_required_boundary(boundary):
    if not isinstance(boundary, dict):
        raise BoundaryError('Control plane did not provide the fixed isolation boundary.')
    for key, expected in REQUIRED_BOUNDARY.items():
        if boundary.get(key) is not expected:
            raise BoundaryError(
                f'The declared isolation boundary is not acceptable ({key} must be {str(expected).lower()}).',
            )
    return True
