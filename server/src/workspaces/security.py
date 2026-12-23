"""Small security helpers shared by the workspace control plane and its gates."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

GENESIS_HASH = '0' * 64
SUPERVISOR_TOKEN_PREFIX = 'gws_sup_'
PUBLIC_ID_PATTERN = re.compile(r'^ws_[A-Za-z0-9_-]{12,32}$')
KEY_ID_PATTERN = re.compile(r'^[A-Za-z0-9._-]{1,64}$')


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def isoformat_z(value: datetime) -> str:
    return ensure_utc(value).isoformat().replace('+00:00', 'Z')


def parse_iso_datetime(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError('timestamp is required')
    normalized = value.strip()
    if normalized.endswith('Z'):
        normalized = normalized[:-1] + '+00:00'
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError('timestamp must include a timezone')
    return parsed.astimezone(timezone.utc)


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def sha256_hex(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode('utf-8')
    return hashlib.sha256(value).hexdigest()


def generate_workspace_public_id() -> str:
    return 'ws_' + secrets.token_urlsafe(12)


def generate_supervisor_token() -> str:
    return SUPERVISOR_TOKEN_PREFIX + secrets.token_urlsafe(32)


def generate_event_id(prefix: str = 'evt') -> str:
    return f'{prefix}_{secrets.token_hex(12)}'


def hash_supervisor_token(token: str) -> str:
    return sha256_hex(token or '')


def verify_supervisor_token(token_hash: str, token: str) -> bool:
    if not token_hash or not isinstance(token, str) or not token.startswith(SUPERVISOR_TOKEN_PREFIX):
        return False
    return hmac.compare_digest(token_hash, hash_supervisor_token(token))


def normalize_ed25519_public_key(public_key_b64: str) -> tuple[str, bytes]:
    """Validate and return (canonical base64, raw 32-byte key)."""
    if not isinstance(public_key_b64, str):
        raise ValueError('public key must be base64 text')
    try:
        raw = base64.b64decode(public_key_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError('public key is not valid base64') from exc
    if len(raw) != 32:
        raise ValueError('public key must be a 32-byte Ed25519 key')
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise ValueError('public key is not a valid Ed25519 key') from exc
    return base64.b64encode(raw).decode('ascii'), raw


def verify_ed25519_signature(public_key_b64: str, payload: bytes, signature_b64: str) -> bool:
    try:
        key_b64, raw_key = normalize_ed25519_public_key(public_key_b64)
        if key_b64 != (public_key_b64 or '').strip():
            public_key_b64 = key_b64
        signature = base64.b64decode((signature_b64 or '').strip(), validate=True)
        Ed25519PublicKey.from_public_bytes(raw_key).verify(signature, payload)
        return True
    except (InvalidSignature, ValueError, binascii.Error, TypeError):
        return False
