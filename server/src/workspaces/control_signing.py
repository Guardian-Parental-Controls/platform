"""Control-plane Ed25519 signing for supervisor bootstrap/policy records.

The control plane signs every supervisor state/bootstrap response so a
supervisor can verify policy offline from its local cache and reject tampered
cache rows. The key is local to the Guardian server instance and never leaves
the host.
"""

from __future__ import annotations

import base64
import fcntl
import os
import stat
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.workspaces.security import canonical_json, sha256_hex

KEY_FILENAME = 'control_signing_key.pem'
ENV_KEY_PATH = 'GUARDIAN_CONTROL_SIGNING_KEY_FILE'
SIGNATURE_FIELD = 'control_signature'
KEY_PREFIX = 'cp-'
_CACHE = {}


class ControlSigningError(RuntimeError):
    pass


def default_key_path(instance_path=None) -> Path:
    override = os.environ.get(ENV_KEY_PATH)
    if override:
        return Path(override)
    if instance_path:
        return Path(instance_path) / KEY_FILENAME
    from flask import current_app, has_app_context

    if has_app_context():
        return Path(current_app.instance_path) / KEY_FILENAME
    return Path(__file__).resolve().parents[2] / 'instance' / KEY_FILENAME


def _ensure_private_file(path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise ControlSigningError('Control signing key could not be opened safely.') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ControlSigningError('Control signing key must be a regular file.')
        if info.st_uid != os.geteuid():
            raise ControlSigningError('Control signing key must be owned by this server user.')
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 64)
        if len(raw) == 0:
            key = Ed25519PrivateKey.generate()
            raw = key.private_bytes_raw()
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, raw)
            os.fsync(fd)
        elif len(raw) != 32:
            raise ControlSigningError('Control signing key file has an invalid length.')
        os.fchmod(fd, 0o600)
        return path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def load_or_create_control_key(instance_path=None):
    path = default_key_path(instance_path)
    cached = _CACHE.get(str(path))
    if cached is not None:
        return cached
    _ensure_private_file(path)
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ControlSigningError('Control signing key could not be read.') from exc
    if len(raw) != 32:
        raise ControlSigningError('Control signing key file has an invalid length.')
    key = Ed25519PrivateKey.from_private_bytes(raw)
    public_raw = key.public_key().public_bytes_raw()
    public_b64 = base64.b64encode(public_raw).decode('ascii')
    key_id = KEY_PREFIX + sha256_hex(public_raw)[:16]
    result = {'private_key': key, 'public_key': public_b64, 'key_id': key_id, 'path': str(path)}
    _CACHE[str(path)] = result
    return result


def bootstrap_signature_payload(bootstrap: dict) -> bytes:
    payload = {key: value for key, value in bootstrap.items() if key != SIGNATURE_FIELD}
    return canonical_json(payload).encode('utf-8')


def sign_bootstrap(bootstrap: dict, *, instance_path=None) -> dict:
    key = load_or_create_control_key(instance_path)
    unsigned = {k: v for k, v in bootstrap.items() if k != SIGNATURE_FIELD}
    signature = key['private_key'].sign(bootstrap_signature_payload(unsigned))
    result = dict(unsigned)
    result[SIGNATURE_FIELD] = {
        'algorithm': 'ed25519',
        'key_id': key['key_id'],
        'public_key': key['public_key'],
        'signature': base64.b64encode(signature).decode('ascii'),
    }
    return result
