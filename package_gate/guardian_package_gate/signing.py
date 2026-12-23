"""HMAC-signed tokens used in rewritten upstream links.

A client only sees gate paths. Tokens carry the validated upstream artifact URL
and expected hashes, signed with a gate-local secret. Even a valid token is
still checked against the configured origin allowlist and request path before
any fetch, so a client cannot turn the gate into an arbitrary URL proxy.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from .errors import TokenError
from .util import canonical_json


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


class SignedToken:
    def __init__(self, secret: bytes | None = None, *, key_path: Path | None = None):
        if secret is None:
            if key_path is None:
                secret = os.urandom(32)
            else:
                secret = self._load_or_create_key(key_path)
        if len(secret) < 16:
            raise ValueError("signing secret is too short")
        self._secret = secret

    @staticmethod
    def _load_or_create_key(path: Path) -> bytes:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.exists():
            data = path.read_bytes().strip()
            if len(data) >= 32:
                return data
        secret = os.urandom(32)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, secret)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        return secret

    def sign(self, payload: dict) -> str:
        body = _b64encode(canonical_json(payload).encode("utf-8"))
        signature = _b64encode(
            hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).digest()
        )
        return f"{body}.{signature}"

    def verify(self, token: str, *, max_length: int = 4096) -> dict:
        if not isinstance(token, str) or not token or len(token) > max_length:
            raise TokenError()
        if token.count(".") != 1:
            raise TokenError()
        body, signature = token.split(".", 1)
        expected = _b64encode(
            hmac.new(self._secret, body.encode("ascii", errors="ignore"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(signature, expected):
            raise TokenError()
        try:
            payload = json.loads(_b64decode(body).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise TokenError()
        if not isinstance(payload, dict):
            raise TokenError()
        return payload
