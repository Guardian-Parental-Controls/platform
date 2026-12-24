"""Exception hierarchy for the Guardian registry mirror."""

from __future__ import annotations


class MirrorError(Exception):
    """Base error carrying an OCI error code and HTTP status."""

    def __init__(self, code: str, message: str, *, status: int = 400, detail: object | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.detail = detail


class ConfigError(MirrorError):
    def __init__(self, message: str):
        super().__init__("CONFIG_INVALID", message, status=500)


class ValidationError(MirrorError):
    """Client-supplied path, reference, digest or JSON failed validation."""


class AuthError(MirrorError):
    def __init__(self, message: str, *, status: int = 401, code: str = "UNAUTHORIZED"):
        super().__init__(code, message, status=status)


class UpstreamError(MirrorError):
    """Upstream fetch/validation failure (never exposes upstream credentials)."""

    def __init__(self, code: str, message: str, *, status: int = 502, detail: object | None = None):
        super().__init__(code, message, status=status, detail=detail)


class ProvenanceError(MirrorError):
    def __init__(self, code: str, message: str, *, status: int = 403):
        super().__init__(code, message, status=status)
