"""Typed errors for the Guardian package gate core."""

from __future__ import annotations


class GateError(Exception):
    """Base error for expected package-gate failures."""

    def __init__(self, message: str, *, code: str = "gate_error"):
        super().__init__(message)
        self.code = code


class ConfigError(GateError):
    def __init__(self, message: str):
        super().__init__(message, code="config_error")


class UpstreamError(GateError):
    """An upstream fetch or URL-safety failure."""

    def __init__(self, message: str, *, status_code: int | None = None, code: str = "upstream_error"):
        super().__init__(message, code=code)
        self.status_code = status_code


class TokenError(GateError):
    def __init__(self, message: str = "invalid signed token"):
        super().__init__(message, code="invalid_token")


class ArchiveLimitError(GateError):
    def __init__(self, message: str):
        super().__init__(message, code="archive_limit_exceeded")


class CacheCapacityError(GateError):
    def __init__(self, message: str):
        super().__init__(message, code="cache_capacity_exceeded")


class FeedUnavailable(GateError):
    def __init__(self, message: str = "feed provider is unavailable"):
        super().__init__(message, code="feed_unavailable")


class ScannerUnavailable(GateError):
    def __init__(self, message: str = "scanner is unavailable"):
        super().__init__(message, code="scanner_unavailable")


class AptDenied(GateError):
    """An apt repository path request that is outside the configured policy."""

    def __init__(self, message: str, *, status_code: int = 403):
        super().__init__(message, code="apt_denied")
        self.status_code = status_code
