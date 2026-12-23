"""Failure types for the workspace supervisor."""

from __future__ import annotations


class SupervisorError(Exception):
    """Base class for supervisor failures."""


class ConfigError(SupervisorError):
    """The supervisor configuration or local files are invalid."""


class BoundaryError(SupervisorError):
    """A request cannot be satisfied inside the fixed isolation boundary."""


class RuntimeFailure(SupervisorError):
    """The local workspace runtime could not carry out an operation."""


class ApiError(SupervisorError):
    """The control-plane request failed."""

    def __init__(self, message, *, status=None, code=None, details=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = details

    @property
    def transient(self):
        """Whether retrying the same request may succeed later."""
        return self.status is None or self.status >= 500 or self.status == 429


class GatewayError(SupervisorError):
    """The local workspace gateway admin request failed."""

    def __init__(self, message, *, status=None, code=None):
        super().__init__(message)
        self.status = status
        self.code = code

    @property
    def transient(self):
        return self.status is None or self.status >= 500 or self.status == 429
