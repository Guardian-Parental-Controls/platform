"""Errors raised by guardian_net_enforce."""

from __future__ import annotations


class NetworkEnforceError(RuntimeError):
    """Raised when network enforcement cannot be configured or verified safely."""
