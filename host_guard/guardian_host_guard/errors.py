"""Typed errors raised by guardian_host_guard."""

from __future__ import annotations


class HostGuardError(RuntimeError):
    """Base error for host identity and cgroup guard failures."""


class ValidationError(HostGuardError):
    """Raised when an identifier, command, path or limit is invalid."""


class HostGuardStateError(HostGuardError):
    """Raised when persisted guard/identity state is corrupt or unsafe."""


# Short alias used by some callers.
StateError = HostGuardStateError


class IdentityError(HostGuardError):
    """Base error for subordinate UID/GID identity allocation."""


class IdentityCollisionError(IdentityError):
    """Raised when subordinate ID ranges or active allocations overlap."""


class InsufficientSubordinateIdsError(IdentityError):
    """Raised when no subordinate range of the requested size is available."""


class IdentityMappingError(IdentityError):
    """Raised when a workspace identity mapping cannot be verified for a process."""


class LimitError(HostGuardError):
    """Raised when cgroup/resource limits are outside the allowed bounds."""


class CgroupError(HostGuardError):
    """Base error for cgroup/systemd scope enforcement."""


class CgroupControlError(CgroupError):
    """Raised when a kernel/systemd cgroup operation fails or is not verified."""


class CgroupUnavailableError(CgroupError):
    """Raised when no safe cgroup enforcement backend is available."""
