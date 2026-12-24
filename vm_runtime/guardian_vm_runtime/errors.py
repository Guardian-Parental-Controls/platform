"""Failure types for the Guardian VM runtime."""

from __future__ import annotations


class VMError(Exception):
    """Base class for VM runtime failures."""


class BoundaryError(VMError):
    """A request or path cannot be satisfied inside the VM isolation boundary."""


class RuntimeFailure(VMError):
    """The local QEMU/KVM runtime could not carry out an operation."""


class QMPError(RuntimeFailure):
    """The QEMU monitor (QMP) connection failed or returned an error."""
