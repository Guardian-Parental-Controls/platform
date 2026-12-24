"""Small, symlink-resistant filesystem helpers for private enforcement state."""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

from .errors import NetworkEnforceError


def ensure_private_dir(path: Path | str, *, create: bool = True, parents: bool = False) -> Path:
    """Return ``path`` after verifying it is a real, private directory owned by us.

    If it does not exist and ``create`` is true it is created with mode 0700.
    Symlinks, non-directories, foreign owners and group/other accessible modes
    are rejected rather than silently repaired.
    """

    path = Path(path)
    if os.path.lexists(path):
        info = path.lstat()
    else:
        if not create:
            raise NetworkEnforceError(f"Directory does not exist: {path}")
        try:
            os.mkdir(path, 0o700)
        except FileNotFoundError as exc:
            if not parents:
                raise NetworkEnforceError(f"Parent directory does not exist: {path}") from exc
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                os.mkdir(path, 0o700)
            except OSError as exc2:
                raise NetworkEnforceError(f"Could not create private directory {path}: {exc2}") from exc2
        except OSError as exc:
            raise NetworkEnforceError(f"Could not create private directory {path}: {exc}") from exc
        else:
            # A restrictive umask may have removed owner bits; restore exactly 0700.
            try:
                os.chmod(path, 0o700)
            except OSError as exc:
                raise NetworkEnforceError(f"Could not set permissions on {path}: {exc}") from exc
        try:
            info = path.lstat()
        except OSError as exc:
            raise NetworkEnforceError(f"Could not inspect directory {path}: {exc}") from exc

    if stat.S_ISLNK(info.st_mode):
        raise NetworkEnforceError(f"State directory must not be a symlink: {path}")
    if not stat.S_ISDIR(info.st_mode):
        raise NetworkEnforceError(f"State path must be a directory: {path}")
    if info.st_uid != os.geteuid():
        raise NetworkEnforceError(f"State directory is not owned by the current user: {path}")
    if info.st_mode & 0o077:
        raise NetworkEnforceError(f"State directory must be private (mode 0700): {path}")
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        raise NetworkEnforceError(f"State directory is not readable/writable: {path}")
    return path


def atomic_write_private(path: Path, data: str) -> None:
    """Atomically replace ``path`` with ``data`` and mode 0600."""

    path = Path(path)
    directory = path.parent
    tmp = directory / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = -1
    try:
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        raise NetworkEnforceError(f"Could not write state file {path}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
