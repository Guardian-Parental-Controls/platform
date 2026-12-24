"""Symlink-resistant private state filesystem helpers."""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import secrets
import stat
from pathlib import Path

from .errors import HostGuardStateError, ValidationError

PUBLIC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_public_id(public_id: object) -> str:
    """Validate a workspace public_id used in paths, units and cgroup names."""

    if not isinstance(public_id, str) or not PUBLIC_ID_RE.fullmatch(public_id):
        raise ValidationError(
            "Workspace public_id must be 1-128 characters of [A-Za-z0-9._-] "
            "and start with an alphanumeric character."
        )
    if ".." in public_id:
        raise ValidationError("Workspace public_id must not contain '..' path segments.")
    return public_id


def ensure_private_dir(
    path: Path | str,
    *,
    create: bool = True,
    parents: bool = False,
) -> Path:
    """Return ``path`` after verifying it is a real private directory owned by us.

    Existing symlinks, non-directories, foreign-owned directories and
    group/other-accessible modes are rejected rather than repaired.
    """

    path = Path(path)
    if os.path.lexists(path):
        try:
            info = path.lstat()
        except OSError as exc:
            raise HostGuardStateError(f"Could not inspect directory {path}: {exc}") from exc
    else:
        if not create:
            raise HostGuardStateError(f"Directory does not exist: {path}")
        try:
            if parents:
                path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.mkdir(path, 0o700)
        except FileNotFoundError as exc:
            raise HostGuardStateError(f"Parent directory does not exist: {path}") from exc
        except OSError as exc:
            raise HostGuardStateError(f"Could not create private directory {path}: {exc}") from exc
        try:
            os.chmod(path, 0o700)
            info = path.lstat()
        except OSError as exc:
            raise HostGuardStateError(f"Could not set permissions on {path}: {exc}") from exc

    if stat.S_ISLNK(info.st_mode):
        raise HostGuardStateError(f"State directory must not be a symlink: {path}")
    if not stat.S_ISDIR(info.st_mode):
        raise HostGuardStateError(f"State path must be a directory: {path}")
    if info.st_uid != os.geteuid():
        raise HostGuardStateError(f"State directory is not owned by the current user: {path}")
    if info.st_mode & 0o077:
        raise HostGuardStateError(f"State directory must be private (mode 0700): {path}")
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        raise HostGuardStateError(f"State directory is not readable/writable: {path}")
    return path


def _check_private_file_info(info: os.stat_result, path: Path) -> None:
    if stat.S_ISLNK(info.st_mode):
        raise HostGuardStateError(f"State file must not be a symlink: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise HostGuardStateError(f"State path must be a regular file: {path}")
    if info.st_uid != os.geteuid():
        raise HostGuardStateError(f"State file is not owned by the current user: {path}")
    if info.st_mode & 0o077:
        raise HostGuardStateError(f"State file must be private (mode 0600): {path}")


def read_private_file(path: Path | str, *, missing_ok: bool = True) -> str | None:
    """Read a private regular file opened with O_NOFOLLOW."""

    path = Path(path)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        if missing_ok:
            return None
        raise HostGuardStateError(f"State file does not exist: {path}") from exc
    except OSError as exc:
        raise HostGuardStateError(f"Could not open state file {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        _check_private_file_info(info, path)
        if info.st_mode & 0o400 == 0:
            raise HostGuardStateError(f"State file is not readable by its owner: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return handle.read()
    except UnicodeDecodeError as exc:
        raise HostGuardStateError(f"State file is not valid UTF-8: {path}") from exc
    except OSError as exc:
        raise HostGuardStateError(f"Could not read state file {path}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def atomic_write_private(path: Path | str, data: str) -> None:
    """Atomically replace ``path`` with ``data`` and mode 0600."""

    path = Path(path)
    directory = path.parent
    if os.path.lexists(path):
        try:
            existing = path.lstat()
        except OSError as exc:
            raise HostGuardStateError(f"Could not inspect state file {path}: {exc}") from exc
        _check_private_file_info(existing, path)

    tmp = directory / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = -1
    try:
        fd = os.open(tmp, flags, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            dir_fd = -1
        if dir_fd >= 0:
            try:
                os.fsync(dir_fd)
            except OSError:
                pass
            finally:
                os.close(dir_fd)
    except OSError as exc:
        raise HostGuardStateError(f"Could not write state file {path}: {exc}") from exc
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


@contextlib.contextmanager
def file_lock(path: Path | str):
    """Hold an exclusive flock on a private 0600 lock file."""

    path = Path(path)
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise HostGuardStateError(f"Could not open lock file {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise HostGuardStateError(f"Lock path must be a regular file: {path}")
        if info.st_uid != os.geteuid():
            raise HostGuardStateError(f"Lock file is not owned by the current user: {path}")
        if info.st_mode & 0o077:
            raise HostGuardStateError(f"Lock file must be private (mode 0600): {path}")
        if info.st_mode & 0o600 != 0o600:
            raise HostGuardStateError(f"Lock file is not readable/writable by its owner: {path}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise HostGuardStateError(f"Could not lock state file: {exc}") from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
