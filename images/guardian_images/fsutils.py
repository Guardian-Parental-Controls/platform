"""Small filesystem helpers with explicit symlink and permission checks."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .errors import ConfigError


def ensure_regular_file(path: str | os.PathLike[str], *, label: str) -> Path:
    """Return a regular non-symlink file path or raise ConfigError."""
    file_path = Path(path)
    if file_path.is_symlink():
        raise ConfigError(f'{label} must be a regular file, not a symlink.')
    if not file_path.exists():
        raise ConfigError(f'{label} does not exist.')
    if not file_path.is_file():
        raise ConfigError(f'{label} must be a regular file.')
    return file_path


def check_private_mode(path: Path, *, label: str, allow_group_or_other_bits: bool = False) -> None:
    """Refuse files readable/writable by group or other users unless explicitly allowed."""
    try:
        mode = path.stat().st_mode & 0o777
    except OSError as exc:
        raise ConfigError(f'Could not inspect {label} permissions.') from exc
    if not allow_group_or_other_bits and (mode & 0o077):
        raise ConfigError(f'{label} must not be accessible by other users (mode 0600).')


def atomic_write_bytes(
    path: str | os.PathLike[str],
    data: bytes,
    *,
    mode: int = 0o600,
    label: str = 'Output file',
) -> Path:
    """Atomically replace a regular file, refusing symlinks and special files."""
    target = Path(path)
    if target.is_symlink():
        raise ConfigError(f'{label} must not be a symlink.')
    if target.exists() and not target.is_file():
        raise ConfigError(f'{label} must be a regular file path.')
    try:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise ConfigError(f'Could not create parent directory for {label}.') from exc
    if target.parent.is_symlink():
        raise ConfigError(f'Parent directory for {label} must not be a symlink.')

    fd, temp_name = tempfile.mkstemp(prefix=f'.{target.name}.', suffix='.tmp', dir=str(target.parent))
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
        try:
            os.chmod(target, mode)
        except OSError:
            pass
        # Make directory entry durable where supported.
        try:
            dir_fd = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def atomic_write_text(path: str | os.PathLike[str], text: str, *, mode: int = 0o600, label: str = 'Output file') -> Path:
    return atomic_write_bytes(path, text.encode('utf-8'), mode=mode, label=label)


def reject_path_traversal(path_text: str, *, label: str) -> None:
    """Reject textual traversal and NUL bytes before touching the path."""
    if not isinstance(path_text, str) or not path_text:
        raise ConfigError(f'{label} path is required.')
    if '\x00' in path_text:
        raise ConfigError(f'{label} path contains a NUL byte.')
    if '..' in Path(path_text).parts:
        raise ConfigError(f'{label} path must not contain traversal components.')
