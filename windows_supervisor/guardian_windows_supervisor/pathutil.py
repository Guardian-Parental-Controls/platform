"""Cross-platform path helpers for the Windows supervisor.

The unit tests run on Linux, so configuration accepts both normal POSIX
absolute paths (used by tests and Linux development) and local Windows drive
paths such as ``C:\\ProgramData\\Guardian\\Workspaces``. UNC paths are rejected
because workspace data is expected to stay on local storage. No Windows-only
module is imported at module import time.
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import re
from pathlib import Path, PureWindowsPath

from .errors import ConfigError

_WIN_DRIVE_RE = re.compile(r'^([A-Za-z]):[\\/](.*)$')
_WIN_INVALID_CHARS = set('<>"|?*')
_DRIVE_PREFIX = re.compile(r'^[A-Za-z]:')


def is_windows_style(value) -> bool:
    text = os.fspath(value) if isinstance(value, (str, os.PathLike)) else ''
    if not isinstance(text, str):
        return False
    return bool(_WIN_DRIVE_RE.match(text)) or text.startswith('\\\\') or text.startswith('//')


def normalize_absolute_path(value, field, *, error_cls=ConfigError):
    """Validate and normalize a local absolute POSIX or Windows path.

    POSIX paths become resolved ``Path`` objects. Windows drive paths become
    ``Path`` objects on Windows and ``PureWindowsPath`` objects elsewhere so
    config validation can be tested on Linux. UNC paths and relative paths
    are rejected.
    """
    if not isinstance(value, (str, os.PathLike)):
        raise error_cls(f'{field} is required.')
    raw = os.fspath(value)
    if not isinstance(raw, str) or not raw.strip():
        raise error_cls(f'{field} is required.')
    if any(ch in raw for ch in ('\x00', '\n', '\r')):
        raise error_cls(f'{field} contains invalid characters.')
    if raw.startswith('~'):
        raw = os.path.expanduser(raw)

    if raw.startswith('\\\\') or raw.startswith('//'):
        raise error_cls(f'{field} must be a local absolute path; UNC paths are not supported.')

    drive_match = _WIN_DRIVE_RE.match(raw)
    if drive_match:
        drive = drive_match.group(1).upper()
        rest = drive_match.group(2)
        parts = [part for part in re.split(r'[\\/]+', rest) if part]
        for part in parts:
            if part in {'..', '.'}:
                raise error_cls(f'{field} must not contain relative path segments.')
            if ':' in part:
                raise error_cls(f'{field} contains an invalid Windows path segment.')
            if any(ch in _WIN_INVALID_CHARS or ord(ch) < 32 for ch in part):
                raise error_cls(f'{field} contains invalid Windows path characters.')
            if part.endswith((' ', '.')):
                raise error_cls(f'{field} contains a Windows path segment ending in a space or dot.')
        normalized_rest = '\\'.join(parts)
        normalized = f'{drive}:\\{normalized_rest}' if normalized_rest else f'{drive}:\\'
        normalized = ntpath.normpath(normalized)
        if not normalized.endswith('\\') and not normalized_rest:
            normalized += '\\'
        if os.name == 'nt':
            return Path(normalized)
        return PureWindowsPath(normalized)

    if raw.startswith('/'):
        if any(ch in raw for ch in (':', ',')):
            raise error_cls(f'{field} must not contain a colon or comma.')
        try:
            return Path(os.path.abspath(raw))
        except OSError as exc:
            raise error_cls(f'{field} could not be resolved.') from exc

    raise error_cls(f'{field} must be an absolute path.')


def local_path_or_none(path):
    """Return a local ``Path`` when *path* is meaningful on this host."""
    if isinstance(path, Path):
        return path
    return None


def path_style(path) -> str:
    return 'windows' if isinstance(path, PureWindowsPath) or is_windows_style(str(path)) else 'posix'


def path_identity(path) -> str:
    text = str(path)
    if path_style(path) == 'windows':
        return ntpath.normcase(ntpath.normpath(text))
    return os.path.normpath(os.path.abspath(text))


def paths_overlap(a, b) -> bool:
    style_a = path_style(a)
    style_b = path_style(b)
    if style_a != style_b:
        raise ValueError('Paths use different platform styles.')
    key_a = path_identity(a)
    key_b = path_identity(b)
    sep = '\\' if style_a == 'windows' else '/'

    def within(child, parent):
        if child == parent:
            return True
        prefix = parent if parent.endswith(sep) else parent + sep
        return child.startswith(prefix)

    return within(key_a, key_b) or within(key_b, key_a)


def join_path(base, *parts):
    if isinstance(base, Path):
        return base.joinpath(*parts)
    if isinstance(base, PureWindowsPath):
        return base.joinpath(*parts)
    text = str(base)
    if path_style(text) == 'windows':
        return PureWindowsPath(text).joinpath(*parts)
    return Path(text).joinpath(*parts)


def parent_path(path):
    if isinstance(path, Path):
        return path.parent
    if isinstance(path, PureWindowsPath):
        return path.parent
    text = str(path)
    if path_style(text) == 'windows':
        return PureWindowsPath(text).parent
    return Path(text).parent


def wsl_mount_path(value) -> str:
    """Translate a validated absolute host path into a WSL mount source."""
    raw = os.fspath(value) if isinstance(value, (str, os.PathLike)) else None
    if not isinstance(raw, str) or not raw:
        raise ValueError('Path must be a non-empty string.')
    if any(ch in raw for ch in ('\x00', '\n', '\r', '"')):
        raise ValueError('Path contains invalid characters.')
    drive_match = _WIN_DRIVE_RE.match(raw)
    if drive_match:
        drive = drive_match.group(1).lower()
        rest = drive_match.group(2)
        parts = [part for part in re.split(r'[\\/]+', rest) if part]
        for part in parts:
            if part in {'..', '.'}:
                raise ValueError('Path must not contain relative segments.')
        result = '/mnt/' + drive + ('/' + '/'.join(parts) if parts else '')
    elif raw.startswith('/'):
        if any(ch in raw for ch in ('\\', '\x00')):
            raise ValueError('Path contains invalid characters.')
        result = posixpath.normpath(raw)
        if any(part == '..' for part in result.split('/')):
            raise ValueError('Path must not contain relative segments.')
    else:
        raise ValueError('Path must be absolute.')
    if any(ch in result for ch in (':', ',', '\x00', '\n', '\r', '"')):
        raise ValueError('WSL mount paths must not contain volumes separators or control characters.')
    return result
