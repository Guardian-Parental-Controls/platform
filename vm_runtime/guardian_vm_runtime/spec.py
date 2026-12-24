"""Validated description of a single QEMU/KVM workspace VM."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .errors import BoundaryError

PUBLIC_ID_PATTERN = re.compile(r'^ws_[A-Za-z0-9_-]{12,32}$')
SHA256_PATTERN = re.compile(r'^[0-9a-fA-F]{64}$')


def _path_text(value, field):
    if isinstance(value, Path):
        text = str(value)
    elif isinstance(value, str):
        text = value
    elif isinstance(value, os.PathLike):
        text = os.fspath(value)
    else:
        raise BoundaryError(f'{field} must be a filesystem path.')
    if not isinstance(text, str) or not text:
        raise BoundaryError(f'{field} must be a non-empty filesystem path.')
    if any(ch in text for ch in ('\x00', '\n', '\r')):
        raise BoundaryError(f'{field} contains characters that are not allowed in a path.')
    if not os.path.isabs(text):
        raise BoundaryError(f'{field} must be an absolute path.')
    return Path(text)


def validate_regular_file(value, field, *, require_readable=True):
    """Return a Path to an existing regular, non-symlink file."""
    path = _path_text(value, field)
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise BoundaryError(f'{field} does not exist or cannot be inspected.') from exc
    if stat.S_ISLNK(info.st_mode):
        raise BoundaryError(f'{field} must not be a symlink.')
    if not stat.S_ISREG(info.st_mode):
        raise BoundaryError(f'{field} must be a regular file.')
    if require_readable and not os.access(path, os.R_OK):
        raise BoundaryError(f'{field} is not readable.')
    return path


def validate_owned_directory(value, field):
    """Return a Path to an existing directory owned by the current user."""
    path = _path_text(value, field)
    if ':' in str(path) or ',' in str(path):
        raise BoundaryError(f'{field} must not contain ":" or "," separators.')
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise BoundaryError(f'{field} does not exist or cannot be inspected.') from exc
    if stat.S_ISLNK(info.st_mode):
        raise BoundaryError(f'{field} must not be a symlink.')
    if not stat.S_ISDIR(info.st_mode):
        raise BoundaryError(f'{field} must be a directory.')
    geteuid = getattr(os, 'geteuid', None)
    if geteuid is not None and info.st_uid != geteuid():
        raise BoundaryError(f'{field} must be owned by the current user.')
    return path


@dataclass(frozen=True)
class VMSpec:
    """Fixed inputs for one VM launch.

    Only validated, structured fields exist here; callers cannot pass extra
    QEMU arguments, network devices, host mounts or VNC bind addresses.
    """

    public_id: str
    image_path: Path
    project_dir: Path
    env_dir: Path
    cpu_cores: int
    memory_mb: int
    base_sha256: str | None = None
    display_port: int | None = None
    seed_iso: Path | None = None
    # Opt-in review-only synthetic sinkhole port on host 127.0.0.1. When set,
    # the fixed QEMU argv uses a restricted user-mode network with a single
    # guestfwd forward to that loopback port; default None keeps ``-nic none``.
    sinkhole_port: int | None = None

    def __post_init__(self):
        if not isinstance(self.public_id, str) or not PUBLIC_ID_PATTERN.match(self.public_id):
            raise BoundaryError('Invalid workspace id; expected ws_ followed by 12-32 id characters.')

        image_path = validate_regular_file(self.image_path, 'Base image')
        project_dir = validate_owned_directory(self.project_dir, 'Project directory')
        env_dir = validate_owned_directory(self.env_dir, 'Environment directory')

        if self.base_sha256 is not None:
            if not isinstance(self.base_sha256, str) or not SHA256_PATTERN.match(self.base_sha256):
                raise BoundaryError('Base image checksum must be a 64 character sha256 hex digest.')

        if isinstance(self.cpu_cores, bool) or not isinstance(self.cpu_cores, int) or not 1 <= self.cpu_cores <= 4:
            raise BoundaryError('CPU limit must be between 1 and 4 cores.')
        if isinstance(self.memory_mb, bool) or not isinstance(self.memory_mb, int) or not 512 <= self.memory_mb <= 8192:
            raise BoundaryError('Memory limit must be between 512 and 8192 MB.')
        if self.display_port is not None:
            if (isinstance(self.display_port, bool) or not isinstance(self.display_port, int)
                    or not 1 <= self.display_port <= 65535):
                raise BoundaryError('Display port must be between 1 and 65535.')

        if self.sinkhole_port is not None:
            if (isinstance(self.sinkhole_port, bool) or not isinstance(self.sinkhole_port, int)
                    or not 1 <= self.sinkhole_port <= 65535):
                raise BoundaryError('Sinkhole port must be between 1 and 65535.')

        seed_iso = None
        if self.seed_iso is not None:
            seed_iso = validate_regular_file(self.seed_iso, 'Seed ISO')

        object.__setattr__(self, 'image_path', image_path)
        object.__setattr__(self, 'project_dir', project_dir)
        object.__setattr__(self, 'env_dir', env_dir)
        object.__setattr__(self, 'seed_iso', seed_iso)


def validate_public_id(public_id):
    if not isinstance(public_id, str) or not PUBLIC_ID_PATTERN.match(public_id):
        raise BoundaryError('Invalid workspace id; expected ws_ followed by 12-32 id characters.')
    return public_id


def validate_spec_now(spec):
    """Revalidate a VMSpec's filesystem assumptions immediately before launch."""
    if not isinstance(spec, VMSpec):
        raise BoundaryError('Expected a VMSpec.')
    spec.__post_init__()
