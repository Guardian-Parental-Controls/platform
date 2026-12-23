"""Path, file reading and copy safety helpers."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from .errors import TransferValidationError

MAX_REVIEW_FILES = 200
MAX_REVIEW_FILE_CHARS = 200_000
MAX_REVIEW_TOTAL_CHARS = 512_000
MAX_IMPORT_FILES = 200
MAX_IMPORT_FILE_BYTES = 50 * 1024 * 1024
MAX_IMPORT_TOTAL_BYTES = 200 * 1024 * 1024


def normalize_relative_path(value):
    if not isinstance(value, str) or not value.strip():
        raise TransferValidationError('Each file path must be a non-empty relative path.')
    if '\x00' in value or '\\' in value:
        raise TransferValidationError('File paths must use forward slashes and contain no NUL bytes.')
    if value.startswith('/'):
        raise TransferValidationError('Absolute file paths are not allowed.')
    parts = value.split('/')
    if any(part in {'', '.', '..'} for part in parts):
        raise TransferValidationError('File paths must be normalized and must not contain . or .. segments.')
    return value


def ensure_root(path, *, must_exist=False):
    root = Path(path)
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise TransferValidationError(f'Cannot prepare storage directory: {exc.strerror or exc}.') from exc
    if root.is_symlink() or not root.is_dir():
        raise TransferValidationError('Storage root must be a real directory, not a symlink.')
    resolved = root.resolve()
    if must_exist and not resolved.exists():
        raise TransferValidationError('Required root directory does not exist.')
    return resolved


def _lstat_regular(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise TransferValidationError(f'Symlinks are not allowed: {path.name}.', code='symlink_not_allowed')
    if not stat.S_ISREG(info.st_mode):
        raise TransferValidationError(f'Only regular files are allowed: {path.name}.', code='special_file_not_allowed')
    return info


def is_within(child, root):
    try:
        Path(child).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def ensure_safe_target(root, relative_path):
    relative = normalize_relative_path(relative_path)
    current = root
    parts = relative.split('/')
    for part in parts[:-1]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise TransferValidationError('Target path traverses a symlink or non-directory.', code='unsafe_target')
    target = current / parts[-1]
    try:
        info = target.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        raise TransferValidationError('Target path is not a regular file.', code='unsafe_target')
    if not is_within(target, root):
        raise TransferValidationError('Target escapes its storage root.', code='unsafe_target')
    return target


def read_regular_file(path, *, max_bytes):
    info = _lstat_regular(path)
    if info.st_size > max_bytes:
        raise TransferValidationError(f'File is too large to process: {path.name}.', code='file_too_large')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise TransferValidationError(f'Cannot read file: {exc.strerror or exc}.') from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_ino != info.st_ino or opened.st_dev != info.st_dev:
            raise TransferValidationError('File changed while it was being read.', code='file_changed')
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b''.join(chunks)
        if len(data) > max_bytes:
            raise TransferValidationError(f'File is too large to process: {path.name}.', code='file_too_large')
        return data
    finally:
        os.close(fd)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def write_new_file(root, relative_path, data, *, mode=0o644, overwrite=False):
    target = ensure_safe_target(root, relative_path)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    # Re-check after creating directories: never traverse a symlink we did not expect.
    ensure_safe_target(root, relative_path)
    if not overwrite and target.exists():
        raise TransferConflict(f'File already exists: {relative_path}.', code='file_exists')
    temp_name = f'.{target.name}.transfer-{os.getpid()}-{id(data):x}'
    temp_path = parent / temp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(temp_path, flags, mode)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        if not overwrite and target.exists():
            raise TransferConflict(f'File already exists: {relative_path}.', code='file_exists')
        os.replace(temp_path, target)
    except Exception:
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise
    return target


def safe_unlink(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise TransferValidationError('Refusing to remove a non-regular file during rollback.', code='unsafe_target')
    path.unlink()
