"""Safe snapshot helpers for disposable analysis workspaces.

The functions in this module only ever read from a source location and write
into a caller-provided destination directory. Symlinks, special files, absolute
paths and traversal segments are rejected. Regular files are copied with
normalized permissions (files 0644, directories 0755).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

CHUNK_SIZE = 64 * 1024


class SnapshotError(ValueError):
    """Raised when a snapshot request or source tree violates safety limits."""


@dataclass(frozen=True)
class SnapshotLimits:
    max_files: int = 200
    max_file_bytes: int = 1_000_000
    max_total_bytes: int = 2_000_000
    max_path_length: int = 240
    max_depth: int = 16

    def validate(self) -> None:
        for name in (
            "max_files",
            "max_file_bytes",
            "max_total_bytes",
            "max_path_length",
            "max_depth",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise SnapshotError(f"limit {name} must be a positive integer")


# Larger limits used when inspecting a workspace *after* untrusted code ran.
DIFF_LIMITS = SnapshotLimits(
    max_files=5_000,
    max_file_bytes=16_000_000,
    max_total_bytes=64_000_000,
    max_path_length=512,
    max_depth=32,
)

MAX_MANIFEST_READ_BYTES = 64 * 1024 * 1024


def normalize_rel_path(raw: Any, *, max_path_length: int = 240) -> str:
    """Validate and return a normalized POSIX relative path.

    Rejects absolute paths, traversal segments, empty segments, backslashes
    (ambiguous across platforms), control characters and overly long paths.
    """
    if not isinstance(raw, str):
        raise SnapshotError("path must be a string")
    if not raw:
        raise SnapshotError("path must not be empty")
    if len(raw) > max_path_length:
        raise SnapshotError(f"path exceeds maximum length of {max_path_length}")
    if "\x00" in raw:
        raise SnapshotError("path must not contain NUL bytes")
    if "\\" in raw:
        raise SnapshotError("path must use '/' separators (backslash rejected)")
    if raw.startswith("/") or raw.startswith("~"):
        raise SnapshotError("absolute or home-relative paths are not allowed")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise SnapshotError("path must not contain control characters")
    parts = raw.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise SnapshotError("path must not contain empty, '.' or '..' segments")
    return "/".join(parts)


def _ensure_clean_destination(dest: Path) -> bool:
    """Ensure dest exists as an empty real directory. Returns True if created."""
    if dest.is_symlink():
        raise SnapshotError("snapshot destination must not be a symlink")
    if dest.exists():
        if not dest.is_dir():
            raise SnapshotError("snapshot destination must be a directory")
        try:
            next(dest.iterdir())
        except StopIteration:
            return False
        raise SnapshotError("snapshot destination must be empty")
    dest.mkdir(mode=0o700, parents=False, exist_ok=False)
    return True


def _write_regular_file(dest_root: Path, rel_path: str, content: bytes) -> tuple[int, str]:
    target = dest_root / rel_path
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(content)
    finally:
        if fd != -1:
            os.close(fd)
    return len(content), hashlib.sha256(content).hexdigest()


def _check_limits(
    path: str,
    size: int,
    file_count: int,
    total_bytes: int,
    limits: SnapshotLimits,
) -> None:
    if file_count > limits.max_files:
        raise SnapshotError(f"too many files (limit {limits.max_files})")
    if size > limits.max_file_bytes:
        raise SnapshotError(f"file '{path}' exceeds per-file byte limit {limits.max_file_bytes}")
    if total_bytes > limits.max_total_bytes:
        raise SnapshotError(f"total snapshot bytes exceed limit {limits.max_total_bytes}")


def _manifest_digest(entries: list[dict[str, Any]]) -> str:
    canonical = [
        {"path": entry["path"], "sha256": entry["sha256"], "size": entry["size"]}
        for entry in sorted(entries, key=lambda item: item["path"])
    ]
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _make_manifest(entries: list[dict[str, Any]]) -> dict[str, Any]:
    ordered = sorted(entries, key=lambda item: item["path"])
    return {
        "algorithm": "sha256",
        "file_count": len(ordered),
        "total_bytes": sum(int(item["size"]) for item in ordered),
        "files": ordered,
        "manifest_sha256": _manifest_digest(ordered),
    }


def snapshot_from_files(
    dest_dir: str | os.PathLike[str],
    files: Iterable[Mapping[str, Any]],
    *,
    limits: SnapshotLimits | None = None,
) -> dict[str, Any]:
    """Write a list of ``{path, content}`` files into ``dest_dir`` and return a manifest.

    ``content`` may be ``str`` (encoded UTF-8) or ``bytes``. The destination may
    not exist yet or must be an empty directory. Nothing outside ``dest_dir`` is
    touched.
    """
    limits = limits or SnapshotLimits()
    limits.validate()
    dest = Path(dest_dir)

    validated: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    total_bytes = 0
    for index, item in enumerate(files):
        if not isinstance(item, Mapping):
            raise SnapshotError(f"file entry {index} must be an object")
        if set(item.keys()) - {"path", "content"}:
            raise SnapshotError(f"file entry {index} has unsupported fields")
        rel_path = normalize_rel_path(item.get("path"), max_path_length=limits.max_path_length)
        depth = rel_path.count("/") + 1
        if depth > limits.max_depth:
            raise SnapshotError(f"path '{rel_path}' exceeds maximum depth {limits.max_depth}")
        if rel_path in seen:
            raise SnapshotError(f"duplicate path '{rel_path}'")
        seen.add(rel_path)
        content = item.get("content")
        if isinstance(content, str):
            raw = content.encode("utf-8")
        elif isinstance(content, (bytes, bytearray)):
            raw = bytes(content)
        else:
            raise SnapshotError(f"content for '{rel_path}' must be a string or bytes")
        _check_limits(rel_path, len(raw), len(validated) + 1, total_bytes + len(raw), limits)
        total_bytes += len(raw)
        validated.append((rel_path, raw))

    created = _ensure_clean_destination(dest)
    entries: list[dict[str, Any]] = []
    try:
        for rel_path, raw in validated:
            size, digest = _write_regular_file(dest, rel_path, raw)
            entries.append(
                {"path": rel_path, "size": size, "sha256": digest, "mode": "0o644"}
            )
    except Exception:
        if created:
            shutil.rmtree(dest, ignore_errors=True)
        raise
    return _make_manifest(entries)


def copy_regular_tree(
    source_root: str | os.PathLike[str],
    dest_dir: str | os.PathLike[str],
    *,
    limits: SnapshotLimits | None = None,
) -> dict[str, Any]:
    """Copy a directory tree of regular files into an empty destination.

    Rejects the source if it (or anything inside it) is a symlink or special
    file. The source is only ever opened read-only.
    """
    limits = limits or SnapshotLimits()
    limits.validate()
    source = Path(source_root)
    dest = Path(dest_dir)

    try:
        source_stat = os.lstat(source)
    except OSError as exc:
        raise SnapshotError(f"source directory is not accessible: {exc}") from exc
    if stat.S_ISLNK(source_stat.st_mode):
        raise SnapshotError("source directory must not be a symlink")
    if not stat.S_ISDIR(source_stat.st_mode):
        source_resolved = source.resolve()
        dest_resolved = dest.resolve()
        if dest_resolved == source_resolved or dest_resolved.is_relative_to(source_resolved):
            raise SnapshotError("destination must be outside the source directory")

    created = _ensure_clean_destination(dest)
    entries: list[dict[str, Any]] = []
    total_bytes = 0
    file_count = 0
    # Stack entries are (directory_path, relative_prefix, depth).
    stack: list[tuple[Path, str, int]] = [(source, "", 0)]
    try:
        while stack:
            directory, prefix, depth = stack.pop()
            if depth > limits.max_depth:
                raise SnapshotError(f"directory depth exceeds limit {limits.max_depth}")
            try:
                children = sorted(os.scandir(directory), key=lambda entry: entry.name)
            except OSError as exc:
                raise SnapshotError(f"cannot list source directory: {exc}") from exc
            for child in children:
                rel = f"{prefix}/{child.name}" if prefix else child.name
                rel = normalize_rel_path(rel, max_path_length=limits.max_path_length)
                info = os.lstat(child.path)
                if stat.S_ISLNK(info.st_mode):
                    raise SnapshotError(f"symlink not allowed in source: '{rel}'")
                if stat.S_ISDIR(info.st_mode):
                    next_depth = rel.count("/") + 1
                    if next_depth > limits.max_depth:
                        raise SnapshotError(
                            f"path '{rel}' exceeds maximum depth {limits.max_depth}"
                        )
                    target = dest / rel
                    target.mkdir(mode=0o755, parents=True, exist_ok=False)
                    os.chmod(target, 0o755)
                    stack.append((Path(child.path), rel, next_depth))
                elif stat.S_ISREG(info.st_mode):
                    if rel.count("/") + 1 > limits.max_depth:
                        raise SnapshotError(
                            f"path '{rel}' exceeds maximum depth {limits.max_depth}"
                        )
                    file_count += 1
                    if file_count > limits.max_files:
                        raise SnapshotError(f"too many files (limit {limits.max_files})")
                    if info.st_size > limits.max_file_bytes:
                        raise SnapshotError(
                            f"file '{rel}' exceeds per-file byte limit {limits.max_file_bytes}"
                        )
                    target = dest / rel
                    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    digest, size = _copy_one_file(Path(child.path), target, limits, rel)
                    total_bytes += size
                    if total_bytes > limits.max_total_bytes:
                        raise SnapshotError(
                            f"total snapshot bytes exceed limit {limits.max_total_bytes}"
                        )
                    entries.append(
                        {"path": rel, "size": size, "sha256": digest, "mode": "0o644"}
                    )
                else:
                    raise SnapshotError(f"special file not allowed in source: '{rel}'")
    except Exception:
        if created:
            shutil.rmtree(dest, ignore_errors=True)
        raise
    return _make_manifest(entries)


def _copy_one_file(
    source: Path,
    target: Path,
    limits: SnapshotLimits,
    rel_path: str,
) -> tuple[str, int]:
    read_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        read_flags |= os.O_NOFOLLOW
    src_fd = os.open(source, read_flags)
    try:
        info = os.fstat(src_fd)
        if not stat.S_ISREG(info.st_mode):
            raise SnapshotError(f"non-regular file not allowed: '{rel_path}'")
        if info.st_size > limits.max_file_bytes:
            raise SnapshotError(
                f"file '{rel_path}' exceeds per-file byte limit {limits.max_file_bytes}"
            )
        write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            write_flags |= os.O_NOFOLLOW
        dst_fd = os.open(target, write_flags, 0o644)
        digest = hashlib.sha256()
        size = 0
        try:
            os.fchmod(dst_fd, 0o644)
            while True:
                chunk = os.read(src_fd, CHUNK_SIZE)
                if not chunk:
                    break
                size += len(chunk)
                if size > limits.max_file_bytes:
                    raise SnapshotError(
                        f"file '{rel_path}' exceeds per-file byte limit {limits.max_file_bytes}"
                    )
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(dst_fd, view)
                    view = view[written:]
        finally:
            os.close(dst_fd)
        return digest.hexdigest(), size
    finally:
        os.close(src_fd)


def build_manifest(
    root: str | os.PathLike[str],
    *,
    limits: SnapshotLimits | None = None,
) -> dict[str, Any]:
    """Build a deterministic manifest for an existing directory tree.

    Symlinks and special files cause a ``SnapshotError``; callers comparing
    after-state can treat that as a diff error.
    """
    limits = limits or DIFF_LIMITS
    limits.validate()
    base = Path(root)
    try:
        info = os.lstat(base)
    except OSError as exc:
        raise SnapshotError(f"manifest root not accessible: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise SnapshotError("manifest root must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise SnapshotError("manifest root must be a directory")

    entries: list[dict[str, Any]] = []
    total_bytes = 0
    stack: list[tuple[Path, str, int]] = [(base, "", 0)]
    while stack:
        directory, prefix, depth = stack.pop()
        if depth > limits.max_depth:
            raise SnapshotError(f"directory depth exceeds limit {limits.max_depth}")
        try:
            children = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            raise SnapshotError(f"cannot list directory: {exc}") from exc
        for child in children:
            rel = f"{prefix}/{child.name}" if prefix else child.name
            rel = normalize_rel_path(rel, max_path_length=limits.max_path_length)
            info = os.lstat(child.path)
            if stat.S_ISLNK(info.st_mode):
                raise SnapshotError(f"symlink not allowed: '{rel}'")
            if stat.S_ISDIR(info.st_mode):
                next_depth = rel.count("/") + 1
                if next_depth > limits.max_depth:
                    raise SnapshotError(f"path '{rel}' exceeds maximum depth {limits.max_depth}")
                stack.append((Path(child.path), rel, next_depth))
            elif stat.S_ISREG(info.st_mode):
                if rel.count("/") + 1 > limits.max_depth:
                    raise SnapshotError(f"path '{rel}' exceeds maximum depth {limits.max_depth}")
                if len(entries) + 1 > limits.max_files:
                    raise SnapshotError(f"too many files (limit {limits.max_files})")
                if info.st_size > limits.max_file_bytes:
                    raise SnapshotError(
                        f"file '{rel}' exceeds per-file byte limit {limits.max_file_bytes}"
                    )
                digest, size = _hash_file(Path(child.path), limits, rel)
                total_bytes += size
                if total_bytes > limits.max_total_bytes:
                    raise SnapshotError("total bytes exceed manifest limit")
                entries.append({"path": rel, "size": size, "sha256": digest, "mode": "0o644"})
            else:
                raise SnapshotError(f"special file not allowed: '{rel}'")
    return _make_manifest(entries)


def _hash_file(path: Path, limits: SnapshotLimits, rel_path: str) -> tuple[str, int]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SnapshotError(f"non-regular file not allowed: '{rel_path}'")
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(fd, CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            if size > limits.max_file_bytes:
                raise SnapshotError(
                    f"file '{rel_path}' exceeds per-file byte limit {limits.max_file_bytes}"
                )
            digest.update(chunk)
        return digest.hexdigest(), size
    finally:
        os.close(fd)


def _entry_map(manifest: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    files = manifest.get("files")
    if not isinstance(files, list):
        raise SnapshotError("invalid manifest: missing files list")
    return {str(item["path"]): item for item in files}


def diff_manifests(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Return deterministic created/modified/deleted file lists."""
    old = _entry_map(before)
    new = _entry_map(after)
    created: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    deleted: list[dict[str, Any]] = []
    for path in sorted(new.keys() - old.keys()):
        entry = new[path]
        created.append({"path": path, "size": int(entry["size"]), "sha256": entry["sha256"]})
    for path in sorted(old.keys() & new.keys()):
        if old[path]["sha256"] != new[path]["sha256"] or int(old[path]["size"]) != int(
            new[path]["size"]
        ):
            modified.append(
                {
                    "path": path,
                    "size": int(new[path]["size"]),
                    "sha256": new[path]["sha256"],
                    "previous_size": int(old[path]["size"]),
                    "previous_sha256": old[path]["sha256"],
                }
            )
    for path in sorted(old.keys() - new.keys()):
        entry = old[path]
        deleted.append({"path": path, "size": int(entry["size"]), "sha256": entry["sha256"]})
    return {"created": created, "modified": modified, "deleted": deleted}


def read_snapshot_texts(
    root: str | os.PathLike[str],
    *,
    max_files: int = 200,
    max_bytes_total: int = 2_000_000,
    max_file_bytes: int = 1_000_000,
) -> dict[str, str]:
    """Read UTF-8 text files from a snapshot for deterministic context matching.

    Binary/undecodable files are skipped. Reading is bounded and does not follow
    symlinks.
    """
    base = Path(root)
    result: dict[str, str] = {}
    total = 0
    count = 0
    stack: list[tuple[Path, str]] = [(base, "")]
    while stack:
        directory, prefix = stack.pop()
        try:
            children = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError:
            continue
        for child in children:
            rel = f"{prefix}/{child.name}" if prefix else child.name
            try:
                info = os.lstat(child.path)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode):
                stack.append((Path(child.path), rel))
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_file_bytes:
                continue
            if count + 1 > max_files or total + info.st_size > max_bytes_total:
                continue
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(child.path, flags)
                with os.fdopen(fd, "rb") as handle:
                    raw = handle.read(max_file_bytes + 1)
            except OSError:
                continue
            if len(raw) > max_file_bytes or b"\x00" in raw[:4096]:
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            result[rel] = text
            count += 1
            total += len(raw)
    return result
