"""Validation, canonical JSON and small filesystem helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from .errors import ValidationError

MAX_REPOSITORY_LENGTH = 255
MAX_TAG_LENGTH = 128
MAX_PATH_LENGTH = 1024

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REPO_COMPONENT_RE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}")


def validate_digest(value: Any, what: str = "digest") -> str:
    if not isinstance(value, str) or len(value) != 71 or not _DIGEST_RE.fullmatch(value):
        raise ValidationError("DIGEST_INVALID", f"{what} must be sha256:<64 lowercase hex>")
    return value


def is_valid_digest(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 71 and bool(_DIGEST_RE.fullmatch(value))


def validate_repository(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError("NAME_INVALID", "repository name is required")
    if len(value) > MAX_REPOSITORY_LENGTH:
        raise ValidationError("NAME_INVALID", "repository name is too long")
    if value.startswith("/") or value.endswith("/") or "//" in value:
        raise ValidationError("NAME_INVALID", "repository name has an empty segment")
    if "\\" in value or "\x00" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError("NAME_INVALID", "repository name contains unsafe characters")
    parts = value.split("/")
    for part in parts:
        if part in {".", ".."} or not _REPO_COMPONENT_RE.fullmatch(part):
            raise ValidationError("NAME_INVALID", "repository name is not a valid OCI repository")
        if len(part) > 128:
            raise ValidationError("NAME_INVALID", "repository path component is too long")
    return value


def validate_tag(value: Any) -> str:
    if not isinstance(value, str) or not _TAG_RE.fullmatch(value):
        raise ValidationError("TAG_INVALID", "manifest tag is invalid")
    if len(value) > MAX_TAG_LENGTH:
        raise ValidationError("TAG_INVALID", "manifest tag is too long")
    return value


def validate_reference(value: Any) -> tuple[str, str]:
    """Return (kind, value) where kind is 'digest' or 'tag'."""

    if not isinstance(value, str) or not value or len(value) > MAX_TAG_LENGTH + 7:
        raise ValidationError("REFERENCE_INVALID", "manifest reference is invalid")
    if value.startswith("sha256:"):
        return "digest", validate_digest(value, "manifest reference")
    return "tag", validate_tag(value)


def validate_repo_pattern(pattern: Any) -> str:
    """Validate an allowed-repository glob.

    ``*`` matches within one path segment; ``**`` matches across segments.
    A pattern is a repository name where segments may be ``*``/``**`` or a
    literal component. Anything else must be a valid repository component.
    """

    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_REPOSITORY_LENGTH:
        raise ValidationError("POLICY_INVALID", "repository pattern is invalid")
    if pattern.startswith("/") or pattern.endswith("/") or "//" in pattern or "\\" in pattern:
        raise ValidationError("POLICY_INVALID", "repository pattern has an empty or unsafe segment")
    for part in pattern.split("/"):
        if part in {"**", "*"}:
            continue
        if "*" in part:
            raise ValidationError("POLICY_INVALID", "wildcards must be whole path segments")
        if part in {".", ".."} or not _REPO_COMPONENT_RE.fullmatch(part):
            raise ValidationError("POLICY_INVALID", f"repository pattern component is invalid: {part!r}")
    return pattern


def repo_matches(pattern: str, repository: str) -> bool:
    """Match a validated repository against a validated pattern."""

    pat_parts = pattern.split("/")
    repo_parts = repository.split("/")

    def walk(pi: int, ri: int) -> bool:
        if pi == len(pat_parts):
            return ri == len(repo_parts)
        part = pat_parts[pi]
        if part == "**":
            if pi == len(pat_parts) - 1:
                return True
            for nxt in range(ri, len(repo_parts) + 1):
                if walk(pi + 1, nxt):
                    return True
            return False
        if ri >= len(repo_parts):
            return False
        if part == "*" or part == repo_parts[ri]:
            return walk(pi + 1, ri + 1)
        return False

    return walk(0, 0)


def validate_safe_request_path(raw_path: str) -> str:
    """Validate a raw URL path from the HTTP request line.

    Registry paths are rejected rather than normalized if they contain
    percent escapes, dot segments, duplicate slashes or control characters.
    """

    if not isinstance(raw_path, str) or not raw_path.startswith("/"):
        raise ValidationError("PATH_INVALID", "request path must start with '/'")
    if len(raw_path) > MAX_PATH_LENGTH:
        raise ValidationError("PATH_INVALID", "request path is too long")
    if "?" in raw_path or "#" in raw_path:
        raise ValidationError("PATH_INVALID", "request target must be a path only")
    if "%" in raw_path or "\\" in raw_path:
        raise ValidationError("PATH_INVALID", "percent escapes and backslashes are not allowed")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise ValidationError("PATH_INVALID", "request path contains control characters")
    if "//" in raw_path:
        raise ValidationError("PATH_INVALID", "request path contains an empty segment")
    segments = raw_path.split("/")
    if "." in segments or ".." in segments:
        raise ValidationError("PATH_INVALID", "request path contains a dot segment")
    return raw_path


def digest_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValidationError("JSON_INVALID", "value cannot be encoded as canonical JSON") from exc


def _depth(root: Any, limit: int) -> bool:
    stack = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            if depth > limit:
                return False
            for child in node.values() if isinstance(node, dict) else node:
                stack.append((child, depth + 1))
    return True


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON number: {value}")


def strict_json_loads(
    data: bytes,
    *,
    max_bytes: int = 4 * 1024 * 1024,
    max_depth: int = 32,
    max_nodes: int = 100_000,
    what: str = "JSON",
) -> Any:
    """Parse strict JSON with size, depth, node and duplicate-key limits."""

    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("JSON_INVALID", f"{what} must be bytes")
    if len(data) > max_bytes:
        raise ValidationError("JSON_TOO_LARGE", f"{what} exceeds the size limit")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("JSON_INVALID", f"{what} is not valid UTF-8") from exc
    # Cheap pre-scan rejects pathological nesting before the recursive parser
    # can exhaust the interpreter stack.
    depth = 0
    in_string = False
    escaped = False
    nodes = 0
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            nodes += 1
            if depth > max_depth or nodes > max_nodes:
                raise ValidationError("JSON_LIMIT", f"{what} exceeds JSON depth or node limits")
        elif ch in "}]":
            depth -= 1
        elif ch == ",":
            nodes += 1
            if nodes > max_nodes:
                raise ValidationError("JSON_LIMIT", f"{what} exceeds JSON node limits")
    if depth != 0 or in_string:
        raise ValidationError("JSON_INVALID", f"{what} has unbalanced JSON structure")
    try:
        value = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ValidationError("JSON_INVALID", f"{what} is not valid JSON") from exc
    if not _depth(value, max_depth):
        raise ValidationError("JSON_LIMIT", f"{what} exceeds JSON depth limit")
    return value


def ensure_private_dir(path: Path) -> Path:
    """Create/verify a directory under our data dir (no symlinks, 0700)."""

    path = Path(path)
    if path.exists() or path.is_symlink():
        st = os.lstat(path)
        if os.path.islink(path) or not os.path.isdir(path):
            raise ValidationError("CACHE_UNSAFE", f"cache directory is not a plain directory: {path.name}")
        if st.st_mode & 0o077:
            os.chmod(path, 0o700)
    else:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    return path


def ensure_data_root(data_dir: Path) -> Path:
    data_dir = Path(data_dir)
    if data_dir.exists() or data_dir.is_symlink():
        st = os.lstat(data_dir)
        if os.path.islink(data_dir) or not os.path.isdir(data_dir):
            raise ValidationError("CACHE_UNSAFE", "data_dir must be a plain directory, not a symlink")
    else:
        data_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(data_dir, 0o700)
    return data_dir


def atomic_write_private(target: Path, data: bytes, *, root: Path) -> None:
    """Atomically install bytes under ``root`` with 0600 permissions.

    Parent directories are created 0700 and checked not to be symlinks. The
    temporary file lives in the target directory and is fsynced before rename.
    """

    target = Path(target)
    root = Path(root)
    _assert_within(root, target)
    parent = target.parent
    _ensure_lineage(root, parent)
    if target.is_symlink():
        raise ValidationError("CACHE_UNSAFE", "refusing to replace a symlink in the cache")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
        os.chmod(target, 0o600)
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def _assert_within(root: Path, path: Path) -> None:
    root_resolved = os.path.abspath(root)
    path_resolved = os.path.abspath(path)
    if path_resolved != root_resolved and not path_resolved.startswith(root_resolved + os.sep):
        raise ValidationError("CACHE_UNSAFE", "cache path escapes data directory")


def _ensure_lineage(root: Path, parent: Path) -> None:
    root = Path(root)
    _assert_within(root, parent)
    current = root
    rel = parent.relative_to(root) if parent != root else Path()
    for part in rel.parts:
        current = current / part
        if not current.exists() and not current.is_symlink():
            current.mkdir(mode=0o700)
            os.chmod(current, 0o700)
        else:
            st = os.lstat(current)
            if os.path.islink(current) or not os.path.isdir(current):
                raise ValidationError("CACHE_UNSAFE", "cache path component is not a plain directory")
            if st.st_mode & 0o077:
                os.chmod(current, 0o700)
