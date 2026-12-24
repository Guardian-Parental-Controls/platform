"""Local verified artifact-store staging for offline rootless image builds.

The pipeline does not download or mirror packages. It validates a local
operator/verified-upstream-mirror store listing (JSON) and stages exact pinned
package payloads into the build context so ``podman build --network=none
--pull=never`` can install them offline. Actual package resolution/downloading
belongs to the package gate outside this package.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from .errors import ConfigError, StagingError
from .fsutils import ensure_regular_file, reject_path_traversal
from .recipe import (
    PACKAGE_MANAGERS,
    PACKAGE_NAME_PATTERN,
    PACKAGE_VERSION_PATTERN,
    UNPINNED_VERSION_WORDS,
    Recipe,
    StagedPackage,
    StagedPackages,
)

ARTIFACT_STORE_FORMAT = 'guardian-workspace-package-store-v1'
STORE_FIELDS = frozenset({'format', 'packages'})
STORE_PACKAGE_FIELDS = frozenset({'manager', 'name', 'version', 'sha256', 'file', 'size'})
STORE_SEGMENT_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$')
MANAGER_EXTENSIONS: dict[str, tuple[str, ...]] = {
    'apt': ('.deb',),
    'dnf': ('.rpm',),
    'apk': ('.apk',),
    'pip': ('.whl',),
    'npm': ('.tgz',),
}
MAX_STORE_MANIFEST_BYTES = 4_000_000
DEFAULT_MAX_PACKAGE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_TOTAL_PACKAGE_BYTES = 1024 * 1024 * 1024
MAX_STORE_ENTRIES = 2048


def _normalize_sha256(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise StagingError(f'Artifact store {field_name} must be a SHA-256 hex digest.')
    text = value[len('sha256:'):] if value.startswith('sha256:') else value
    if not re.match(r'^[0-9a-f]{64}$', text):
        raise StagingError(f'Artifact store {field_name} must be a 64-character lowercase hex digest.')
    return text


def _validate_relative_store_path(value: Any) -> tuple[str, ...]:
    if not isinstance(value, str) or not value or len(value) > 300:
        raise StagingError('Artifact store package file must be a relative path string.')
    if '\\' in value or '\x00' in value:
        raise StagingError('Artifact store package file contains an unsafe character.')
    try:
        reject_path_traversal(value, label='Artifact store package file')
    except ConfigError as exc:
        raise StagingError(exc.message) from exc
    if value.startswith('/'):
        raise StagingError('Artifact store package file must be relative, not absolute.')
    parts = value.split('/')
    if any(part in ('', '.', '..') or not STORE_SEGMENT_PATTERN.match(part) for part in parts):
        raise StagingError('Artifact store package file contains an unsafe path segment.')
    return tuple(parts)


def _load_store_entries(store_manifest_path: str | os.PathLike[str]) -> tuple[Path, dict[tuple[str, str], dict[str, Any]]]:
    path = ensure_regular_file(store_manifest_path, label='Artifact store manifest')
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise StagingError('Could not inspect artifact store manifest.') from exc
    if size > MAX_STORE_MANIFEST_BYTES:
        raise StagingError(f'Artifact store manifest exceeds the {MAX_STORE_MANIFEST_BYTES}-byte limit.')
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, ValueError) as exc:
        raise StagingError('Artifact store manifest is not valid UTF-8 JSON.') from exc
    if not isinstance(raw, dict):
        raise StagingError('Artifact store manifest must be a JSON object.')
    unknown = set(raw) - STORE_FIELDS
    if unknown:
        raise StagingError(f'Artifact store manifest contains unknown fields: {", ".join(sorted(unknown))}.')
    if raw.get('format') != ARTIFACT_STORE_FORMAT:
        raise StagingError(f'Artifact store manifest must use format {ARTIFACT_STORE_FORMAT}.')
    packages = raw.get('packages')
    if not isinstance(packages, list):
        raise StagingError('Artifact store manifest packages must be a list.')
    if len(packages) > MAX_STORE_ENTRIES:
        raise StagingError(f'Artifact store manifest exceeds the {MAX_STORE_ENTRIES}-entry limit.')
    root = path.parent
    if root.is_symlink() or not root.is_dir():
        raise StagingError('Artifact store root must be a real directory.')
    entries: dict[tuple[str, str], dict[str, Any]] = {}
    for index, item in enumerate(packages):
        if not isinstance(item, dict):
            raise StagingError(f'Artifact store packages[{index}] must be an object.')
        unknown_fields = set(item) - STORE_PACKAGE_FIELDS
        if unknown_fields:
            raise StagingError(
                f'Artifact store packages[{index}] contains unknown fields: '
                + ', '.join(sorted(unknown_fields))
                + '.',
            )
        manager = item.get('manager')
        if not isinstance(manager, str) or manager not in PACKAGE_MANAGERS:
            raise StagingError(
                f'Artifact store packages[{index}].manager must be one of: {", ".join(sorted(PACKAGE_MANAGERS))}.',
            )
        name = item.get('name')
        if not isinstance(name, str) or not PACKAGE_NAME_PATTERN.match(name) or '..' in name:
            raise StagingError(f'Artifact store packages[{index}].name is not a safe package name.')
        version = item.get('version')
        if (
            not isinstance(version, str)
            or not PACKAGE_VERSION_PATTERN.match(version)
            or version.lower() in UNPINNED_VERSION_WORDS
        ):
            raise StagingError(f'Artifact store packages[{index}].version is not a pinned version.')
        sha256_hex = _normalize_sha256(item.get('sha256'), field_name=f'packages[{index}].sha256')
        parts = _validate_relative_store_path(item.get('file'))
        if not any(item['file'].endswith(ext) for ext in MANAGER_EXTENSIONS[manager]):
            allowed = ', '.join(MANAGER_EXTENSIONS[manager])
            raise StagingError(
                f'Artifact store packages[{index}].file must have an allowed {manager} extension ({allowed}).',
            )
        expected_size = item.get('size')
        if expected_size is not None:
            if not isinstance(expected_size, int) or isinstance(expected_size, bool) or expected_size <= 0:
                raise StagingError(f'Artifact store packages[{index}].size must be a positive integer.')
        identity = (manager, name)
        if identity in entries:
            raise StagingError(f'Artifact store contains duplicate package entry for {manager}:{name}.')
        entries[identity] = {
            'manager': manager,
            'name': name,
            'version': version,
            'sha256': sha256_hex,
            'file': item['file'],
            'parts': parts,
            'size': expected_size,
        }
    return root, entries


def _read_verified_payload(
    root: Path,
    entry: dict[str, Any],
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    total_so_far: int,
) -> tuple[bytes, int]:
    current = root
    for part in entry['parts']:
        current = current / part
        if current.is_symlink():
            raise StagingError('Artifact store package path must not contain symlinks.')
    if not current.exists() or not current.is_file():
        raise StagingError(f'Artifact store package file is missing: {entry["file"]}.')
    try:
        resolved = current.resolve(strict=True)
        resolved.relative_to(root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise StagingError('Artifact store package path escapes the store root.') from exc
    try:
        actual_size = current.stat().st_size
    except OSError as exc:
        raise StagingError(f'Could not inspect artifact store package file {entry["file"]}.') from exc
    if entry['size'] is not None and actual_size != entry['size']:
        raise StagingError(
            f'Artifact store package {entry["manager"]}:{entry["name"]} size {actual_size} does not match listing {entry["size"]}.',
        )
    if actual_size <= 0:
        raise StagingError(f'Artifact store package file {entry["file"]} is empty.')
    if actual_size > max_file_bytes:
        raise StagingError(f'Artifact store package file {entry["file"]} exceeds the {max_file_bytes}-byte limit.')
    if total_so_far + actual_size > max_total_bytes:
        raise StagingError(f'Staged package payloads exceed the {max_total_bytes}-byte total limit.')
    fd = None
    try:
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(current, flags)
        with os.fdopen(fd, 'rb') as handle:
            fd = None
            data = handle.read(max_file_bytes + 1)
    except OSError as exc:
        raise StagingError(f'Could not read artifact store package file {entry["file"]}.') from exc
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > max_file_bytes:
        raise StagingError(f'Artifact store package file {entry["file"]} exceeds the {max_file_bytes}-byte limit.')
    if len(data) != actual_size:
        raise StagingError(f'Artifact store package file {entry["file"]} changed while being read.')
    digest = hashlib.sha256(data).hexdigest()
    if digest != entry['sha256']:
        raise StagingError(
            f'Artifact store package {entry["manager"]}:{entry["name"]} sha256 does not match its verified listing.',
        )
    return data, actual_size


def stage_recipe_packages(
    recipe: Recipe,
    artifact_store: str | os.PathLike[str],
    *,
    max_file_bytes: int = DEFAULT_MAX_PACKAGE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_PACKAGE_BYTES,
) -> StagedPackages:
    """Validate a local artifact store and stage all package-install inputs.

    Every package referenced by a ``package-install`` build step must exist in
    the listing with the exact pinned version and SHA-256 from the recipe, and
    the file on disk must match that hash.
    """
    if not isinstance(recipe, Recipe):
        raise StagingError('Staging requires a validated Recipe.')
    if not isinstance(max_file_bytes, int) or max_file_bytes <= 0:
        raise StagingError('max_file_bytes must be a positive integer.')
    if not isinstance(max_total_bytes, int) or max_total_bytes <= 0:
        raise StagingError('max_total_bytes must be a positive integer.')

    root, store_entries = _load_store_entries(artifact_store)
    needed: dict[tuple[str, str], dict[str, str]] = {}
    for step in recipe.build:
        if step['op'] != 'run' or step['kind'] != 'package-install':
            continue
        manager = step['manager']
        for package in step['packages']:
            identity = (manager, package['name'])
            needed.setdefault(identity, package)

    staged: list[StagedPackage] = []
    total = 0
    for identity in sorted(needed):
        package = needed[identity]
        store_entry = store_entries.get(identity)
        if store_entry is None:
            raise StagingError(
                f'Package {package["manager"]}:{package["name"]}@{package["version"]} is not present in the artifact store.',
            )
        if store_entry['version'] != package['version'] or store_entry['sha256'] != package['sha256']:
            raise StagingError(
                f'Artifact store metadata for {package["manager"]}:{package["name"]} does not match the pinned recipe version/sha256.',
            )
        data, size = _read_verified_payload(
            root,
            store_entry,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            total_so_far=total,
        )
        total += size
        manager = package['manager']
        extensions = MANAGER_EXTENSIONS[manager]
        extension = next(ext for ext in extensions if store_entry['file'].endswith(ext))
        safe_name = re.sub(r'[^A-Za-z0-9._+-]', '_', package['name'])
        filename = f'{safe_name[:60]}-{package["sha256"][:16]}{extension}'
        context_path = f'files/packages/{manager}/{filename}'
        container_path = f'/run/guardian/packages/{manager}/{filename}'
        staged.append(StagedPackage(
            manager=manager,
            name=package['name'],
            version=package['version'],
            sha256=package['sha256'],
            context_path=context_path,
            container_path=container_path,
            size=size,
            data=data,
        ))
    return StagedPackages(tuple(staged))
