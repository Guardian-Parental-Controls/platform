"""Signed distributable guest bundles and local rootless load verification.

A bundle is a private-mode directory containing an OCI archive produced by
``podman save --format oci-archive``, deterministic SBOM and recipe snapshot,
a canonical provenance manifest and an Ed25519 signature over that manifest.
Nothing here pushes, exports to a registry, downloads, or runs containers.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .builder import (
    CommandResult,
    inspect_command,
    parse_image_id,
)
from .errors import BuildError, BundleError, ConfigError, SignatureError
from .fsutils import atomic_write_bytes
from .recipe import (
    CONTAINER_PROFILES,
    KNOWN_PROFILES,
    PACKAGE_MANAGERS,
    PACKAGE_NAME_PATTERN,
    PACKAGE_VERSION_PATTERN,
    SHA256_HEX_PATTERN,
    SHA256_IMAGE_ID_PATTERN,
    VERSION_PATTERN,
    Recipe,
    parse_recipe,
    recipe_snapshot_bytes,
)
from .sbom import generate_sbom_bytes, serialize_sbom
from .signed import (
    KEY_ID_PATTERN,
    ensure_trusted_signing_key,
    load_trusted_keys,
    sign_payload,
    verify_signature,
)

BUILDER_VERSION = '0.2.0'
BUNDLE_FORMAT = 'guardian-workspace-guest-bundle-v1'
BUNDLE_SIGNATURE_FORMAT = 'guardian-workspace-guest-bundle-signature-v1'
BUNDLE_ARCHIVE_NAME = 'image.oci.tar'
BUNDLE_MANIFEST_NAME = 'manifest.json'
BUNDLE_SIGNATURE_NAME = 'signature.json'
BUNDLE_SBOM_NAME = 'sbom.json'
BUNDLE_RECIPE_NAME = 'recipe.json'
BUNDLE_FILE_NAMES = frozenset({
    BUNDLE_ARCHIVE_NAME,
    BUNDLE_MANIFEST_NAME,
    BUNDLE_SIGNATURE_NAME,
    BUNDLE_SBOM_NAME,
    BUNDLE_RECIPE_NAME,
})
DEFAULT_MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
MAX_MANIFEST_BYTES = 1_000_000
MAX_SBOM_BYTES = 10_000_000
MAX_RECIPE_BYTES = 1_000_000
MAX_OCI_METADATA_BLOB_BYTES = 4_000_000
MAX_OCI_INDEX_BYTES = 1_000_000
MAX_OCI_LAYOUT_BYTES = 10_000
CREATED_AT_PATTERN = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$')
IMAGE_REF_PATTERN = re.compile(r'^localhost/guardian-workspace-[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
BUILDER_VERSION_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$')


class BundleRunnerProtocol(Protocol):
    podman: str

    def ensure_rootless(self) -> None: ...

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        max_output_bytes: int | None = None,
    ) -> CommandResult: ...


def _normalize_digest(value: Any, *, field_name: str, error_type=BundleError) -> str:
    if not isinstance(value, str):
        raise error_type(f'Bundle manifest {field_name} must be a digest string.')
    text = value
    if text.startswith('sha256:'):
        text = text[len('sha256:'):]
    if not SHA256_HEX_PATTERN.match(text):
        raise error_type(f'Bundle manifest {field_name} must be a lowercase 64-hex SHA-256 digest or sha256:<hex>.')
    return text


def _prefixed_digest(hex_value: str) -> str:
    return 'sha256:' + hex_value


def canonical_manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def bundle_signature_payload(key_id: str, manifest: Mapping[str, Any]) -> bytes:
    return json.dumps(
        {
            'format': BUNDLE_SIGNATURE_FORMAT,
            'key_id': key_id,
            'manifest': manifest,
        },
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
    ).encode('utf-8')


def normalize_created_at(value: str | None) -> str:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    if not isinstance(value, str) or len(value) > 64 or '\x00' in value or not CREATED_AT_PATTERN.match(value):
        raise BundleError('Bundle created_at must be an ISO-8601 UTC timestamp such as 2026-01-01T00:00:00Z.')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise BundleError('Bundle created_at is not a valid ISO-8601 timestamp.') from exc
    if parsed.tzinfo is None:
        raise BundleError('Bundle created_at must include a UTC offset or Z suffix.')
    return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def save_command(podman: str, archive_path: str | os.PathLike[str], image_ref: str) -> list[str]:
    return [
        podman,
        'save',
        '--format',
        'oci-archive',
        '--output',
        os.fspath(archive_path),
        image_ref,
    ]


def load_command(podman: str, archive_path: str | os.PathLike[str]) -> list[str]:
    return [podman, 'load', '--input', os.fspath(archive_path)]


def _validate_archive_member_name(name: str) -> str:
    if not isinstance(name, str) or not name or len(name) > 512:
        raise BundleError('OCI archive contains an invalid member name.')
    if '\x00' in name or '\\' in name:
        raise BundleError('OCI archive contains an unsafe member name.')
    if name.startswith('/'):
        raise BundleError('OCI archive contains an absolute member path.')
    trimmed = name.rstrip('/')
    if not trimmed:
        raise BundleError('OCI archive contains an invalid directory member path.')
    parts = trimmed.split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise BundleError('OCI archive contains a path traversal or non-normalized member path.')
    if any(not re.match(r'^[A-Za-z0-9][A-Za-z0-9._+-]*$', part) for part in parts):
        raise BundleError('OCI archive contains an unsafe member path segment.')
    return trimmed


@dataclass(frozen=True)
class OciArchiveInfo:
    config_digest: str
    manifest_digest: str
    member_count: int
    archive_sha256: str
    archive_size: int


def _open_regular_nofollow(path: Path, *, label: str):
    if path.is_symlink():
        raise ConfigError(f'{label} must be a regular file, not a symlink.')
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    except FileNotFoundError as exc:
        raise BundleError(f'{label} is missing.') from exc
    except OSError as exc:
        raise BundleError(f'Could not open {label}.') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BundleError(f'{label} must be a regular file.')
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def _read_regular_bounded(path: Path, *, max_bytes: int, label: str) -> bytes:
    fd, info = _open_regular_nofollow(path, label=label)
    try:
        if info.st_size > max_bytes:
            raise BundleError(f'{label} exceeds the {max_bytes}-byte limit.')
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b''.join(chunks)
        if len(data) > max_bytes:
            raise BundleError(f'{label} exceeds the {max_bytes}-byte limit.')
        return data
    finally:
        os.close(fd)


def _hash_regular_archive(path: Path, *, max_bytes: int) -> tuple[str, int]:
    fd, info = _open_regular_nofollow(path, label='Bundle image archive')
    try:
        if not stat.S_ISREG(info.st_mode):
            raise BundleError('Bundle image archive must be a regular file.')
        if info.st_size <= 0:
            raise BundleError('Bundle image archive is empty.')
        if info.st_size > max_bytes:
            raise BundleError(f'Bundle image archive exceeds the {max_bytes}-byte limit.')
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise BundleError(f'Bundle image archive exceeds the {max_bytes}-byte limit.')
            hasher.update(chunk)
        return hasher.hexdigest(), total
    finally:
        os.close(fd)


def inspect_oci_archive(archive_path: str | os.PathLike[str], *, max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES) -> OciArchiveInfo:
    """Validate an OCI archive's members and resolve its OCI config digest.

    Rejects absolute/traversal member names, symlinks, hardlinks, devices,
    FIFOs, duplicate names, and non-regular special members before parsing the
    index/manifest/config JSON blobs.
    """
    path = Path(archive_path)
    if path.is_symlink():
        raise ConfigError('Bundle image archive must be a regular file, not a symlink.')
    if not path.exists() or not path.is_file():
        raise BundleError('Bundle image archive is missing or not a regular file.')
    archive_sha256, archive_size = _hash_regular_archive(path, max_bytes=max_archive_bytes)
    fd, _info = _open_regular_nofollow(path, label='Bundle image archive')
    small_members: dict[str, bytes] = {}
    seen: set[str] = set()
    member_count = 0
    try:
        with os.fdopen(fd, 'rb') as fileobj:
            fd = -1
            try:
                with tarfile.open(fileobj=fileobj, mode='r:*') as archive:
                    members = archive.getmembers()
            except (tarfile.TarError, OSError, EOFError) as exc:
                raise BundleError('Bundle image archive is not a readable tar archive.') from exc
    finally:
        if fd >= 0:
            os.close(fd)

    # Validate member metadata first without extracting anything.
    for member in members:
        member_count += 1
        name = _validate_archive_member_name(member.name)
        if member.issym() or member.islnk():
            raise BundleError('OCI archive must not contain symlinks or hardlinks.')
        if member.ischr() or member.isblk() or member.isfifo():
            raise BundleError('OCI archive must not contain device nodes or FIFOs.')
        if not (member.isreg() or member.isdir()):
            raise BundleError('OCI archive contains a non-regular special member.')
        normalized = name
        if normalized in seen:
            raise BundleError('OCI archive contains duplicate member names.')
        seen.add(normalized)
    for required in ('oci-layout', 'index.json'):
        if required not in seen:
            raise BundleError(f'OCI archive is missing required member {required!r}.')

    # Read small metadata members in a second pass, refusing symlinks again.
    wanted = {'oci-layout', 'index.json'}
    fd, _info = _open_regular_nofollow(path, label='Bundle image archive')
    try:
        with os.fdopen(fd, 'rb') as fileobj:
            fd = -1
            try:
                with tarfile.open(fileobj=fileobj, mode='r:*') as archive:
                    for member in archive.getmembers():
                        name = _validate_archive_member_name(member.name)
                        if not member.isreg() or name not in wanted:
                            continue
                        cap = MAX_OCI_INDEX_BYTES if name == 'index.json' else MAX_OCI_LAYOUT_BYTES
                        if member.size > cap:
                            raise BundleError(f'OCI archive member {name} exceeds the metadata size cap.')
                        handle = archive.extractfile(member)
                        if handle is None:
                            raise BundleError(f'Could not read OCI archive member {name}.')
                        data = handle.read(cap + 1)
                        if len(data) > cap:
                            raise BundleError(f'OCI archive member {name} exceeds the metadata size cap.')
                        small_members[name] = data
            except (tarfile.TarError, OSError, EOFError) as exc:
                raise BundleError('Bundle image archive is not a readable tar archive.') from exc
    finally:
        if fd >= 0:
            os.close(fd)

    try:
        layout = json.loads(small_members['oci-layout'].decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise BundleError('OCI archive oci-layout is not valid JSON.') from exc
    if not isinstance(layout, dict) or layout.get('imageLayoutVersion') != '1.0.0':
        raise BundleError('OCI archive oci-layout must declare imageLayoutVersion 1.0.0.')
    try:
        index = json.loads(small_members['index.json'].decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise BundleError('OCI archive index.json is not valid JSON.') from exc
    if not isinstance(index, dict) or not isinstance(index.get('manifests'), list) or not index['manifests']:
        raise BundleError('OCI archive index.json must contain at least one manifest descriptor.')
    descriptors = index['manifests']
    selected = None
    for descriptor in descriptors:
        if not isinstance(descriptor, dict):
            raise BundleError('OCI archive index descriptor must be an object.')
        digest = descriptor.get('digest')
        if not isinstance(digest, str) or not SHA256_IMAGE_ID_PATTERN.match(digest):
            raise BundleError('OCI archive index descriptor digest must be sha256:<64 lowercase hex>.')
        media_type = descriptor.get('mediaType', '')
        if media_type in (
            'application/vnd.oci.image.manifest.v1+json',
            'application/vnd.docker.distribution.manifest.v2+json',
            '',
        ):
            selected = descriptor
            break
    if selected is None:
        raise BundleError('OCI archive index does not contain a single-image manifest descriptor.')
    manifest_digest = selected['digest']
    manifest_hex = manifest_digest[len('sha256:'):]
    manifest_member = f'blobs/sha256/{manifest_hex}'
    if manifest_member not in seen:
        raise BundleError('OCI archive is missing its manifest blob.')

    # Read manifest and config blobs with bounded metadata sizes/hashes.
    def read_blob(digest_hex: str, *, cap: int, label: str) -> bytes:
        member_name = f'blobs/sha256/{digest_hex}'
        if member_name not in seen:
            raise BundleError(f'OCI archive is missing its {label} blob.')
        fd2, _info2 = _open_regular_nofollow(path, label='Bundle image archive')
        try:
            with os.fdopen(fd2, 'rb') as fileobj2:
                try:
                    with tarfile.open(fileobj=fileobj2, mode='r:*') as archive2:
                        target = archive2.getmember(member_name)
                        if target.issym() or target.islnk() or not target.isreg():
                            raise BundleError(f'OCI archive {label} blob must be a regular file.')
                        if target.size > cap:
                            raise BundleError(f'OCI archive {label} blob exceeds the metadata size cap.')
                        handle = archive2.extractfile(target)
                        if handle is None:
                            raise BundleError(f'Could not read OCI archive {label} blob.')
                        data = handle.read(cap + 1)
                except KeyError as exc:
                    raise BundleError(f'OCI archive is missing its {label} blob.') from exc
                except (tarfile.TarError, OSError, EOFError) as exc:
                    raise BundleError('Bundle image archive is not a readable tar archive.') from exc
        finally:
            pass
        if len(data) > cap:
            raise BundleError(f'OCI archive {label} blob exceeds the metadata size cap.')
        if hashlib.sha256(data).hexdigest() != digest_hex:
            raise BundleError(f'OCI archive {label} blob sha256 does not match its descriptor digest.')
        return data

    manifest_bytes = read_blob(manifest_hex, cap=MAX_OCI_METADATA_BLOB_BYTES, label='manifest')
    try:
        oci_manifest = json.loads(manifest_bytes.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise BundleError('OCI archive image manifest is not valid JSON.') from exc
    if not isinstance(oci_manifest, dict):
        raise BundleError('OCI archive image manifest must be a JSON object.')
    config = oci_manifest.get('config')
    if not isinstance(config, dict):
        raise BundleError('OCI archive image manifest is missing its config descriptor.')
    config_digest = config.get('digest')
    if not isinstance(config_digest, str) or not SHA256_IMAGE_ID_PATTERN.match(config_digest):
        raise BundleError('OCI archive config descriptor digest must be sha256:<64 lowercase hex>.')
    config_bytes = read_blob(config_digest[len('sha256:'):], cap=MAX_OCI_METADATA_BLOB_BYTES, label='config')
    try:
        config_json = json.loads(config_bytes.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise BundleError('OCI archive image config is not valid JSON.') from exc
    if not isinstance(config_json, dict):
        raise BundleError('OCI archive image config must be a JSON object.')
    return OciArchiveInfo(
        config_digest=config_digest,
        manifest_digest=manifest_digest,
        member_count=member_count,
        archive_sha256=archive_sha256,
        archive_size=archive_size,
    )


def _validate_manifest_structure(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise BundleError('Bundle manifest must be a JSON object.')
    required = {
        'format',
        'profile',
        'version',
        'image_ref',
        'image_id',
        'archive',
        'config_digest',
        'base_image_digest',
        'recipe_sha256',
        'sbom_sha256',
        'builder_version',
        'created_at',
        'packages',
    }
    unknown = set(raw) - required
    if unknown:
        raise BundleError('Bundle manifest contains unknown fields: ' + ', '.join(sorted(unknown)) + '.')
    missing = required - set(raw)
    if missing:
        raise BundleError('Bundle manifest is missing required fields: ' + ', '.join(sorted(missing)) + '.')
    if raw.get('format') != BUNDLE_FORMAT:
        raise BundleError(f'Bundle manifest must use format {BUNDLE_FORMAT}.')
    profile = raw.get('profile')
    if not isinstance(profile, str) or profile not in KNOWN_PROFILES or profile not in CONTAINER_PROFILES:
        raise BundleError('Bundle manifest profile is unknown or requires a VM; VM profiles cannot be bundled.')
    version = raw.get('version')
    if not isinstance(version, str) or not VERSION_PATTERN.match(version):
        raise BundleError('Bundle manifest version is invalid.')
    image_id = raw.get('image_id')
    if not isinstance(image_id, str) or not SHA256_IMAGE_ID_PATTERN.match(image_id):
        raise BundleError('Bundle manifest image_id must be sha256:<64 lowercase hex>.')
    image_ref = raw.get('image_ref')
    expected_ref = f'localhost/guardian-workspace-{profile}:{version}'
    if image_ref != expected_ref:
        raise BundleError(f'Bundle manifest image_ref must be {expected_ref!r}.')
    config_digest = raw.get('config_digest')
    if not isinstance(config_digest, str) or not SHA256_IMAGE_ID_PATTERN.match(config_digest):
        raise BundleError('Bundle manifest config_digest must be sha256:<64 lowercase hex>.')
    if config_digest != image_id:
        raise BundleError('Bundle manifest config_digest must equal the built image_id config digest.')
    base_digest = raw.get('base_image_digest')
    if not isinstance(base_digest, str) or not SHA256_IMAGE_ID_PATTERN.match(base_digest):
        raise BundleError('Bundle manifest base_image_digest must be sha256:<64 lowercase hex>.')
    for field_name in ('recipe_sha256', 'sbom_sha256'):
        _normalize_digest(raw.get(field_name), field_name=field_name)
    builder_version = raw.get('builder_version')
    if not isinstance(builder_version, str) or not BUILDER_VERSION_PATTERN.match(builder_version):
        raise BundleError('Bundle manifest builder_version is invalid.')
    created_at = raw.get('created_at')
    if not isinstance(created_at, str) or normalize_created_at(created_at) != created_at:
        raise BundleError('Bundle manifest created_at must be a normalized UTC ISO-8601 timestamp.')
    archive = raw.get('archive')
    if not isinstance(archive, dict) or set(archive) != {'path', 'sha256', 'size'}:
        raise BundleError('Bundle manifest archive must contain exactly path, sha256 and size.')
    if archive.get('path') != BUNDLE_ARCHIVE_NAME:
        raise BundleError(f'Bundle manifest archive.path must be {BUNDLE_ARCHIVE_NAME!r}.')
    _normalize_digest(archive.get('sha256'), field_name='archive.sha256')
    size = archive.get('size')
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise BundleError('Bundle manifest archive.size must be a positive integer.')
    packages = raw.get('packages')
    if not isinstance(packages, list):
        raise BundleError('Bundle manifest packages must be a list.')
    normalized_packages: list[dict[str, str]] = []
    previous_key: tuple[str, str, str, str] | None = None
    for index, item in enumerate(packages):
        if not isinstance(item, dict) or set(item) != {'manager', 'name', 'version', 'sha256'}:
            raise BundleError(f'Bundle manifest packages[{index}] must contain manager, name, version and sha256.')
        manager = item.get('manager')
        name = item.get('name')
        version = item.get('version')
        if not isinstance(manager, str) or manager not in PACKAGE_MANAGERS:
            raise BundleError(f'Bundle manifest packages[{index}].manager is invalid.')
        if not isinstance(name, str) or not PACKAGE_NAME_PATTERN.match(name) or '..' in name:
            raise BundleError(f'Bundle manifest packages[{index}].name is invalid.')
        if not isinstance(version, str) or not PACKAGE_VERSION_PATTERN.match(version):
            raise BundleError(f'Bundle manifest packages[{index}].version is invalid.')
        sha = _normalize_digest(item.get('sha256'), field_name=f'packages[{index}].sha256')
        key = (manager, name, version, sha)
        if previous_key is not None and key < previous_key:
            raise BundleError('Bundle manifest packages must be deterministically sorted.')
        previous_key = key
        normalized_packages.append({'manager': manager, 'name': name, 'version': version, 'sha256': sha})
    return raw


def verify_bundle_signature(
    manifest: Mapping[str, Any],
    signature_document: Any,
    trusted_keys: Mapping[str, str],
) -> str:
    if not isinstance(signature_document, dict):
        raise SignatureError('Bundle signature must be a JSON object.')
    if set(signature_document) != {'format', 'key_id', 'signature'}:
        raise SignatureError('Bundle signature must contain exactly format, key_id and signature.')
    if signature_document.get('format') != BUNDLE_SIGNATURE_FORMAT:
        raise SignatureError(f'Bundle signature must use format {BUNDLE_SIGNATURE_FORMAT}.')
    key_id = signature_document.get('key_id')
    signature = signature_document.get('signature')
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
        raise SignatureError('Bundle signature key_id is invalid.')
    if not isinstance(signature, str) or not signature:
        raise SignatureError('Bundle is missing its signature value.')
    trusted = trusted_keys.get(key_id)
    if trusted is None:
        raise SignatureError('Bundle was signed by a key that is not locally trusted.')
    payload = bundle_signature_payload(key_id, manifest)
    if not verify_signature(trusted, payload, signature):
        raise SignatureError('Bundle signature is invalid (manifest was tampered with or key mismatched).')
    return key_id


def _resolve_trusted_keys(trusted_keys: Mapping[str, str] | str | os.PathLike[str]) -> dict[str, str]:
    if isinstance(trusted_keys, Mapping):
        return dict(trusted_keys)
    return load_trusted_keys(trusted_keys)


def _ensure_output_parent(path: Path, *, label: str) -> Path:
    parent = path.parent
    if parent.is_symlink():
        raise BundleError(f'{label} parent directory must not be a symlink.')
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise BundleError(f'Could not prepare {label} parent directory.') from exc
    if parent.is_symlink() or not parent.is_dir():
        raise BundleError(f'{label} parent must be a real directory.')
    return parent


def _validate_output_bundle_dir(output_dir: Path) -> None:
    if output_dir.is_symlink():
        raise BundleError('Bundle output directory must not be a symlink.')
    if output_dir.exists():
        raise BundleError('Bundle output directory already exists; refusing to overwrite an existing bundle.')


def _parse_recipe_snapshot(raw: Any) -> Recipe:
    """Re-validate a canonical recipe snapshot produced by Recipe.to_dict().

    ``Recipe.to_dict()`` keeps normalized run steps whose ``packages`` entries
    are resolved package objects, so convert those back to package names before
    running the strict recipe parser again.
    """
    if not isinstance(raw, dict):
        raise BundleError('Bundle recipe snapshot must be a JSON object.')
    normalized = dict(raw)
    build = normalized.get('build')
    if isinstance(build, list):
        converted_build: list[Any] = []
        for step in build:
            if (
                isinstance(step, dict)
                and step.get('op') == 'run'
                and isinstance(step.get('packages'), list)
            ):
                names: list[Any] = []
                for item in step['packages']:
                    if isinstance(item, dict) and isinstance(item.get('name'), str):
                        names.append(item['name'])
                    else:
                        names.append(item)
                new_step = dict(step)
                new_step['packages'] = names
                converted_build.append(new_step)
            else:
                converted_build.append(step)
        normalized['build'] = converted_build
    try:
        return parse_recipe(normalized)
    except ConfigError as exc:
        raise BundleError(f'Bundle recipe snapshot is invalid: {exc.message}') from exc


def _build_manifest_packages(recipe: Recipe) -> list[dict[str, str]]:
    packages = [
        {
            'manager': package['manager'],
            'name': package['name'],
            'version': package['version'],
            'sha256': package['sha256'],
        }
        for package in recipe.packages
    ]
    packages.sort(key=lambda item: (item['manager'], item['name'], item['version'], item['sha256']))
    return packages


def _field_from_result(result: Any, name: str, default: Any = None) -> Any:
    if isinstance(result, Mapping):
        return result.get(name, default)
    return getattr(result, name, default)


def package_image(
    recipe: Recipe | Mapping[str, Any],
    build_result: Any,
    *,
    output_dir: str | os.PathLike[str],
    runner: BundleRunnerProtocol,
    key_id: str,
    private_key: Ed25519PrivateKey,
    trusted_keys: Mapping[str, str] | str | os.PathLike[str],
    created_at: str | None = None,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    timeout: float = 600.0,
    max_output_bytes: int = 1_000_000,
    builder_version: str = BUILDER_VERSION,
) -> dict[str, Any]:
    """Save a local image to an OCI archive and write a signed guest bundle."""
    validated = recipe if isinstance(recipe, Recipe) else parse_recipe(recipe)
    if validated.requires_vm or validated.vm_only or validated.profile not in CONTAINER_PROFILES:
        raise BundleError('VM-only profiles cannot be packaged as container guest bundles.')
    if not isinstance(max_archive_bytes, int) or max_archive_bytes <= 0:
        raise BundleError('max_archive_bytes must be a positive integer.')
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise BundleError('Packaging timeout must be a positive number of seconds.')
    if not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
        raise BundleError('Packaging output cap must be a positive integer.')

    profile = _field_from_result(build_result, 'profile')
    version = _field_from_result(build_result, 'version')
    image_id = _field_from_result(build_result, 'image_id')
    image_ref = _field_from_result(build_result, 'image_ref')
    result_sbom_digest = _field_from_result(build_result, 'sbom_digest')
    if profile != validated.profile or version != validated.version:
        raise BundleError('Build result profile/version does not match the validated recipe.')
    if not isinstance(image_id, str) or not SHA256_IMAGE_ID_PATTERN.match(image_id):
        raise BundleError('Build result image_id must be sha256:<64 lowercase hex>.')
    expected_ref = f'localhost/guardian-workspace-{validated.profile}:{validated.version}'
    if image_ref != expected_ref:
        raise BundleError(f'Build result image_ref must be {expected_ref!r}.')

    resolved_trusted = _resolve_trusted_keys(trusted_keys)
    ensure_trusted_signing_key(key_id, private_key, resolved_trusted)

    sbom, sbom_bytes, sbom_digest = generate_sbom_bytes(validated)
    if result_sbom_digest is not None and result_sbom_digest != sbom_digest:
        raise BundleError('Build result sbom_digest does not match the deterministic SBOM generated from the recipe.')
    if serialize_sbom(sbom) != sbom_bytes:
        raise BundleError('Deterministic SBOM serialization mismatch.')
    recipe_bytes = recipe_snapshot_bytes(validated)
    recipe_sha_hex = hashlib.sha256(recipe_bytes).hexdigest()
    normalized_created_at = normalize_created_at(created_at)

    output_path = Path(output_dir)
    _validate_output_bundle_dir(output_path)
    parent = _ensure_output_parent(output_path, label='Bundle output directory')
    if not isinstance(getattr(runner, 'podman', None), str) or not runner.podman:
        raise BuildError('Injected Podman runner must expose a podman executable name.')
    runner.ensure_rootless()
    podman = runner.podman

    temp_dir = Path(tempfile.mkdtemp(prefix='.guardian-bundle-', dir=os.fspath(parent)))
    os.chmod(temp_dir, 0o700)
    try:
        archive_path = temp_dir / BUNDLE_ARCHIVE_NAME
        deadline = time.monotonic() + float(timeout)
        argv = save_command(podman, archive_path, expected_ref)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BuildError('Image packaging exceeded its time budget before podman save.')
        try:
            result = runner.run(argv, timeout=remaining, max_output_bytes=max_output_bytes)
        except BuildError:
            raise
        except Exception as exc:  # pragma: no cover - defensive guard for injected runners
            raise BuildError(f'Podman runner failed unexpectedly during save: {exc}') from exc
        if not all(hasattr(result, attr) for attr in ('returncode', 'stdout', 'stderr')):
            raise BuildError('Podman runner returned an invalid result object during save.')
        if result.returncode != 0:
            detail = (str(result.stderr) or str(result.stdout) or '').strip()
            if len(detail) > 1000:
                detail = detail[:1000] + '...'
            suffix = f': {detail}' if detail else ''
            raise BuildError(f'Rootless podman save failed with exit code {result.returncode}{suffix}.')
        if archive_path.is_symlink() or not archive_path.exists() or not archive_path.is_file():
            raise BuildError('Rootless podman save did not produce a regular OCI archive file.')
        archive_size = archive_path.stat().st_size
        if archive_size <= 0:
            raise BuildError('Rootless podman save produced an empty OCI archive.')
        if archive_size > max_archive_bytes:
            raise BuildError(
                f'OCI archive exceeds the configured {max_archive_bytes}-byte size cap ({archive_size} bytes).',
            )
        os.chmod(archive_path, 0o600)
        archive_info = inspect_oci_archive(archive_path, max_archive_bytes=max_archive_bytes)
        if archive_info.config_digest != image_id:
            raise BundleError(
                'OCI archive config digest does not match the built image id; refusing to package mismatched provenance.',
            )
        manifest: dict[str, Any] = {
            'format': BUNDLE_FORMAT,
            'profile': validated.profile,
            'version': validated.version,
            'image_ref': expected_ref,
            'image_id': image_id,
            'archive': {
                'path': BUNDLE_ARCHIVE_NAME,
                'sha256': _prefixed_digest(archive_info.archive_sha256),
                'size': archive_size,
            },
            'config_digest': archive_info.config_digest,
            'base_image_digest': validated.base_image,
            'recipe_sha256': _prefixed_digest(recipe_sha_hex),
            'sbom_sha256': sbom_digest,
            'builder_version': builder_version,
            'created_at': normalized_created_at,
            'packages': _build_manifest_packages(validated),
        }
        _validate_manifest_structure(manifest)
        signature = sign_payload(private_key, bundle_signature_payload(key_id, manifest))
        signature_document = {
            'format': BUNDLE_SIGNATURE_FORMAT,
            'key_id': key_id,
            'signature': signature,
        }
        manifest_bytes = (json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
        signature_bytes = (
            json.dumps(signature_document, sort_keys=True, indent=2, ensure_ascii=False) + '\n'
        ).encode('utf-8')
        atomic_write_bytes(temp_dir / BUNDLE_MANIFEST_NAME, manifest_bytes, mode=0o600, label='Bundle manifest')
        atomic_write_bytes(temp_dir / BUNDLE_SIGNATURE_NAME, signature_bytes, mode=0o600, label='Bundle signature')
        atomic_write_bytes(temp_dir / BUNDLE_SBOM_NAME, sbom_bytes, mode=0o600, label='Bundle SBOM')
        atomic_write_bytes(temp_dir / BUNDLE_RECIPE_NAME, recipe_bytes, mode=0o600, label='Bundle recipe snapshot')
        # Self-verify the completed temp bundle before exposing it.
        verified = verify_bundle(temp_dir, resolved_trusted, max_archive_bytes=max_archive_bytes)
        if output_path.exists():
            raise BundleError('Bundle output directory appeared while packaging; refusing to overwrite it.')
        os.rename(temp_dir, output_path)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        return {
            'ok': True,
            'bundle_dir': os.fspath(output_path),
            'format': BUNDLE_FORMAT,
            'key_id': key_id,
            'manifest': manifest,
            'signature': signature_document,
            'sbom_sha256': sbom_digest,
            'recipe_sha256': _prefixed_digest(recipe_sha_hex),
            'verified': verified['valid'],
        }
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def verify_bundle(
    bundle_dir: str | os.PathLike[str],
    trusted_keys: Mapping[str, str] | str | os.PathLike[str],
    *,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> dict[str, Any]:
    """Verify bundle signature, provenance hashes, files, SBOM and OCI archive."""
    if not isinstance(max_archive_bytes, int) or max_archive_bytes <= 0:
        raise BundleError('max_archive_bytes must be a positive integer.')
    root = Path(bundle_dir)
    if root.is_symlink():
        raise ConfigError('Bundle directory must not be a symlink.')
    if not root.exists() or not root.is_dir():
        raise BundleError('Bundle directory does not exist or is not a directory.')
    try:
        entries = sorted(entry.name for entry in root.iterdir())
    except OSError as exc:
        raise BundleError('Could not list bundle directory.') from exc
    unexpected = sorted(set(entries) - BUNDLE_FILE_NAMES)
    if unexpected:
        raise BundleError('Bundle directory contains unexpected entries: ' + ', '.join(unexpected) + '.')
    missing = sorted(BUNDLE_FILE_NAMES - set(entries))
    if missing:
        raise BundleError('Bundle directory is missing required files: ' + ', '.join(missing) + '.')
    for name in sorted(BUNDLE_FILE_NAMES):
        candidate = root / name
        if candidate.is_symlink():
            raise ConfigError(f'Bundle file {name} must be a regular file, not a symlink.')
        if not candidate.is_file():
            raise BundleError(f'Bundle entry {name} must be a regular file.')

    resolved_trusted = _resolve_trusted_keys(trusted_keys)
    manifest_bytes = _read_regular_bounded(root / BUNDLE_MANIFEST_NAME, max_bytes=MAX_MANIFEST_BYTES, label='Bundle manifest')
    try:
        manifest_raw = json.loads(manifest_bytes.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise BundleError('Bundle manifest is not valid UTF-8 JSON.') from exc
    if not isinstance(manifest_raw, dict):
        raise BundleError('Bundle manifest must be a JSON object.')
    signature_bytes = _read_regular_bounded(
        root / BUNDLE_SIGNATURE_NAME,
        max_bytes=MAX_MANIFEST_BYTES,
        label='Bundle signature',
    )
    try:
        signature_document = json.loads(signature_bytes.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise SignatureError('Bundle signature is not valid JSON.') from exc
    key_id = verify_bundle_signature(manifest_raw, signature_document, resolved_trusted)
    manifest = _validate_manifest_structure(manifest_raw)

    recipe_bytes = _read_regular_bounded(root / BUNDLE_RECIPE_NAME, max_bytes=MAX_RECIPE_BYTES, label='Bundle recipe snapshot')
    expected_recipe_sha = _normalize_digest(manifest['recipe_sha256'], field_name='recipe_sha256')
    if hashlib.sha256(recipe_bytes).hexdigest() != expected_recipe_sha:
        raise BundleError('Bundle recipe snapshot sha256 does not match the signed manifest.')
    try:
        recipe_raw = json.loads(recipe_bytes.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise BundleError('Bundle recipe snapshot is not valid JSON.') from exc
    recipe = _parse_recipe_snapshot(recipe_raw)
    if recipe.requires_vm or recipe.vm_only or recipe.profile != manifest['profile']:
        raise BundleError('Bundle recipe profile or VM flags do not match the signed manifest.')
    if recipe.version != manifest['version']:
        raise BundleError('Bundle recipe version does not match the signed manifest.')
    if recipe.base_image != manifest['base_image_digest']:
        raise BundleError('Bundle recipe base image digest does not match the signed manifest.')
    if recipe_snapshot_bytes(recipe) != recipe_bytes:
        raise BundleError('Bundle recipe snapshot is not in canonical form.')
    if _build_manifest_packages(recipe) != [
        {
            'manager': item['manager'],
            'name': item['name'],
            'version': item['version'],
            'sha256': _normalize_digest(item['sha256'], field_name='packages.sha256'),
        }
        for item in manifest['packages']
    ]:
        raise BundleError('Bundle manifest packages do not match the signed recipe snapshot.')

    sbom_bytes = _read_regular_bounded(root / BUNDLE_SBOM_NAME, max_bytes=MAX_SBOM_BYTES, label='Bundle SBOM')
    expected_sbom_sha = _normalize_digest(manifest['sbom_sha256'], field_name='sbom_sha256')
    if hashlib.sha256(sbom_bytes).hexdigest() != expected_sbom_sha:
        raise BundleError('Bundle SBOM sha256 does not match the signed manifest.')
    _sbom, deterministic_sbom_bytes, deterministic_sbom_digest = generate_sbom_bytes(recipe)
    if sbom_bytes != deterministic_sbom_bytes or _normalize_digest(deterministic_sbom_digest, field_name='sbom_sha256') != expected_sbom_sha:
        raise BundleError('Bundle SBOM is not the deterministic SBOM for the signed recipe.')
    try:
        json.loads(sbom_bytes.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise BundleError('Bundle SBOM is not valid JSON.') from exc

    archive_path = root / BUNDLE_ARCHIVE_NAME
    archive = manifest['archive']
    expected_archive_sha = _normalize_digest(archive['sha256'], field_name='archive.sha256')
    archive_sha256, archive_size = _hash_regular_archive(archive_path, max_bytes=max_archive_bytes)
    if archive_size != archive['size']:
        raise BundleError(
            f'Bundle image archive size {archive_size} does not match the signed manifest size {archive["size"]}.',
        )
    if archive_sha256 != expected_archive_sha:
        raise BundleError('Bundle image archive sha256 does not match the signed manifest.')
    archive_info = inspect_oci_archive(archive_path, max_archive_bytes=max_archive_bytes)
    if archive_info.config_digest != manifest['config_digest']:
        raise BundleError('OCI archive config digest does not match the signed manifest config_digest.')
    if archive_info.archive_sha256 != expected_archive_sha or archive_info.archive_size != archive_size:
        raise BundleError('OCI archive changed while being verified.')

    return {
        'ok': True,
        'valid': True,
        'format': BUNDLE_FORMAT,
        'key_id': key_id,
        'bundle_dir': os.fspath(root),
        'manifest': manifest,
        'files': sorted(BUNDLE_FILE_NAMES),
        'archive': {
            'path': BUNDLE_ARCHIVE_NAME,
            'sha256': _prefixed_digest(archive_sha256),
            'size': archive_size,
            'config_digest': archive_info.config_digest,
            'manifest_digest': archive_info.manifest_digest,
            'members': archive_info.member_count,
        },
    }


def load_bundle(
    bundle_dir: str | os.PathLike[str],
    *,
    runner: BundleRunnerProtocol,
    trusted_keys: Mapping[str, str] | str | os.PathLike[str],
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    timeout: float = 600.0,
    max_output_bytes: int = 1_000_000,
) -> dict[str, Any]:
    """Verify a bundle, then load it into local rootless Podman storage."""
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise BuildError('Load timeout must be a positive number of seconds.')
    if not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
        raise BuildError('Load output cap must be a positive integer.')
    verified = verify_bundle(bundle_dir, trusted_keys, max_archive_bytes=max_archive_bytes)
    manifest = verified['manifest']
    if not isinstance(getattr(runner, 'podman', None), str) or not runner.podman:
        raise BuildError('Injected Podman runner must expose a podman executable name.')
    runner.ensure_rootless()
    podman = runner.podman
    archive_path = Path(bundle_dir) / BUNDLE_ARCHIVE_NAME
    deadline = time.monotonic() + float(timeout)

    def invoke(argv: Sequence[str]) -> CommandResult:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BuildError(f'Bundle load exceeded the {timeout:.1f}s time budget.')
        try:
            result = runner.run(argv, timeout=remaining, max_output_bytes=max_output_bytes)
        except BuildError:
            raise
        except Exception as exc:  # pragma: no cover - defensive guard
            raise BuildError(f'Podman runner failed unexpectedly during load: {exc}') from exc
        if not all(hasattr(result, attr) for attr in ('returncode', 'stdout', 'stderr')):
            raise BuildError('Podman runner returned an invalid result object during load.')
        return result

    load_result = invoke(load_command(podman, archive_path))
    if load_result.returncode != 0:
        detail = (str(load_result.stderr) or str(load_result.stdout) or '').strip()
        if len(detail) > 1000:
            detail = detail[:1000] + '...'
        suffix = f': {detail}' if detail else ''
        raise BuildError(f'Rootless podman load failed with exit code {load_result.returncode}{suffix}.')
    loaded_refs: list[str] = []
    for line in (str(load_result.stdout) + '\n' + str(load_result.stderr)).splitlines():
        stripped = line.strip()
        marker = 'Loaded image:'
        if stripped.startswith(marker):
            ref = stripped[len(marker):].strip()
            if ref and ref not in loaded_refs:
                loaded_refs.append(ref)
    if loaded_refs and not any(
        ref in (manifest['image_ref'], manifest['image_id']) for ref in loaded_refs
    ):
        raise BuildError(
            f'Podman load reported {loaded_refs!r} but the signed manifest expects '
            f'{manifest["image_ref"]!r} or {manifest["image_id"]!r}.',
        )
    inspect_result = invoke(inspect_command(podman, manifest['image_id']))
    if inspect_result.returncode != 0:
        detail = (str(inspect_result.stderr) or str(inspect_result.stdout) or '').strip()[:500]
        raise BuildError(f'Could not inspect loaded image pinned digest: {detail or "no output"}.')
    inspected_id = parse_image_id(inspect_result.stdout)
    if inspected_id != manifest['image_id']:
        raise BuildError('Loaded image id does not match the signed manifest pinned image id.')
    return {
        'ok': True,
        'valid': True,
        'loaded': True,
        'format': BUNDLE_FORMAT,
        'key_id': verified['key_id'],
        'bundle_dir': os.fspath(Path(bundle_dir)),
        'image_id': manifest['image_id'],
        'image_ref': manifest['image_ref'],
        'loaded_refs': loaded_refs,
        'manifest': manifest,
    }
