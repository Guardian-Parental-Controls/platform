"""Signed catalogue merge/update helpers for the guest image pipeline."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .errors import CatalogueError, ConfigError, SignatureError
from .fsutils import atomic_write_text
from .recipe import PROFILE_DEFINITIONS, VERSION_PATTERN
from .signed import (
    CATALOGUE_FORMAT,
    IMAGE_ID_PATTERN,
    KEY_ID_PATTERN,
    create_signed_manifest,
    load_trusted_keys,
    public_key_b64,
    validate_entries,
    verify_manifest,
    verify_manifest_file,
)

PROFILE_KEY_PATTERN = re.compile(r'^[a-z][a-z0-9-]{0,31}$')


def split_catalogue_key(key: str) -> tuple[str, str]:
    if not isinstance(key, str) or key.count('@') != 1:
        raise CatalogueError('Image catalogue keys must be exactly profile@version.')
    profile, version = key.split('@', 1)
    if not PROFILE_KEY_PATTERN.match(profile) or profile not in PROFILE_DEFINITIONS:
        raise CatalogueError(f'Unknown workspace profile {profile!r} in catalogue key.')
    if not VERSION_PATTERN.match(version):
        raise CatalogueError(f'Invalid version {version!r} in catalogue key.')
    return profile, version


def _field(result: Any, name: str, default: Any = None) -> Any:
    if isinstance(result, Mapping):
        return result.get(name, default)
    return getattr(result, name, default)


def validate_entry(
    key: str,
    image_id: Any,
    *,
    requires_vm: Any = False,
    vm_only: Any = False,
) -> tuple[str, str]:
    """Validate one catalogue entry including explicit VM-profile gating."""
    profile, version = split_catalogue_key(key)
    if not isinstance(image_id, str) or not IMAGE_ID_PATTERN.match(image_id):
        raise CatalogueError('Image catalogue values must be local image IDs like sha256:<64 hex>.')
    definition = PROFILE_DEFINITIONS[profile]
    if not isinstance(requires_vm, bool) or not isinstance(vm_only, bool):
        raise CatalogueError('requires_vm and vm_only must be explicit booleans.')
    if definition['requires_vm']:
        if not (requires_vm and vm_only):
            raise CatalogueError(
                f'VM profile {profile!r} is refused unless the result is explicitly marked vm_only=true and requires_vm=true.',
            )
    else:
        if requires_vm or vm_only:
            raise CatalogueError(f'Container profile {profile!r} cannot be marked requires_vm or vm_only.')
    return profile, version


def entry_from_result(result: Any) -> tuple[str, str]:
    """Return (profile@version, image_id) from a build result object or mapping."""
    profile = _field(result, 'profile')
    version = _field(result, 'version')
    image_id = _field(result, 'image_id')
    requires_vm = _field(result, 'requires_vm', False)
    vm_only = _field(result, 'vm_only', False)
    if not isinstance(profile, str) or not isinstance(version, str):
        raise CatalogueError('Build results must include string profile and version fields.')
    key = f'{profile}@{version}'
    validate_entry(key, image_id, requires_vm=requires_vm, vm_only=vm_only)
    return key, image_id


def merge_catalogue(existing_entries: Mapping[str, str] | None, results: Iterable[Any]) -> dict[str, str]:
    """Merge build results into existing catalogue entries without signing."""
    try:
        merged = dict(validate_entries(dict(existing_entries or {})))
    except ConfigError as exc:
        raise CatalogueError(exc.message) from exc
    for result in results:
        key, image_id = entry_from_result(result)
        merged[key] = image_id
    return {key: merged[key] for key in sorted(merged)}


def _check_private_key_matches_trusted(
    key_id: str,
    private_key: Ed25519PrivateKey,
    trusted_keys: dict[str, str],
) -> None:
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
        raise SignatureError('Catalogue key_id may contain letters, numbers, dots, underscores and hyphens only.')
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SignatureError('Catalogue signing key must be an Ed25519 private key.')
    trusted = trusted_keys.get(key_id)
    if trusted is None:
        raise SignatureError('Catalogue signing key id is not present in the trusted keys map.')
    if trusted != public_key_b64(private_key):
        raise SignatureError('Catalogue private key does not match the trusted public key for this key_id.')


def sign_catalogue(
    entries: Mapping[str, str],
    key_id: str,
    private_key: Ed25519PrivateKey,
    trusted_keys: dict[str, str],
) -> dict[str, Any]:
    _check_private_key_matches_trusted(key_id, private_key, trusted_keys)
    return create_signed_manifest(dict(entries), key_id, private_key)


def update_signed_catalogue(
    manifest_path: str | os.PathLike[str],
    trusted_keys_path: str | os.PathLike[str],
    results: Iterable[Any],
    key_id: str,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Merge results into the existing signed manifest and write it atomically (0600)."""
    trusted_keys = load_trusted_keys(trusted_keys_path)
    _check_private_key_matches_trusted(key_id, private_key, trusted_keys)
    manifest_file = Path(manifest_path)
    if manifest_file.is_symlink():
        raise CatalogueError('Signed catalogue path must be a regular file, not a symlink.')
    if manifest_file.exists():
        if not manifest_file.is_file():
            raise CatalogueError('Signed catalogue path must be a regular file.')
        _manifest, existing = verify_manifest_file(manifest_file, trusted_keys_path)
    else:
        existing = {}
    existing = validate_entries(existing)
    # Validate existing VM entries through the same explicit gate? Existing signed
    # entries carry no vm_only metadata, so only newly supplied results are gated.
    merged = merge_catalogue(existing, results)
    manifest = create_signed_manifest(merged, key_id, private_key)
    text = json.dumps(manifest, sort_keys=True, indent=2) + '\n'
    atomic_write_text(manifest_file, text, mode=0o600, label='Signed catalogue')
    return manifest


def load_signed_catalogue(
    manifest_path: str | os.PathLike[str],
    trusted_keys_path: str | os.PathLike[str],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Verify a signed catalogue and validate exact profile@version keys."""
    manifest, entries = verify_manifest_file(manifest_path, trusted_keys_path)
    if manifest.get('format') != CATALOGUE_FORMAT:
        raise CatalogueError('Signed catalogue has an unexpected format.')
    for key, image_id in entries.items():
        split_catalogue_key(key)
        if not IMAGE_ID_PATTERN.match(image_id):
            raise CatalogueError('Signed catalogue contains an invalid image id.')
    return manifest, entries
