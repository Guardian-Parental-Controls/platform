"""Signed local workspace image catalogue for the WSL2 Podman backend.

The control plane never supplies image URLs or runtime commands. The endpoint
operator pre-loads images into the WSL2 distro's rootless Podman storage and
signs a catalogue mapping ``profile@version`` to a local content ID (or signs
it on the host with the same Ed25519 trust model used by the Linux supervisor).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import BoundaryError, ConfigError, RuntimeFailure
from .security import (
    IMAGE_ID_PATTERN,
    KEY_ID_PATTERN,
    b64decode,
    canonical_json,
    sign_payload,
    verify_signature,
)

CATALOGUE_FORMAT = 'guardian-workspace-image-catalogue-v1'


def _validate_entries(raw):
    if not isinstance(raw, dict):
        raise ConfigError('Image catalogue entries must be a JSON object.')
    entries = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or len(key) > 120 or '@' not in key:
            raise ConfigError('Image catalogue keys must be profile@version strings.')
        if not isinstance(value, str) or not IMAGE_ID_PATTERN.match(value):
            raise ConfigError(
                'Image catalogue values must be local image IDs like sha256:<64 hex>.',
            )
        entries[key] = value
    return entries


def catalogue_signature_payload(key_id, entries):
    return canonical_json({
        'format': CATALOGUE_FORMAT,
        'key_id': key_id,
        'catalogue': entries,
    }).encode('utf-8')


def create_signed_manifest(entries, key_id, private_key):
    entries = _validate_entries(entries)
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
        raise ConfigError('Catalogue key_id may contain letters, numbers, dots, underscores and hyphens only.')
    payload = catalogue_signature_payload(key_id, entries)
    return {
        'format': CATALOGUE_FORMAT,
        'key_id': key_id,
        'catalogue': entries,
        'signature': sign_payload(private_key, payload),
    }


def load_trusted_keys(path):
    file_path = Path(path)
    if file_path.is_symlink() or not file_path.is_file():
        raise ConfigError('Trusted image catalogue key file must be a regular file, not a symlink.')
    try:
        raw = json.loads(file_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ConfigError('Trusted image catalogue key file is not valid JSON.') from exc
    if not isinstance(raw, dict) or not raw:
        raise ConfigError('Trusted image catalogue key file must contain at least one key.')
    keys = {}
    for key_id, public_key in raw.items():
        if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
            raise ConfigError('Trusted key ids must match the catalogue key id format.')
        if not isinstance(public_key, str):
            raise ConfigError('Trusted public keys must be base64 strings.')
        try:
            raw_key = b64decode(public_key)
            if len(raw_key) != 32:
                raise ValueError
            Ed25519PublicKey.from_public_bytes(raw_key)
        except Exception as exc:
            raise ConfigError('Trusted public keys must be raw 32-byte Ed25519 keys in base64.') from exc
        keys[key_id] = public_key
    return keys


class ImageCatalogue:
    def __init__(self, entries):
        self._entries = dict(entries)

    @classmethod
    def load(cls, path, trusted_keys_file=None):
        file_path = Path(path)
        if not file_path.exists():
            return cls({})
        if file_path.is_symlink() or not file_path.is_file():
            raise ConfigError('Image catalogue must be a regular file, not a symlink.')
        if trusted_keys_file is None:
            raise ConfigError('A trusted image catalogue key file is required to verify images.')
        keys = load_trusted_keys(trusted_keys_file)
        try:
            raw = json.loads(file_path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise ConfigError('Image catalogue is not valid JSON.') from exc
        if not isinstance(raw, dict) or raw.get('format') != CATALOGUE_FORMAT:
            raise ConfigError('Image catalogue must be a signed guardian-workspace-image-catalogue-v1 manifest.')
        entries = _validate_entries(raw.get('catalogue'))
        key_id = raw.get('key_id')
        signature = raw.get('signature')
        if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
            raise ConfigError('Image catalogue key_id is invalid.')
        if not isinstance(signature, str) or not signature:
            raise ConfigError('Image catalogue is missing its signature.')
        trusted = keys.get(key_id)
        if trusted is None:
            raise ConfigError('Image catalogue was signed by a key that is not locally trusted.')
        if not verify_signature(trusted, catalogue_signature_payload(key_id, entries), signature):
            raise ConfigError('Image catalogue signature is invalid.')
        return cls(entries)

    @property
    def entries(self):
        return dict(self._entries)

    def resolve(self, profile):
        if not isinstance(profile, dict):
            raise BoundaryError('The server did not supply a usable profile reference.')
        key = profile.get('key')
        version = profile.get('profile_version') or profile.get('version')
        if profile.get('requires_vm'):
            raise BoundaryError(
                'This profile requires a separate VM runtime and cannot run in the Windows WSL2 supervisor.',
            )
        if profile.get('runtime') and profile.get('runtime') != 'rootless-podman':
            raise BoundaryError('This profile uses a runtime this supervisor does not implement.')
        lookup = f'{key}@{version}'
        image_id = self._entries.get(lookup)
        if not image_id:
            raise RuntimeFailure(
                f'No pinned local image is installed for {lookup}; pre-load the profile image in the WSL2 distro and add its image ID to the signed local catalogue.',
            )
        return image_id


def write_trusted_keys(path, keys):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target.write_text(json.dumps(keys, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target
