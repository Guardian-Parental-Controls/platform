"""Signed local VM base-image catalogue.

The control plane never supplies VM image paths or URLs. The endpoint operator
places a qcow2 base image on the local host, computes its sha256 and writes a
signed manifest mapping ``profile@version`` to that local base image path and
checksum. The supervisor verifies the manifest against locally trusted Ed25519
keys before accepting any VM profile.

Only explicit VM profiles (currently ``security-lab``) are accepted here; the
starter container profile remains in :mod:`guardian_supervisor.images`.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from .errors import BoundaryError, ConfigError, RuntimeFailure
from .images import load_trusted_keys
from .security import (
    KEY_ID_PATTERN,
    canonical_json,
    sign_payload,
    verify_signature,
)

VM_CATALOGUE_FORMAT = 'guardian-workspace-vm-image-catalogue-v1'
VM_PROFILES = frozenset({'security-lab'})
_SHA256_HEX_PATTERN = re.compile(r'^[0-9a-f]{64}$')


def _validate_base_image_path(value):
    if not isinstance(value, str) or not value:
        raise ConfigError('VM catalogue base_image_path must be an absolute path string.')
    if any(ch in value for ch in ('\x00', '\n', '\r')):
        raise ConfigError('VM catalogue base_image_path contains invalid characters.')
    path = Path(value)
    if not path.is_absolute():
        raise ConfigError('VM catalogue base_image_path must be an absolute path.')
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ConfigError('VM catalogue base image does not exist or cannot be inspected.') from exc
    if stat.S_ISLNK(info.st_mode):
        raise ConfigError('VM catalogue base image must not be a symlink.')
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError('VM catalogue base image must be a regular file.')
    if not os.access(path, os.R_OK):
        raise ConfigError('VM catalogue base image is not readable.')
    return value


def _validate_entries(raw):
    if not isinstance(raw, dict):
        raise ConfigError('VM image catalogue entries must be a JSON object.')
    entries = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or len(key) > 120 or '@' not in key:
            raise ConfigError('VM image catalogue keys must be profile@version strings.')
        profile, version = key.split('@', 1)
        if profile not in VM_PROFILES:
            raise ConfigError(
                'VM image catalogue only accepts VM profiles (security-lab); '
                'starter container images belong in the container image catalogue.',
            )
        if not version or any(ch.isspace() for ch in version):
            raise ConfigError('VM image catalogue keys must include a profile version after @.')
        if not isinstance(value, dict) or set(value) != {'base_image_path', 'sha256'}:
            raise ConfigError(
                'VM catalogue entries must be objects with exactly base_image_path and sha256.',
            )
        base_image_path = _validate_base_image_path(value.get('base_image_path'))
        sha256 = value.get('sha256')
        if not isinstance(sha256, str) or not _SHA256_HEX_PATTERN.match(sha256):
            raise ConfigError('VM catalogue sha256 must be 64 lowercase hexadecimal characters.')
        entries[key] = {'base_image_path': base_image_path, 'sha256': sha256}
    return entries


def vm_catalogue_signature_payload(key_id, entries):
    return canonical_json({
        'format': VM_CATALOGUE_FORMAT,
        'key_id': key_id,
        'catalogue': entries,
    }).encode('utf-8')


def create_signed_vm_manifest(entries, key_id, private_key):
    entries = _validate_entries(entries)
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
        raise ConfigError('VM catalogue key_id may contain letters, numbers, dots, underscores and hyphens only.')
    payload = vm_catalogue_signature_payload(key_id, entries)
    return {
        'format': VM_CATALOGUE_FORMAT,
        'key_id': key_id,
        'catalogue': entries,
        'signature': sign_payload(private_key, payload),
    }


class VMImageCatalogue:
    def __init__(self, entries):
        self._entries = dict(entries)

    @classmethod
    def load(cls, path, trusted_keys_file=None):
        if path is None:
            return cls({})
        file_path = Path(path)
        try:
            exists = file_path.exists()
        except OSError as exc:
            raise ConfigError('VM image catalogue could not be inspected.') from exc
        if not exists:
            raise ConfigError('VM image catalogue does not exist.')
        if file_path.is_symlink() or not file_path.is_file():
            raise ConfigError('VM image catalogue must be a regular file, not a symlink.')
        if trusted_keys_file is None:
            raise ConfigError('A trusted VM image catalogue key file is required to verify VM images.')
        keys = load_trusted_keys(trusted_keys_file)
        try:
            raw = json.loads(file_path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise ConfigError('VM image catalogue is not valid JSON.') from exc
        if not isinstance(raw, dict) or raw.get('format') != VM_CATALOGUE_FORMAT:
            raise ConfigError(
                'VM image catalogue must be a signed guardian-workspace-vm-image-catalogue-v1 manifest.',
            )
        entries = _validate_entries(raw.get('catalogue'))
        key_id = raw.get('key_id')
        signature = raw.get('signature')
        if not isinstance(key_id, str) or not KEY_ID_PATTERN.match(key_id):
            raise ConfigError('VM image catalogue key_id is invalid.')
        if not isinstance(signature, str) or not signature:
            raise ConfigError('VM image catalogue is missing its signature.')
        trusted = keys.get(key_id)
        if trusted is None:
            raise ConfigError('VM image catalogue was signed by a key that is not locally trusted.')
        if not verify_signature(trusted, vm_catalogue_signature_payload(key_id, entries), signature):
            raise ConfigError('VM image catalogue signature is invalid.')
        return cls(entries)

    @property
    def entries(self):
        """A copy of the installed profile@version to VM base image mapping."""
        return {key: dict(value) for key, value in self._entries.items()}

    def resolve(self, profile):
        if not isinstance(profile, dict):
            raise BoundaryError('The server did not supply a usable profile reference.')
        key = profile.get('key')
        version = profile.get('profile_version') or profile.get('version')
        if key not in VM_PROFILES:
            raise BoundaryError(
                'This profile is not a supported VM profile; security-lab requires a separate VM image catalogue.',
            )
        if profile.get('runtime') not in (None, 'kvm-vm'):
            raise BoundaryError('The security-lab profile must use the kvm-vm runtime.')
        if profile.get('requires_vm') is False:
            raise BoundaryError('The security-lab profile must declare requires_vm=true.')
        lookup = f'{key}@{version}'
        entry = self._entries.get(lookup)
        if entry is None:
            raise RuntimeFailure(
                f'No pinned local VM base image is installed for {lookup}; install the VM base image and add its path and sha256 to the local signed VM catalogue.',
            )
        return dict(entry)
