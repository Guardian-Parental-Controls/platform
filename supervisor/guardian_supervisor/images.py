"""Local pinned workspace image catalogue.

The control plane never supplies image URLs or runtime commands. The endpoint
operator installs an image and records its local content ID here. Entries are
profile-key/profile-version pairs mapped to a local Podman image ID.

This file is a trust anchor on the endpoint, not a signature verifier yet.
Image signature/provenance verification remains a separate release gate.
"""

from __future__ import annotations

import json
from pathlib import Path

from .errors import BoundaryError, ConfigError, RuntimeFailure
from .security import IMAGE_ID_PATTERN


class ImageCatalogue:
    def __init__(self, entries):
        self._entries = dict(entries)

    @classmethod
    def load(cls, path):
        file_path = Path(path)
        if not file_path.exists():
            return cls({})
        if file_path.is_symlink() or not file_path.is_file():
            raise ConfigError('Image catalogue must be a regular file, not a symlink.')
        try:
            raw = json.loads(file_path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise ConfigError('Image catalogue is not valid JSON.') from exc
        if not isinstance(raw, dict):
            raise ConfigError('Image catalogue must be a JSON object.')
        entries = {}
        for key, value in raw.items():
            if not isinstance(key, str) or not key or len(key) > 120:
                raise ConfigError('Image catalogue keys must be short profile@version strings.')
            if not isinstance(value, str) or not IMAGE_ID_PATTERN.match(value):
                raise ConfigError(
                    'Image catalogue values must be local image IDs like sha256:<64 hex>.',
                )
            entries[key] = value
        return cls(entries)

    def resolve(self, profile):
        if not isinstance(profile, dict):
            raise BoundaryError('The server did not supply a usable profile reference.')
        key = profile.get('key')
        version = profile.get('profile_version') or profile.get('version')
        if profile.get('requires_vm'):
            raise BoundaryError(
                'This profile requires a separate VM runtime and cannot run in the rootless container supervisor.',
            )
        if profile.get('runtime') and profile.get('runtime') != 'rootless-podman':
            raise BoundaryError('This profile uses a runtime this supervisor does not implement.')
        lookup = f'{key}@{version}'
        image_id = self._entries.get(lookup)
        if not image_id:
            raise RuntimeFailure(
                f'No pinned local image is installed for {lookup}; install the profile image and add its image ID to the local catalogue.',
            )
        return image_id
