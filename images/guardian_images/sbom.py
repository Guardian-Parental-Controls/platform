"""Deterministic CycloneDX-like SBOM generation without network access.

The SBOM is derived only from validated recipe metadata (pinned base image,
packages and tools). It is an inventory of declared inputs, not a claim that
the image or its packages are vulnerability-free or safe.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .recipe import Recipe

SBOM_FORMAT_MARKER = 'guardian-workspace-sbom-v1'


def _property(name: str, value: str) -> dict[str, str]:
    return {'name': name, 'value': value}


def generate_sbom(recipe: Recipe) -> dict[str, Any]:
    """Build a deterministic SBOM dict for a validated recipe."""
    root_ref = f'guardian-workspace-image:{recipe.profile}@{recipe.version}'
    components: list[dict[str, Any]] = []
    for package in recipe.packages:
        components.append({
            'type': 'library',
            'bom-ref': f"pkg:{package['manager']}:{package['name']}@{package['version']}",
            'name': package['name'],
            'version': package['version'],
            'hashes': [{'alg': 'SHA-256', 'content': package['sha256']}],
            'properties': [
                _property('guardian:component-kind', 'declared-package'),
                _property('guardian:package-manager', package['manager']),
            ],
        })
    for tool in recipe.tools:
        version = tool.get('version', 'unversioned')
        components.append({
            'type': 'application',
            'bom-ref': f"tool:{tool['name']}@{version}",
            'name': tool['name'],
            'version': version,
            'properties': [
                _property('guardian:component-kind', 'declared-tool'),
            ],
        })
    components.sort(key=lambda item: (item['type'], item['name'], item['version'], item['bom-ref']))

    metadata_properties = [
        _property('guardian:profile', recipe.profile),
        _property('guardian:image-version', recipe.version),
        _property('guardian:base-image-digest', recipe.base_image),
        _property('guardian:requires-vm', 'true' if recipe.requires_vm else 'false'),
        _property('guardian:vm-only', 'true' if recipe.vm_only else 'false'),
        _property('guardian:runtime', recipe.runtime),
        _property('guardian:sbom-format-marker', SBOM_FORMAT_MARKER),
        _property('guardian:generation', 'recipe-metadata-only-no-network'),
    ]
    if recipe.desktop is not None:
        metadata_properties.extend([
            _property('guardian:desktop-session', recipe.desktop['session']),
            _property('guardian:desktop-display-server', recipe.desktop['display_server']),
            _property('guardian:desktop-rfb', 'true' if recipe.desktop['rfb'] else 'false'),
            _property('guardian:desktop-session-command', ' '.join(recipe.desktop['session_command'])),
        ])
        if recipe.desktop.get('rfb_package'):
            metadata_properties.append(_property('guardian:desktop-rfb-package', recipe.desktop['rfb_package']))
    metadata_properties.sort(key=lambda item: item['name'])

    os_component = {
        'type': 'operating-system',
        'bom-ref': f"os:base-image:{recipe.base_image}",
        'name': 'pinned-base-image',
        'version': recipe.base_image,
        'properties': [
            _property('guardian:base-image-digest', recipe.base_image),
        ],
    }
    root_component = {
        'type': 'container',
        'bom-ref': root_ref,
        'name': f'{recipe.profile}@{recipe.version}',
        'version': recipe.version,
        'properties': [
            _property('guardian:profile', recipe.profile),
            _property('guardian:base-image-digest', recipe.base_image),
        ],
    }
    depends_on = sorted([item['bom-ref'] for item in components] + [os_component['bom-ref']])
    return {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.5',
        'version': 1,
        'metadata': {
            'component': root_component,
            'properties': metadata_properties,
            'tools': {
                'components': [
                    {
                        'type': 'application',
                        'name': 'guardian_images',
                        'version': SBOM_FORMAT_MARKER,
                    },
                ],
            },
        },
        'components': [os_component, *components],
        'dependencies': [
            {
                'ref': root_ref,
                'dependsOn': depends_on,
            },
        ],
    }


def serialize_sbom(sbom: dict[str, Any]) -> bytes:
    """Deterministic pretty JSON bytes; digest is computed over these exact bytes."""
    return (json.dumps(sbom, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode('utf-8')


def sbom_sha256(sbom: dict[str, Any]) -> str:
    return hashlib.sha256(serialize_sbom(sbom)).hexdigest()


def sbom_digest(sbom: dict[str, Any]) -> str:
    return 'sha256:' + sbom_sha256(sbom)


def generate_sbom_bytes(recipe: Recipe) -> tuple[dict[str, Any], bytes, str]:
    sbom = generate_sbom(recipe)
    data = serialize_sbom(sbom)
    digest = 'sha256:' + hashlib.sha256(data).hexdigest()
    return sbom, data, digest
