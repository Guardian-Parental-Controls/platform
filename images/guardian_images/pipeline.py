"""Desktop guest image build pipeline orchestrator.

Flow: validate recipe -> stage verified offline package inputs -> preflight
pinned base image -> rootless offline Podman build -> deterministic SBOM and
provenance -> optionally package/sign bundle -> optionally merge/sign catalogue.
The signed catalogue is written last and atomically so any earlier failure
leaves an existing catalogue untouched.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .builder import ImageBuilder, verify_preloaded_base_image
from .bundle import (
    BUILDER_VERSION,
    DEFAULT_MAX_ARCHIVE_BYTES,
    _prefixed_digest,
    package_image,
)
from .catalogue import load_signed_catalogue, update_signed_catalogue
from .errors import BuildError, BundleError, ConfigError, StagingError
from .recipe import (
    Recipe,
    StagedPackages,
    context_digest,
    generate_build_context,
    parse_recipe,
    recipe_snapshot_bytes,
)
from .sbom import generate_sbom_bytes
from .signed import ensure_trusted_signing_key, load_trusted_keys
from .staging import stage_recipe_packages


def run_build_pipeline(
    recipe: Recipe | Mapping[str, Any],
    *,
    runner: Any,
    artifact_store: str | os.PathLike[str] | None = None,
    output_dir: str | os.PathLike[str] | None = None,
    bundle_dir: str | os.PathLike[str] | None = None,
    catalogue_path: str | os.PathLike[str] | None = None,
    key_id: str | None = None,
    private_key: Ed25519PrivateKey | None = None,
    trusted_keys_path: str | os.PathLike[str] | None = None,
    created_at: str | None = None,
    dry_run: bool = False,
    timeout: float = 600.0,
    max_output_bytes: int = 1_000_000,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    temp_root: str | os.PathLike[str] | None = None,
    curated_name: str | None = None,
) -> dict[str, Any]:
    """Run the desktop/curated image pipeline with optional signed outputs."""
    validated = recipe if isinstance(recipe, Recipe) else parse_recipe(recipe)
    if validated.requires_vm or validated.vm_only:
        raise BuildError(
            'VM-only workspace profiles require a separate VM runtime; the rootless Podman image builder refuses them.',
        )
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ConfigError('Pipeline timeout must be a positive number of seconds.')
    if not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
        raise ConfigError('Pipeline output cap must be a positive integer.')
    if not isinstance(max_archive_bytes, int) or max_archive_bytes <= 0:
        raise ConfigError('Pipeline archive cap must be a positive integer.')

    signing_targets = bundle_dir is not None or catalogue_path is not None
    signing_values = (key_id, private_key, trusted_keys_path)
    if any(value is not None for value in signing_values) and not all(value is not None for value in signing_values):
        raise ConfigError('--key-file, --key-id and --trusted-keys must be provided together.')
    if signing_targets and not all(value is not None for value in signing_values):
        raise ConfigError('--bundle-dir and --catalogue require signing key, key id and trusted keys.')
    if not signing_targets and all(value is not None for value in signing_values):
        raise ConfigError('--key-file, --key-id and --trusted-keys require --catalogue or --bundle-dir.')

    has_package_steps = any(step.get('op') == 'run' for step in validated.build)
    if has_package_steps and artifact_store is None:
        raise StagingError(
            'A local verified artifact store listing (--artifact-store) is required for package-install recipes.',
        )
    if artifact_store is not None:
        staged = stage_recipe_packages(validated, artifact_store)
    else:
        staged = StagedPackages(())

    trusted_map: dict[str, str] | None = None
    if signing_targets:
        assert key_id is not None and private_key is not None and trusted_keys_path is not None
        trusted_map = load_trusted_keys(trusted_keys_path)
        ensure_trusted_signing_key(key_id, private_key, trusted_map)
        if catalogue_path is not None:
            catalogue_file = Path(catalogue_path)
            if catalogue_file.is_symlink():
                raise ConfigError('Signed catalogue path must be a regular file, not a symlink.')
            if catalogue_file.exists():
                load_signed_catalogue(catalogue_path, trusted_keys_path)
        if bundle_dir is not None:
            bundle_path = Path(bundle_dir)
            if bundle_path.is_symlink():
                raise BundleError('Bundle output directory must not be a symlink.')
            if bundle_path.exists():
                raise BundleError('Bundle output directory already exists; refusing to overwrite an existing bundle.')

    _sbom, _sbom_bytes, sbom_digest = generate_sbom_bytes(validated)
    context = generate_build_context(validated, staged_packages=staged)
    ctx_digest = context_digest(context)
    containerfile = context['Containerfile']
    containerfile_sha256 = hashlib.sha256(containerfile).hexdigest()
    recipe_sha256 = _prefixed_digest(hashlib.sha256(recipe_snapshot_bytes(validated)).hexdigest())
    image_ref = f'localhost/guardian-workspace-{validated.profile}:{validated.version}'

    steps = ['validate-recipe']
    if artifact_store is not None:
        steps.append('stage-verified-packages')
    if not dry_run:
        steps.extend(['verify-preloaded-base-image', 'build-image-offline-no-network'])
        if output_dir is not None:
            steps.append('write-build-artifacts')
        if bundle_dir is not None:
            steps.append('package-signed-guest-bundle')
        if catalogue_path is not None:
            steps.append('verify-and-update-signed-catalogue')
    elif bundle_dir is not None:
        steps.append('package-signed-guest-bundle(planned)')
    if dry_run and catalogue_path is not None:
        steps.append('verify-and-update-signed-catalogue(planned)')

    base_plan: dict[str, Any] = {
        'profile': validated.profile,
        'version': validated.version,
        'base_image': validated.base_image,
        'image_ref': image_ref,
        'recipe_sha256': recipe_sha256,
        'sbom_digest': sbom_digest,
        'context_digest': ctx_digest,
        'containerfile_sha256': containerfile_sha256,
        'desktop': validated.desktop_dict(),
        'curated': curated_name,
        'artifact_store': os.fspath(artifact_store) if artifact_store is not None else None,
        'packages': staged.manifest_entries(),
        'builder_version': BUILDER_VERSION,
    }
    if dry_run:
        return {
            'ok': True,
            'dry_run': True,
            **base_plan,
            'build_steps': steps,
            'planned_outputs': {
                'output_dir': os.fspath(output_dir) if output_dir is not None else None,
                'bundle_dir': os.fspath(bundle_dir) if bundle_dir is not None else None,
                'catalogue': os.fspath(catalogue_path) if catalogue_path is not None else None,
            },
        }

    runner.ensure_rootless()
    verify_preloaded_base_image(
        runner,
        validated.base_image,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
    )
    builder = ImageBuilder(
        runner=runner,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        temp_root=temp_root,
    )
    result = builder.build(validated, output_dir=output_dir, staged_packages=staged)

    bundle_payload: dict[str, Any] | None = None
    if bundle_dir is not None:
        assert key_id is not None and private_key is not None and trusted_map is not None
        bundle_payload = package_image(
            validated,
            result,
            output_dir=bundle_dir,
            runner=runner,
            key_id=key_id,
            private_key=private_key,
            trusted_keys=trusted_map,
            created_at=created_at,
            max_archive_bytes=max_archive_bytes,
            timeout=float(timeout),
            max_output_bytes=int(max_output_bytes),
        )

    catalogue_payload: dict[str, Any] | None = None
    if catalogue_path is not None:
        assert key_id is not None and private_key is not None and trusted_keys_path is not None
        manifest = update_signed_catalogue(
            catalogue_path,
            trusted_keys_path,
            [result],
            key_id,
            private_key,
        )
        catalogue_payload = {
            'path': os.fspath(catalogue_path),
            'key_id': manifest['key_id'],
            'entries': manifest['catalogue'],
        }

    return {
        'ok': True,
        'dry_run': False,
        **base_plan,
        'build_steps': steps,
        'result': result.to_dict(),
        'output_dir': os.fspath(output_dir) if output_dir is not None else None,
        'bundle': bundle_payload,
        'catalogue': catalogue_payload,
    }
