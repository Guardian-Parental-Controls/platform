"""Command line interface for the Guardian guest image pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .builder import ImageBuilder, PodmanRunner
from .bundle import (
    DEFAULT_MAX_ARCHIVE_BYTES,
    load_bundle,
    package_image,
    verify_bundle,
)
from .catalogue import load_signed_catalogue, update_signed_catalogue
from .curated import load_curated_recipe
from .errors import ConfigError, GuardianImagesError
from .fsutils import atomic_write_bytes, ensure_regular_file
from .pipeline import run_build_pipeline
from .recipe import load_recipe_file
from .sbom import generate_sbom_bytes
from .signed import (
    CATALOGUE_FORMAT,
    generate_keypair,
    load_signing_key,
    load_trusted_keys,
)


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise ConfigError(f'Invalid command line: {message}')


def _print_json(payload: Any, *, stream=None) -> None:
    target = stream if stream is not None else sys.stdout
    target.write(json.dumps(payload, sort_keys=True, indent=2) + '\n')


def _print_error(exc: GuardianImagesError) -> None:
    _print_json(
        {
            'ok': False,
            'error': {
                'code': exc.code,
                'message': exc.message,
            },
        },
        stream=sys.stderr,
    )


def _cmd_keygen(args: argparse.Namespace) -> dict[str, Any]:
    info = generate_keypair(
        args.key_file,
        args.trusted_keys,
        key_id=args.key_id,
    )
    return {'ok': True, **info}


def _cmd_sbom(args: argparse.Namespace) -> dict[str, Any]:
    recipe = load_recipe_file(args.recipe, allowed_root=args.allowed_root)
    sbom, data, digest = generate_sbom_bytes(recipe)
    if args.output:
        atomic_write_bytes(args.output, data, mode=0o600, label='SBOM output file')
    return sbom


def _cmd_verify(args: argparse.Namespace) -> dict[str, Any]:
    manifest, entries = load_signed_catalogue(args.catalogue, args.trusted_keys)
    return {
        'ok': True,
        'valid': True,
        'format': CATALOGUE_FORMAT,
        'key_id': manifest['key_id'],
        'catalogue': entries,
    }


def _cmd_build(args: argparse.Namespace) -> dict[str, Any]:
    catalogue_args = (args.catalogue, args.key_file, args.key_id, args.trusted_keys)
    if args.catalogue is None and any(value is not None for value in catalogue_args[1:]):
        raise ConfigError('--key-file, --key-id and --trusted-keys require --catalogue.')
    if args.catalogue is not None and any(value is None for value in catalogue_args):
        raise ConfigError('--catalogue requires --key-file, --key-id and --trusted-keys.')

    recipe = load_recipe_file(args.recipe, allowed_root=args.allowed_root)
    runner = PodmanRunner(
        podman=args.podman,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
    )
    builder = ImageBuilder(
        runner=runner,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
    )
    result = builder.build(recipe, output_dir=args.output_dir)

    catalogue_payload: dict[str, Any] | None = None
    if args.catalogue is not None:
        private_key = load_signing_key(args.key_file)
        manifest = update_signed_catalogue(
            args.catalogue,
            args.trusted_keys,
            [result],
            args.key_id,
            private_key,
        )
        catalogue_payload = {
            'path': args.catalogue,
            'key_id': manifest['key_id'],
            'entries': manifest['catalogue'],
        }
    return {
        'ok': True,
        'result': result.to_dict(),
        'output_dir': args.output_dir,
        'catalogue': catalogue_payload,
    }


def _cmd_package(args: argparse.Namespace) -> dict[str, Any]:
    recipe = load_recipe_file(args.recipe, allowed_root=args.allowed_root)
    artifact_dir = Path(args.artifact_dir)
    if artifact_dir.is_symlink():
        raise ConfigError('Artifact directory must not be a symlink.')
    if not artifact_dir.exists() or not artifact_dir.is_dir():
        raise ConfigError('Artifact directory must be a real directory.')
    result_path = ensure_regular_file(
        artifact_dir / 'build-result.json',
        label='Build result file',
    )
    if result_path.stat().st_size > 1_000_000:
        raise ConfigError('Build result file exceeds the 1MB limit.')
    try:
        build_result = json.loads(result_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ConfigError('Build result file is not valid UTF-8 JSON.') from exc
    if not isinstance(build_result, dict):
        raise ConfigError('Build result file must contain a JSON object.')
    private_key = load_signing_key(args.key_file)
    trusted_keys = load_trusted_keys(args.trusted_keys)
    runner = PodmanRunner(
        podman=args.podman,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
    )
    return package_image(
        recipe,
        build_result,
        output_dir=args.output_dir,
        runner=runner,
        key_id=args.key_id,
        private_key=private_key,
        trusted_keys=trusted_keys,
        created_at=args.created_at,
        max_archive_bytes=args.max_archive_bytes,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
    )


def _cmd_verify_bundle(args: argparse.Namespace) -> dict[str, Any]:
    trusted_keys = load_trusted_keys(args.trusted_keys)
    return verify_bundle(
        args.bundle_dir,
        trusted_keys,
        max_archive_bytes=args.max_archive_bytes,
    )


def _cmd_load_bundle(args: argparse.Namespace) -> dict[str, Any]:
    trusted_keys = load_trusted_keys(args.trusted_keys)
    runner = PodmanRunner(
        podman=args.podman,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
    )
    return load_bundle(
        args.bundle_dir,
        runner=runner,
        trusted_keys=trusted_keys,
        max_archive_bytes=args.max_archive_bytes,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
    )


def _cmd_build_desktop(args: argparse.Namespace) -> dict[str, Any]:
    if args.curated is not None:
        recipe = load_curated_recipe(args.curated)
    else:
        recipe = load_recipe_file(args.recipe, allowed_root=args.allowed_root)
    signing_args = (args.key_file, args.key_id, args.trusted_keys)
    if any(value is not None for value in signing_args) and not all(value is not None for value in signing_args):
        raise ConfigError('--key-file, --key-id and --trusted-keys must be provided together.')
    if (args.bundle_dir is not None or args.catalogue is not None) and not all(
        value is not None for value in signing_args
    ):
        raise ConfigError('--bundle-dir and --catalogue require --key-file, --key-id and --trusted-keys.')
    private_key = load_signing_key(args.key_file) if args.key_file is not None else None
    runner = PodmanRunner(
        podman=args.podman,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
    )
    return run_build_pipeline(
        recipe,
        runner=runner,
        artifact_store=args.artifact_store,
        output_dir=args.output_dir,
        bundle_dir=args.bundle_dir,
        catalogue_path=args.catalogue,
        key_id=args.key_id,
        private_key=private_key,
        trusted_keys_path=args.trusted_keys,
        created_at=args.created_at,
        dry_run=args.dry_run,
        timeout=args.timeout,
        max_output_bytes=args.max_output_bytes,
        max_archive_bytes=args.max_archive_bytes,
        curated_name=args.curated,
    )


def build_parser() -> JsonArgumentParser:
    parser = JsonArgumentParser(
        prog='guardian-images',
        description='Build curated guest image contexts, SBOMs and signed local image catalogues.',
    )
    sub = parser.add_subparsers(dest='command', required=True)

    keygen = sub.add_parser('keygen', help='Create/load an Ed25519 key and update the trusted keys map.')
    keygen.add_argument('--key-file', required=True, help='Private Ed25519 key PEM path (mode 0600).')
    keygen.add_argument('--trusted-keys', required=True, help='Trusted public keys JSON map path (mode 0600).')
    keygen.add_argument('--key-id', help='Optional catalogue key id; defaults to a fingerprint.')
    keygen.set_defaults(func=_cmd_keygen, parser=keygen)

    build = sub.add_parser('build', help='Build a recipe with local rootless Podman and optionally update the catalogue.')
    build.add_argument('--recipe', required=True, help='Path to the declarative recipe JSON.')
    build.add_argument('--podman', default='podman', help='Rootless Podman executable (argv only, no shell).')
    build.add_argument('--output-dir', help='Directory for context snapshot, sbom.json and build-result.json.')
    build.add_argument('--catalogue', help='Signed catalogue JSON manifest to verify, merge and rewrite (mode 0600).')
    build.add_argument('--key-file', help='Private Ed25519 catalogue signing key PEM (mode 0600).')
    build.add_argument('--key-id', help='Catalogue key id present in --trusted-keys.')
    build.add_argument('--trusted-keys', help='Trusted public keys JSON map path (mode 0600).')
    build.add_argument('--allowed-root', help='Optional directory that the recipe path must stay inside.')
    build.add_argument('--timeout', type=float, default=600.0, help='Build time budget in seconds.')
    build.add_argument('--max-output-bytes', type=int, default=1_000_000, help='Podman output cap in bytes.')
    build.set_defaults(func=_cmd_build, parser=build)

    sbom = sub.add_parser('sbom', help='Generate a deterministic SBOM from a recipe (no network).')
    sbom.add_argument('--recipe', required=True, help='Path to the declarative recipe JSON.')
    sbom.add_argument('--output', help='Optional file to write the deterministic SBOM JSON to (mode 0600).')
    sbom.add_argument('--allowed-root', help='Optional directory that the recipe path must stay inside.')
    sbom.set_defaults(func=_cmd_sbom, parser=sbom)

    verify = sub.add_parser('verify', help='Verify a signed catalogue against local trusted keys.')
    verify.add_argument('--catalogue', required=True, help='Signed catalogue JSON manifest.')
    verify.add_argument('--trusted-keys', required=True, help='Trusted public keys JSON map path (mode 0600).')
    verify.set_defaults(func=_cmd_verify, parser=verify)

    package = sub.add_parser(
        'package',
        help='Save a built local image to an OCI archive and write a signed guest bundle.',
    )
    package.add_argument('--recipe', required=True, help='Path to the declarative recipe JSON.')
    package.add_argument('--artifact-dir', required=True, help='Build artifact directory containing build-result.json.')
    package.add_argument('--output-dir', required=True, help='New directory to receive the signed guest bundle.')
    package.add_argument('--podman', default='podman', help='Rootless Podman executable (argv only, no shell).')
    package.add_argument('--key-file', required=True, help='Private Ed25519 signing key PEM (mode 0600).')
    package.add_argument('--key-id', required=True, help='Signing key id present in --trusted-keys.')
    package.add_argument('--trusted-keys', required=True, help='Trusted public keys JSON map path (mode 0600).')
    package.add_argument('--created-at', help='Optional fixed UTC ISO-8601 manifest timestamp for reproducibility.')
    package.add_argument('--max-archive-bytes', type=int, default=DEFAULT_MAX_ARCHIVE_BYTES, help='Maximum OCI archive size in bytes.')
    package.add_argument('--allowed-root', help='Optional directory that the recipe path must stay inside.')
    package.add_argument('--timeout', type=float, default=600.0, help='Packaging time budget in seconds.')
    package.add_argument('--max-output-bytes', type=int, default=1_000_000, help='Podman output cap in bytes.')
    package.set_defaults(func=_cmd_package, parser=package)

    verify_bundle_parser = sub.add_parser(
        'verify-bundle',
        help='Verify a signed guest bundle against local trusted keys and pinned digests.',
    )
    verify_bundle_parser.add_argument('--bundle-dir', required=True, help='Signed guest bundle directory.')
    verify_bundle_parser.add_argument('--trusted-keys', required=True, help='Trusted public keys JSON map path (mode 0600).')
    verify_bundle_parser.add_argument('--max-archive-bytes', type=int, default=DEFAULT_MAX_ARCHIVE_BYTES, help='Maximum OCI archive size in bytes.')
    verify_bundle_parser.set_defaults(func=_cmd_verify_bundle, parser=verify_bundle_parser)

    load_bundle_parser = sub.add_parser(
        'load-bundle',
        help='Verify a signed guest bundle then load it into local rootless Podman storage.',
    )
    load_bundle_parser.add_argument('--bundle-dir', required=True, help='Signed guest bundle directory.')
    load_bundle_parser.add_argument('--trusted-keys', required=True, help='Trusted public keys JSON map path (mode 0600).')
    load_bundle_parser.add_argument('--podman', default='podman', help='Rootless Podman executable (argv only, no shell).')
    load_bundle_parser.add_argument('--max-archive-bytes', type=int, default=DEFAULT_MAX_ARCHIVE_BYTES, help='Maximum OCI archive size in bytes.')
    load_bundle_parser.add_argument('--timeout', type=float, default=600.0, help='Load time budget in seconds.')
    load_bundle_parser.add_argument('--max-output-bytes', type=int, default=1_000_000, help='Podman output cap in bytes.')
    load_bundle_parser.set_defaults(func=_cmd_load_bundle, parser=load_bundle_parser)

    desktop = sub.add_parser(
        'build-desktop',
        aliases=['pipeline'],
        help='Run the validated staged-input desktop image pipeline with optional signed bundle/catalogue outputs.',
    )
    source = desktop.add_mutually_exclusive_group(required=True)
    source.add_argument('--curated', help='Checked-in curated recipe name such as starter-desktop.')
    source.add_argument('--recipe', help='Path to a declarative recipe JSON file.')
    desktop.add_argument('--artifact-store', help='Local verified package artifact store listing JSON.')
    desktop.add_argument('--output-dir', help='Directory for context snapshot, sbom.json and build-result.json.')
    desktop.add_argument('--bundle-dir', help='New directory to receive a signed guest bundle (requires signing args).')
    desktop.add_argument('--catalogue', help='Signed catalogue JSON manifest to verify, merge and rewrite last (mode 0600).')
    desktop.add_argument('--key-file', help='Private Ed25519 signing key PEM (mode 0600).')
    desktop.add_argument('--key-id', help='Signing key id present in --trusted-keys.')
    desktop.add_argument('--trusted-keys', help='Trusted public keys JSON map path (mode 0600).')
    desktop.add_argument('--created-at', help='Optional fixed UTC ISO-8601 bundle timestamp for reproducibility.')
    desktop.add_argument('--allowed-root', help='Optional directory that a --recipe path must stay inside.')
    desktop.add_argument('--podman', default='podman', help='Rootless Podman executable (argv only, no shell).')
    desktop.add_argument('--dry-run', action='store_true', help='Validate and print deterministic plan without Podman or writes.')
    desktop.add_argument('--max-archive-bytes', type=int, default=DEFAULT_MAX_ARCHIVE_BYTES, help='Maximum OCI archive size in bytes.')
    desktop.add_argument('--timeout', type=float, default=600.0, help='Build time budget in seconds.')
    desktop.add_argument('--max-output-bytes', type=int, default=1_000_000, help='Podman output cap in bytes.')
    desktop.set_defaults(func=_cmd_build_desktop, parser=desktop)

    # Make subparser usage errors JSON as well.
    for child in (keygen, build, sbom, verify, package, verify_bundle_parser, load_bundle_parser, desktop):
        child.error = parser.error  # type: ignore[method-assign]
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        payload = args.func(args)
        _print_json(payload)
        return 0
    except GuardianImagesError as exc:
        _print_error(exc)
        return exc.exit_code
    except SystemExit:
        raise
    except Exception as exc:  # pragma: no cover - defensive CLI boundary
        _print_error(ConfigError(f'Unexpected error: {type(exc).__name__}: {exc}'))
        return 1


def _subcommand_main(command: str, argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    return main([command, *args])


def package_main(argv: Sequence[str] | None = None) -> int:
    return _subcommand_main('package', argv)


def verify_bundle_main(argv: Sequence[str] | None = None) -> int:
    return _subcommand_main('verify-bundle', argv)


def load_bundle_main(argv: Sequence[str] | None = None) -> int:
    return _subcommand_main('load-bundle', argv)


def build_desktop_main(argv: Sequence[str] | None = None) -> int:
    return _subcommand_main('build-desktop', argv)


if __name__ == '__main__':
    raise SystemExit(main())
