"""Command line interface for the Guardian guest image pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from .builder import ImageBuilder, PodmanRunner
from .catalogue import load_signed_catalogue, update_signed_catalogue
from .errors import ConfigError, GuardianImagesError
from .fsutils import atomic_write_bytes
from .recipe import load_recipe_file
from .sbom import generate_sbom_bytes
from .signed import (
    CATALOGUE_FORMAT,
    generate_keypair,
    load_signing_key,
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

    # Make subparser usage errors JSON as well.
    for child in (keygen, build, sbom, verify):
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


if __name__ == '__main__':
    raise SystemExit(main())
