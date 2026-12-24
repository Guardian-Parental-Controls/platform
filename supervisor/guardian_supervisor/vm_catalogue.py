"""Operator tool for signing the local VM base-image catalogue."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .errors import ConfigError
from .images import load_trusted_keys
from .security import key_id_for, load_or_create_signing_key, public_key_b64
from .vm_images import create_signed_vm_manifest


def _keygen(args):
    key = load_or_create_signing_key(args.key_file)
    key_id = args.key_id or key_id_for(key)
    target = Path(args.trusted_keys)
    keys = {}
    if target.exists():
        keys = load_trusted_keys(target)
    keys[key_id] = public_key_b64(key)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target.write_text(json.dumps(keys, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    print(key_id)
    return 0


def _sign(args):
    key = load_or_create_signing_key(args.key_file)
    if not args.key_id:
        raise ConfigError('--key-id is required when signing a VM catalogue.')
    entries_path = Path(args.entries)
    if entries_path.is_symlink() or not entries_path.is_file():
        raise ConfigError('Entries file must be a regular file, not a symlink.')
    try:
        entries = json.loads(entries_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ConfigError('Entries file is not valid JSON.') from exc
    manifest = create_signed_vm_manifest(entries, args.key_id, key)
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog='guardian-workspace-vm-catalogue',
        description='Create a VM catalogue signing key and sign VM base-image manifests.',
    )
    sub = parser.add_subparsers(dest='command', required=True)
    keygen = sub.add_parser('keygen', help='Create/load a signing key and record its trusted public key.')
    keygen.add_argument('--key-file', required=True, help='Path to the private Ed25519 key PEM (mode 0600).')
    keygen.add_argument('--trusted-keys', required=True, help='Path to the local trusted keys JSON map.')
    keygen.add_argument('--key-id', help='Optional key id; defaults to a fingerprint.')
    keygen.set_defaults(func=_keygen)

    sign = sub.add_parser(
        'sign',
        help='Sign a profile@version -> {base_image_path, sha256} map.',
    )
    sign.add_argument('--key-file', required=True)
    sign.add_argument('--key-id', required=True)
    sign.add_argument(
        '--entries', required=True,
        help='JSON object mapping profile@version to {"base_image_path": "/abs/path.qcow2", "sha256": "<64hex>"}.',
    )
    sign.add_argument('--out', required=True, help='Output signed vm_images.json manifest.')
    sign.set_defaults(func=_sign)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f'VM catalogue error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
