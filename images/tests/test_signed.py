from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import IMAGE_ID
from guardian_images.errors import ConfigError, SignatureError
from guardian_images.signed import (
    CATALOGUE_FORMAT,
    catalogue_signature_payload,
    create_signed_manifest,
    generate_keypair,
    load_or_create_signing_key,
    load_signing_key,
    load_trusted_keys,
    public_key_b64,
    verify_manifest,
    verify_manifest_file,
)

SUPERVISOR_ROOT = Path(__file__).resolve().parents[2] / 'supervisor'


def make_keygen(tmp_path, key_id='catalogue-key'):
    key_file = tmp_path / 'keys' / 'catalogue.pem'
    trusted = tmp_path / 'keys' / 'trusted.json'
    info = generate_keypair(key_file, trusted, key_id=key_id)
    return key_file, trusted, info


def test_keygen_writes_private_key_and_trusted_map_mode_600(tmp_path):
    key_file, trusted, info = make_keygen(tmp_path)
    assert info['key_id'] == 'catalogue-key'
    assert key_file.stat().st_mode & 0o777 == 0o600
    assert trusted.stat().st_mode & 0o777 == 0o600
    assert key_file.parent.stat().st_mode & 0o077 == 0
    keys = load_trusted_keys(trusted)
    assert list(keys) == ['catalogue-key']
    raw_key = base64.b64decode(keys['catalogue-key'])
    assert len(raw_key) == 32
    assert verify_manifest(create_signed_manifest({'starter@mvp-1': IMAGE_ID}, 'catalogue-key', load_signing_key(key_file)), keys) == {'starter@mvp-1': IMAGE_ID}


def test_signature_payload_matches_supervisor_byte_for_byte(tmp_path):
    entries = {'starter@mvp-1': IMAGE_ID}
    expected = json.dumps(
        {'format': CATALOGUE_FORMAT, 'key_id': 'k1', 'catalogue': entries},
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
    ).encode('utf-8')
    assert catalogue_signature_payload('k1', entries) == expected

    sys.path.insert(0, str(SUPERVISOR_ROOT))
    try:
        from guardian_supervisor.images import (  # type: ignore
            ImageCatalogue as SupervisorCatalogue,
            create_signed_manifest as supervisor_create,
            load_trusted_keys as supervisor_load_keys,
        )
        from guardian_supervisor.images import catalogue_signature_payload as supervisor_payload
        from guardian_supervisor.security import key_id_for as supervisor_key_id
        from guardian_supervisor.security import load_or_create_signing_key as supervisor_load_key
        from guardian_supervisor.security import public_key_b64 as supervisor_pub
    finally:
        sys.path.pop(0)

    assert catalogue_signature_payload('k1', entries) == supervisor_payload('k1', entries)

    # Manifest signed by our tool verifies with supervisor's loader.
    key_file = tmp_path / 'ours.pem'
    private_key = load_or_create_signing_key(key_file)
    trusted_path = tmp_path / 'trusted.json'
    key_id = 'ours-key'
    trusted_path.write_text(json.dumps({key_id: public_key_b64(private_key)}))
    trusted_path.chmod(0o600)
    manifest_path = tmp_path / 'images.json'
    manifest_path.write_text(json.dumps(create_signed_manifest(entries, key_id, private_key)))
    our_manifest = json.loads(manifest_path.read_text())
    supervisor_cat = SupervisorCatalogue.load(manifest_path, trusted_path)
    assert supervisor_cat.resolve({'key': 'starter', 'profile_version': 'mvp-1'}) == IMAGE_ID

    # Manifest signed by supervisor's helper verifies with our verifier.
    sup_key = supervisor_load_key(tmp_path / 'supervisor.pem')
    sup_key_id = supervisor_key_id(sup_key)
    sup_trusted = tmp_path / 'supervisor-trusted.json'
    sup_trusted.write_text(json.dumps({sup_key_id: supervisor_pub(sup_key)}))
    sup_trusted.chmod(0o600)
    sup_manifest = supervisor_create(entries, sup_key_id, sup_key)
    _manifest, verified_entries = verify_manifest_file_from_object(sup_manifest, sup_trusted)
    assert verified_entries == entries
    assert sup_key_id in supervisor_load_keys(sup_trusted)
    assert our_manifest['format'] == CATALOGUE_FORMAT


def verify_manifest_file_from_object(manifest, trusted_path):
    path = trusted_path.parent / 'from-supervisor.json'
    path.write_text(json.dumps(manifest))
    return verify_manifest_file(path, trusted_path)


def test_tampering_untrusted_keys_and_malformed_manifests_fail(tmp_path):
    key_file, trusted, info = make_keygen(tmp_path)
    key = load_signing_key(key_file)
    manifest = create_signed_manifest({'starter@mvp-1': IMAGE_ID}, info['key_id'], key)
    keys = load_trusted_keys(trusted)
    assert verify_manifest(manifest, keys) == {'starter@mvp-1': IMAGE_ID}

    tampered = dict(manifest)
    tampered['catalogue'] = {'starter@mvp-1': 'sha256:' + 'f' * 64}
    with pytest.raises(SignatureError, match='signature is invalid'):
        verify_manifest(tampered, keys)

    tampered_key = dict(manifest)
    tampered_key['key_id'] = 'other-key'
    with pytest.raises(SignatureError, match='not locally trusted'):
        verify_manifest(tampered_key, keys)

    tampered_sig = dict(manifest)
    tampered_sig['signature'] = base64.b64encode(b'x' * 64).decode()
    with pytest.raises(SignatureError, match='signature is invalid'):
        verify_manifest(tampered_sig, keys)

    bad_format = dict(manifest)
    bad_format['format'] = 'other-format'
    with pytest.raises(SignatureError, match='format'):
        verify_manifest(bad_format, keys)

    missing_sig = dict(manifest)
    del missing_sig['signature']
    with pytest.raises(SignatureError, match='missing its signature'):
        verify_manifest(missing_sig, keys)


def test_manifest_signed_by_untrusted_other_key_is_rejected(tmp_path):
    _kf1, trusted1, info1 = make_keygen(tmp_path / 'one', 'key-one')
    key_file2, _trusted2, info2 = make_keygen(tmp_path / 'two', 'key-two')
    key2 = load_signing_key(key_file2)
    manifest = create_signed_manifest({'starter@mvp-1': IMAGE_ID}, info2['key_id'], key2)
    with pytest.raises(SignatureError, match='not locally trusted'):
        verify_manifest(manifest, load_trusted_keys(trusted1))

    # Same key id but a different private key must also fail.
    wrong_key = Ed25519PrivateKey.generate()
    spoofed = create_signed_manifest({'starter@mvp-1': IMAGE_ID}, info1['key_id'], wrong_key)
    with pytest.raises(SignatureError, match='signature is invalid'):
        verify_manifest(spoofed, load_trusted_keys(trusted1))


def test_rejects_insecure_permissions_and_symlinks(tmp_path):
    key_file, trusted, _info = make_keygen(tmp_path)

    trusted.chmod(0o644)
    with pytest.raises(ConfigError, match='other users'):
        load_trusted_keys(trusted)
    trusted.chmod(0o600)

    key_file.chmod(0o640)
    with pytest.raises(ConfigError, match='other users'):
        load_signing_key(key_file)
    key_file.chmod(0o600)

    trusted_link = tmp_path / 'trusted-link.json'
    trusted_link.symlink_to(trusted)
    with pytest.raises(ConfigError, match='symlink'):
        load_trusted_keys(trusted_link)

    key_link = tmp_path / 'key-link.pem'
    key_link.symlink_to(key_file)
    with pytest.raises(ConfigError, match='symlink'):
        load_signing_key(key_link)
    with pytest.raises(ConfigError, match='symlink'):
        load_or_create_signing_key(key_link)

    manifest_path = tmp_path / 'images.json'
    manifest_path.symlink_to(tmp_path / 'missing.json')
    with pytest.raises(ConfigError, match='symlink'):
        verify_manifest_file(manifest_path, trusted)


def test_keygen_merges_keys_and_rejects_invalid_key_ids(tmp_path):
    key_file = tmp_path / 'key.pem'
    trusted = tmp_path / 'trusted.json'
    generate_keypair(key_file, trusted, key_id='first')
    generate_keypair(key_file, trusted, key_id='second')
    assert sorted(load_trusted_keys(trusted)) == ['first', 'second']

    with pytest.raises(ConfigError, match='key_id'):
        generate_keypair(key_file, trusted, key_id='bad key id')
    with pytest.raises(ConfigError, match='key_id'):
        create_signed_manifest({'starter@mvp-1': IMAGE_ID}, 'bad key id', load_signing_key(key_file))


def test_rejects_unpinned_catalogue_entries():
    private_key = Ed25519PrivateKey.generate()
    with pytest.raises(ConfigError):
        create_signed_manifest({'starter@mvp-1': 'docker.io/library/python:latest'}, 'k1', private_key)
    with pytest.raises(ConfigError):
        create_signed_manifest({'latest': IMAGE_ID}, 'k1', private_key)
    with pytest.raises(ConfigError):
        create_signed_manifest({'starter@mvp-1': IMAGE_ID.upper()}, 'k1', private_key)
