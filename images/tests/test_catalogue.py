from __future__ import annotations

import json
import os

import pytest

from conftest import IMAGE_ID, IMAGE_ID_2
from guardian_images.catalogue import (
    entry_from_result,
    load_signed_catalogue,
    merge_catalogue,
    split_catalogue_key,
    update_signed_catalogue,
    validate_entry,
)
from guardian_images.errors import CatalogueError, ConfigError, SignatureError
from guardian_images.signed import (
    CATALOGUE_FORMAT,
    create_signed_manifest,
    generate_keypair,
    load_signing_key,
    load_trusted_keys,
)


def keygen(tmp_path, key_id='cat-key'):
    key_file = tmp_path / 'keys' / 'cat.pem'
    trusted = tmp_path / 'keys' / 'trusted.json'
    generate_keypair(key_file, trusted, key_id=key_id)
    return key_file, trusted, key_id


def result(profile='starter', version='mvp-1', image_id=IMAGE_ID, requires_vm=False, vm_only=False):
    return {
        'profile': profile,
        'version': version,
        'image_id': image_id,
        'requires_vm': requires_vm,
        'vm_only': vm_only,
    }


def test_update_catalogue_merges_signs_and_writes_mode_600_atomically(tmp_path):
    key_file, trusted, key_id = keygen(tmp_path)
    private_key = load_signing_key(key_file)
    manifest_path = tmp_path / 'catalogue' / 'images.json'

    manifest = update_signed_catalogue(manifest_path, trusted, [result()], key_id, private_key)
    assert manifest['format'] == CATALOGUE_FORMAT
    assert manifest['catalogue'] == {'starter@mvp-1': IMAGE_ID}
    assert manifest_path.stat().st_mode & 0o777 == 0o600
    assert [p.name for p in manifest_path.parent.iterdir()] == ['images.json']

    # Second update merges with the existing signed manifest.
    manifest2 = update_signed_catalogue(
        manifest_path,
        trusted,
        [result(version='mvp-2', image_id=IMAGE_ID_2)],
        key_id,
        private_key,
    )
    assert manifest2['catalogue'] == {
        'starter@mvp-1': IMAGE_ID,
        'starter@mvp-2': IMAGE_ID_2,
    }
    loaded_manifest, entries = load_signed_catalogue(manifest_path, trusted)
    assert loaded_manifest['key_id'] == key_id
    assert entries == manifest2['catalogue']
    assert manifest_path.stat().st_mode & 0o777 == 0o600


def test_update_overwrites_same_profile_version_with_new_image_id(tmp_path):
    key_file, trusted, key_id = keygen(tmp_path)
    private_key = load_signing_key(key_file)
    manifest_path = tmp_path / 'images.json'
    update_signed_catalogue(manifest_path, trusted, [result()], key_id, private_key)
    manifest = update_signed_catalogue(
        manifest_path, trusted, [result(image_id=IMAGE_ID_2)], key_id, private_key
    )
    assert manifest['catalogue'] == {'starter@mvp-1': IMAGE_ID_2}


def test_update_refuses_tampered_existing_catalogue_and_untrusted_key(tmp_path):
    key_file, trusted, key_id = keygen(tmp_path)
    private_key = load_signing_key(key_file)
    manifest_path = tmp_path / 'images.json'
    update_signed_catalogue(manifest_path, trusted, [result()], key_id, private_key)
    raw = json.loads(manifest_path.read_text())
    raw['catalogue']['starter@mvp-1'] = IMAGE_ID_2
    manifest_path.write_text(json.dumps(raw))
    os.chmod(manifest_path, 0o600)
    with pytest.raises(SignatureError, match='signature is invalid'):
        update_signed_catalogue(manifest_path, trusted, [result(version='mvp-2')], key_id, private_key)

    # Restore a good manifest, then update with another untrusted key.
    manifest_path.write_text(json.dumps(create_signed_manifest({'starter@mvp-1': IMAGE_ID}, key_id, private_key)))
    other_key_file = tmp_path / 'other.pem'
    from guardian_images.signed import load_or_create_signing_key

    other_key = load_or_create_signing_key(other_key_file)
    with pytest.raises(SignatureError, match='not present in the trusted keys'):
        update_signed_catalogue(manifest_path, trusted, [result()], 'other-key', other_key)
    with pytest.raises(SignatureError, match='does not match'):
        update_signed_catalogue(manifest_path, trusted, [result()], key_id, other_key)


def test_catalogue_refuses_vm_profiles_unless_explicitly_vm_only():
    with pytest.raises(CatalogueError, match='vm_only'):
        entry_from_result(result(profile='security-lab', version='mvp-1'))
    with pytest.raises(CatalogueError, match='vm_only'):
        validate_entry('security-lab@mvp-1', IMAGE_ID, requires_vm=False, vm_only=False)
    with pytest.raises(CatalogueError, match='vm_only'):
        validate_entry('security-lab@mvp-1', IMAGE_ID, requires_vm=True, vm_only=False)
    with pytest.raises(CatalogueError, match='vm_only'):
        validate_entry('security-lab@mvp-1', IMAGE_ID, requires_vm=False, vm_only=True)
    assert validate_entry('security-lab@mvp-1', IMAGE_ID, requires_vm=True, vm_only=True) == ('security-lab', 'mvp-1')
    assert entry_from_result(result(
        profile='security-lab', version='mvp-1', requires_vm=True, vm_only=True
    )) == ('security-lab@mvp-1', IMAGE_ID)
    assert merge_catalogue({}, [result(
        profile='security-lab', version='mvp-1', requires_vm=True, vm_only=True
    )]) == {'security-lab@mvp-1': IMAGE_ID}

    with pytest.raises(CatalogueError, match='Container profile'):
        validate_entry('starter@mvp-1', IMAGE_ID, requires_vm=True, vm_only=False)
    with pytest.raises(CatalogueError, match='Container profile'):
        validate_entry('starter@mvp-1', IMAGE_ID, requires_vm=False, vm_only=True)


def test_catalogue_validates_exact_keys_and_image_ids():
    with pytest.raises(CatalogueError):
        split_catalogue_key('starter')
    with pytest.raises(CatalogueError):
        split_catalogue_key('starter@mvp-1@extra')
    with pytest.raises(CatalogueError):
        split_catalogue_key('unknown@mvp-1')
    with pytest.raises(CatalogueError):
        split_catalogue_key('starter@bad version')
    with pytest.raises(CatalogueError):
        validate_entry('starter@mvp-1', 'docker.io/library/python:latest')
    with pytest.raises(CatalogueError):
        validate_entry('starter@mvp-1', 'sha256:' + 'A' * 64)
    with pytest.raises(CatalogueError):
        validate_entry('starter@mvp-1', IMAGE_ID, requires_vm='yes', vm_only=False)
    with pytest.raises(CatalogueError):
        merge_catalogue({'starter@mvp-1': 'not-an-image-id'}, [])


def test_merge_preserves_existing_and_sorts():
    merged = merge_catalogue(
        {'starter@mvp-1': IMAGE_ID},
        [result(version='mvp-2', image_id=IMAGE_ID_2)],
    )
    assert list(merged) == ['starter@mvp-1', 'starter@mvp-2']


def test_update_rejects_symlink_catalogue_path(tmp_path):
    key_file, trusted, key_id = keygen(tmp_path)
    private_key = load_signing_key(key_file)
    real = tmp_path / 'real.json'
    real.write_text(json.dumps(create_signed_manifest({'starter@mvp-1': IMAGE_ID}, key_id, private_key)))
    link = tmp_path / 'link.json'
    link.symlink_to(real)
    with pytest.raises(CatalogueError, match='symlink'):
        update_signed_catalogue(link, trusted, [result()], key_id, private_key)


def test_load_signed_catalogue_rejects_unknown_profile_signed_manifest(tmp_path):
    key_file, trusted, key_id = keygen(tmp_path)
    private_key = load_signing_key(key_file)
    manifest = create_signed_manifest({'custom@mvp-1': IMAGE_ID}, key_id, private_key)
    path = tmp_path / 'images.json'
    path.write_text(json.dumps(manifest))
    with pytest.raises(CatalogueError, match='Unknown workspace profile'):
        load_signed_catalogue(path, trusted)
