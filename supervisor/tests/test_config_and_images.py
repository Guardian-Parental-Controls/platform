import json
import os

import pytest

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import BoundaryError, ConfigError, RuntimeFailure
from guardian_supervisor.images import ImageCatalogue, create_signed_manifest
from guardian_supervisor.security import key_id_for, load_or_create_signing_key, public_key_b64

WS_ID = 'ws_abcdefghijklmnop'
VALID_TOKEN = 'gws_sup_' + 'x' * 32
IMAGE = 'sha256:' + 'a' * 64


def make_config(tmp_path, **overrides):
    token_file = tmp_path / 'token'
    if not token_file.exists():
        token_file.write_text(VALID_TOKEN + '\n')
        token_file.chmod(0o600)
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
    }
    values.update(overrides)
    return SupervisorConfig(**values)


def test_valid_loopback_configuration_and_token_file(tmp_path):
    token_file = tmp_path / 'token'
    token_file.write_text(VALID_TOKEN + '\n')
    token_file.chmod(0o600)
    config = SupervisorConfig.from_values(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token_file=str(token_file),
        state_dir=str(tmp_path / 'state'),
        workspaces_root=str(tmp_path / 'workspaces'),
        images_file=str(tmp_path / 'images.json'),
        env={},
    )
    assert config.workspace_public_id == WS_ID
    assert config.server_url == 'http://127.0.0.1:5000'
    assert config.poll_interval == 2.0


def test_configuration_rejects_remote_plain_http_and_bad_ids(tmp_path):
    with pytest.raises(ConfigError):
        make_config(tmp_path, server_url='http://192.0.2.10:5000')
    assert make_config(tmp_path, server_url='https://guardian.example').server_url == 'https://guardian.example'
    with pytest.raises(ConfigError):
        make_config(tmp_path, workspace_public_id='bad id')
    with pytest.raises(ConfigError):
        make_config(tmp_path, token='not-a-token')
    with pytest.raises(ConfigError):
        make_config(tmp_path, state_dir=tmp_path / 'same', workspaces_root=tmp_path / 'same' / 'nested')
    with pytest.raises(ConfigError):
        make_config(tmp_path, workspaces_root=str(tmp_path / 'bad:root'))


def test_token_file_requires_private_regular_file(tmp_path):
    token_file = tmp_path / 'token'
    token_file.write_text(VALID_TOKEN)
    token_file.chmod(0o644)
    common = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'state_dir': str(tmp_path / 'state'),
        'workspaces_root': str(tmp_path / 'workspaces'),
        'images_file': str(tmp_path / 'images.json'),
        'env': {},
    }
    with pytest.raises(ConfigError):
        SupervisorConfig.from_values(token_file=str(token_file), **common)
    link = tmp_path / 'token-link'
    os.symlink(token_file, link)
    token_file.chmod(0o600)
    with pytest.raises(ConfigError):
        SupervisorConfig.from_values(token_file=str(link), **common)


def make_signed_images(tmp_path, entries=None):
    key = load_or_create_signing_key(tmp_path / 'catalogue-signing.pem')
    key_id = key_id_for(key)
    trusted_path = tmp_path / 'trusted_keys.json'
    trusted_path.write_text(json.dumps({key_id: public_key_b64(key)}))
    manifest = create_signed_manifest(entries or {'starter@mvp-1': IMAGE}, key_id, key)
    path = tmp_path / 'images.json'
    path.write_text(json.dumps(manifest))
    return path, trusted_path, manifest, key, key_id


def test_signed_image_catalogue_verifies_and_rejects_vm_profiles(tmp_path):
    path, trusted_path, _manifest, _key, _key_id = make_signed_images(tmp_path)
    catalogue = ImageCatalogue.load(path, trusted_path)
    assert catalogue.resolve({'key': 'starter', 'profile_version': 'mvp-1', 'runtime': 'rootless-podman'}) == IMAGE
    with pytest.raises(BoundaryError):
        catalogue.resolve({'key': 'security-lab', 'profile_version': 'mvp-1', 'requires_vm': True})
    with pytest.raises(RuntimeFailure):
        catalogue.resolve({'key': 'starter', 'profile_version': 'missing'})
    with pytest.raises(RuntimeFailure):
        catalogue.resolve({})


def test_image_catalogue_rejects_unsigned_tampered_or_untrusted_manifests(tmp_path):
    path, trusted_path, manifest, key, key_id = make_signed_images(tmp_path)
    # Legacy unsigned flat map is no longer accepted.
    path.write_text(json.dumps({'starter@mvp-1': IMAGE}))
    with pytest.raises(ConfigError):
        ImageCatalogue.load(path, trusted_path)
    # Tampering the entry after signing breaks the signature.
    tampered = dict(manifest)
    tampered['catalogue'] = {'starter@mvp-1': 'sha256:' + 'e' * 64}
    path.write_text(json.dumps(tampered))
    with pytest.raises(ConfigError):
        ImageCatalogue.load(path, trusted_path)
    # A manifest signed by another key is rejected.
    other_key = load_or_create_signing_key(tmp_path / 'other.pem')
    path.write_text(json.dumps(create_signed_manifest({'starter@mvp-1': IMAGE}, key_id_for(other_key), other_key)))
    with pytest.raises(ConfigError):
        ImageCatalogue.load(path, trusted_path)
    # A signed manifest requires local trusted keys.
    path.write_text(json.dumps(manifest))
    with pytest.raises(ConfigError):
        ImageCatalogue.load(path)


def test_image_catalogue_rejects_unpinned_entries(tmp_path):
    key = load_or_create_signing_key(tmp_path / 'key.pem')
    with pytest.raises(ConfigError):
        create_signed_manifest({'starter@mvp-1': 'docker.io/library/python:latest'}, key_id_for(key), key)
    with pytest.raises(ConfigError):
        create_signed_manifest({'starter@mvp-1': IMAGE}, 'bad key id', key)
    _path, trusted_path, _manifest, _key, _key_id = make_signed_images(tmp_path)
    missing = ImageCatalogue.load(tmp_path / 'missing.json', trusted_path)
    with pytest.raises(RuntimeFailure):
        missing.resolve({'key': 'starter', 'profile_version': 'mvp-1'})


def test_catalogue_tool_keygen_and_sign_round_trip(tmp_path):
    from guardian_supervisor.catalogue_tool import main as catalogue_main

    key_file = tmp_path / 'catalogue.pem'
    trusted = tmp_path / 'trusted_keys.json'
    entries = tmp_path / 'entries.json'
    manifest = tmp_path / 'images.json'
    entries.write_text(json.dumps({'starter@mvp-1': IMAGE}))
    assert catalogue_main([
        'keygen', '--key-file', str(key_file), '--trusted-keys', str(trusted),
    ]) == 0
    key_id = list(json.loads(trusted.read_text()))[0]
    assert catalogue_main([
        'sign', '--key-file', str(key_file), '--key-id', key_id,
        '--entries', str(entries), '--out', str(manifest),
    ]) == 0
    catalogue = ImageCatalogue.load(manifest, trusted)
    assert catalogue.resolve({'key': 'starter', 'profile_version': 'mvp-1'}) == IMAGE
