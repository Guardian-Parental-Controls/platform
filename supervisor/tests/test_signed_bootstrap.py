"""Signed control-plane bootstrap verification and offline cache integrity."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import BoundaryError, ConfigError
from guardian_supervisor.images import ImageCatalogue
from guardian_supervisor.security import canonical_json, load_control_trusted_keys
from guardian_supervisor.storage import WorkspacePaths
from guardian_supervisor.supervisor import WorkspaceSupervisor

from test_supervisor_flow import (
    IMAGE,
    VALID_TOKEN,
    WS_ID,
    FakeApi,
    FakeClock,
    FakeRuntime,
    make_bootstrap,
)


def _keypair():
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes_raw()
    public_b64 = base64.b64encode(public_raw).decode('ascii')
    return private, 'cp-' + __import__('hashlib').sha256(public_raw).hexdigest()[:16], public_b64


def _sign_bootstrap(bootstrap, key_id, private):
    payload = canonical_json({
        key: value for key, value in bootstrap.items() if key != 'control_signature'
    }).encode('utf-8')
    signature = base64.b64encode(private.sign(payload)).decode('ascii')
    signed = dict(bootstrap)
    signed['control_signature'] = {
        'algorithm': 'ed25519',
        'key_id': key_id,
        'public_key': base64.b64encode(private.public_key().public_bytes_raw()).decode('ascii'),
        'signature': signature,
    }
    return signed


def _write_trusted(path: Path, keys: dict):
    path.write_text(json.dumps(keys), encoding='utf-8')
    path.chmod(0o600)
    return path


def _supervisor(tmp_path, bootstrap, trusted_file):
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        poll_interval=0.2,
        control_trusted_keys_file=trusted_file,
    )
    api = FakeApi(bootstrap)
    runtime = FakeRuntime()
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        paths=WorkspacePaths(config.workspaces_root),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
    )
    return supervisor, api, runtime


def test_trusted_signed_bootstrap_is_accepted_and_cached(tmp_path):
    private, key_id, public = _keypair()
    trusted = _write_trusted(tmp_path / 'trusted.json', {key_id: public})
    bootstrap = _sign_bootstrap(make_bootstrap(), key_id, private)
    supervisor, _api, runtime = _supervisor(tmp_path, bootstrap, trusted)
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert runtime.calls and runtime.calls[0][0] == 'launch'
    cached = supervisor.store.get_cached_bootstrap()
    assert cached['control_signature']['key_id'] == key_id


def test_tampered_or_untrusted_signed_bootstrap_is_rejected(tmp_path):
    private, key_id, public = _keypair()
    trusted = _write_trusted(tmp_path / 'trusted.json', {key_id: public})
    bootstrap = _sign_bootstrap(make_bootstrap(), key_id, private)
    bootstrap['policy']['network']['web_enabled'] = False
    supervisor, _api, runtime = _supervisor(tmp_path, bootstrap, trusted)
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert not runtime.calls

    other_private, other_key, other_public = _keypair()
    wrong_trusted = _write_trusted(tmp_path / 'wrong.json', {key_id: public})
    signed_by_other = _sign_bootstrap(make_bootstrap(), other_key, other_private)
    supervisor2, _api2, runtime2 = _supervisor(tmp_path / 'two', signed_by_other, wrong_trusted)
    with pytest.raises(BoundaryError):
        supervisor2.tick()
    assert not runtime2.calls

    missing = _supervisor(tmp_path / 'three', make_bootstrap(), trusted)[0]
    with pytest.raises(BoundaryError):
        missing.tick()


def test_offline_signed_cache_is_verified_and_tampering_is_rejected(tmp_path):
    private, key_id, public = _keypair()
    trusted = _write_trusted(tmp_path / 'trusted.json', {key_id: public})
    bootstrap = _sign_bootstrap(make_bootstrap(), key_id, private)
    supervisor, api, _runtime = _supervisor(tmp_path, bootstrap, trusted)
    assert supervisor.tick()['state'] == 'running'

    api.offline = True
    offline = supervisor.tick()
    assert offline['state'] == 'running'

    cached = supervisor.store.get_cached_bootstrap()
    cached['policy']['presentation_mode'] = 'technical'
    supervisor.store.cache_bootstrap(cached)
    with pytest.raises(BoundaryError):
        supervisor.tick()


def test_load_control_trusted_keys_rejects_bad_files(tmp_path):
    _private, key_id, public = _keypair()
    good = _write_trusted(tmp_path / 'good.json', {key_id: public})
    assert load_control_trusted_keys(good) == {key_id: public}
    bad = tmp_path / 'bad.json'
    bad.write_text('{', encoding='utf-8')
    bad.chmod(0o600)
    with pytest.raises(ConfigError):
        load_control_trusted_keys(bad)
    bad_key = _write_trusted(tmp_path / 'badkey.json', {'bad key id!': public})
    with pytest.raises(ConfigError):
        load_control_trusted_keys(bad_key)
    bad_value = _write_trusted(tmp_path / 'badvalue.json', {key_id: 'not-base64'})
    with pytest.raises(ConfigError):
        load_control_trusted_keys(bad_value)
    link = tmp_path / 'link.json'
    link.symlink_to(good)
    with pytest.raises(ConfigError):
        load_control_trusted_keys(link)
