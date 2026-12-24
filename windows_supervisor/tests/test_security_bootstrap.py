from __future__ import annotations

import json

import pytest

from guardian_windows_supervisor.errors import ApiError, BoundaryError, ConfigError
from guardian_windows_supervisor.security import (
    REQUIRED_BOUNDARY,
    key_id_for,
    load_control_trusted_keys,
    load_or_create_signing_key,
    public_key_b64,
    verify_bootstrap_control_signature,
)
from support import (
    make_bootstrap,
    make_supervisor,
    keypair,
    sign_bootstrap,
    write_trusted,
)


def test_required_boundary_matches_control_plane_invariants_exactly():
    expected = {
        'host_home_mounted': False,
        'host_device_access': False,
        'container_socket': False,
        'lan_access': False,
        'metadata_access': False,
        'direct_registry_egress': False,
        'package_gate_required': True,
        'gpu_access': False,
        'usb_access': False,
        'privilege_escalation': False,
        'raw_sockets': False,
        'nested_virtualization': False,
        'public_network_bypass': False,
    }
    assert REQUIRED_BOUNDARY == expected
    assert set(REQUIRED_BOUNDARY) == set(expected)


def test_signing_key_private_and_reused(tmp_path):
    path = tmp_path / 'keys' / 'ed25519.pem'
    key = load_or_create_signing_key(path)
    assert key_id_for(key).startswith('sup-')
    assert path.stat().st_mode & 0o777 == 0o600
    again = load_or_create_signing_key(path)
    assert public_key_b64(again) == public_key_b64(key)
    path.chmod(0o644)
    with pytest.raises(ConfigError):
        load_or_create_signing_key(path)


def test_control_trusted_keys_loading_and_rejections(tmp_path):
    _private, key_id, public = keypair()
    good = write_trusted(tmp_path / 'trusted.json', {key_id: public})
    assert load_control_trusted_keys(good) == {key_id: public}

    bad = tmp_path / 'bad.json'
    bad.write_text('{', encoding='utf-8')
    bad.chmod(0o600)
    with pytest.raises(ConfigError):
        load_control_trusted_keys(bad)
    bad_key = write_trusted(tmp_path / 'badkey.json', {'bad key id!': public})
    with pytest.raises(ConfigError):
        load_control_trusted_keys(bad_key)
    bad_value = write_trusted(tmp_path / 'badvalue.json', {key_id: 'not-base64'})
    with pytest.raises(ConfigError):
        load_control_trusted_keys(bad_value)
    wrong_length = write_trusted(tmp_path / 'short.json', {key_id: 'AAAA'})
    with pytest.raises(ConfigError):
        load_control_trusted_keys(wrong_length)
    group_writable = write_trusted(tmp_path / 'group.json', {key_id: public})
    group_writable.chmod(0o664)
    with pytest.raises(ConfigError):
        load_control_trusted_keys(group_writable)
    link = tmp_path / 'link.json'
    link.symlink_to(good)
    with pytest.raises(ConfigError):
        load_control_trusted_keys(link)


def test_signed_bootstrap_verification_and_tamper_rejection():
    private, key_id, public = keypair()
    trusted = {key_id: public}
    bootstrap = sign_bootstrap(make_bootstrap(), key_id, private)
    assert verify_bootstrap_control_signature(bootstrap, trusted) is True

    tampered = dict(bootstrap)
    tampered['policy'] = dict(bootstrap['policy'])
    tampered['policy']['presentation_mode'] = 'technical'
    with pytest.raises(BoundaryError):
        verify_bootstrap_control_signature(tampered, trusted)

    wrong_key_private, wrong_key_id, _wrong_public = keypair()
    wrong = sign_bootstrap(make_bootstrap(), wrong_key_id, wrong_key_private)
    with pytest.raises(BoundaryError):
        verify_bootstrap_control_signature(wrong, trusted)

    with pytest.raises(BoundaryError):
        verify_bootstrap_control_signature(make_bootstrap(), trusted)

    bad_algorithm = dict(bootstrap)
    bad_algorithm['control_signature'] = dict(bootstrap['control_signature'])
    bad_algorithm['control_signature']['algorithm'] = 'rsa'
    with pytest.raises(BoundaryError):
        verify_bootstrap_control_signature(bad_algorithm, trusted)

    mismatched_key = dict(bootstrap)
    mismatched_key['control_signature'] = dict(bootstrap['control_signature'])
    mismatched_key['control_signature']['public_key'] = 'A' * 44
    with pytest.raises(BoundaryError):
        verify_bootstrap_control_signature(mismatched_key, trusted)


def test_trusted_signed_bootstrap_is_accepted_and_cached(tmp_path):
    private, key_id, public = keypair()
    trusted = write_trusted(tmp_path / 'trusted.json', {key_id: public})
    bootstrap = sign_bootstrap(make_bootstrap(), key_id, private)
    supervisor, _api, runtime, _paths, store = make_supervisor(
        tmp_path, bootstrap, config_overrides={'control_trusted_keys_file': trusted},
    )
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert runtime.calls and runtime.calls[0][0] == 'launch'
    assert store.get_cached_bootstrap()['control_signature']['key_id'] == key_id


def test_tampered_or_untrusted_bootstrap_is_rejected_before_runtime(tmp_path):
    private, key_id, public = keypair()
    trusted = write_trusted(tmp_path / 'trusted.json', {key_id: public})
    bootstrap = sign_bootstrap(make_bootstrap(), key_id, private)
    bootstrap['policy'] = dict(bootstrap['policy'])
    bootstrap['policy']['network'] = {'web_enabled': False}
    supervisor, _api, runtime, _paths, _store = make_supervisor(
        tmp_path / 'one', bootstrap, config_overrides={'control_trusted_keys_file': trusted},
    )
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert not runtime.calls

    other_private, other_key, _other_public = keypair()
    signed_by_other = sign_bootstrap(make_bootstrap(), other_key, other_private)
    supervisor2, _api2, runtime2, _paths2, _store2 = make_supervisor(
        tmp_path / 'two', signed_by_other, config_overrides={'control_trusted_keys_file': trusted},
    )
    with pytest.raises(BoundaryError):
        supervisor2.tick()
    assert not runtime2.calls

    supervisor3, _api3, runtime3, _paths3, _store3 = make_supervisor(
        tmp_path / 'three', make_bootstrap(), config_overrides={'control_trusted_keys_file': trusted},
    )
    with pytest.raises(BoundaryError):
        supervisor3.tick()
    assert not runtime3.calls


def test_offline_signed_cache_is_verified_and_tampering_rejected(tmp_path):
    private, key_id, public = keypair()
    trusted = write_trusted(tmp_path / 'trusted.json', {key_id: public})
    bootstrap = sign_bootstrap(make_bootstrap(), key_id, private)
    supervisor, api, _runtime, _paths, store = make_supervisor(
        tmp_path, bootstrap, config_overrides={'control_trusted_keys_file': trusted},
    )
    assert supervisor.tick()['state'] == 'running'
    api.offline = True
    offline = supervisor.tick()
    assert offline['state'] == 'running'
    assert offline['reported'] is False
    assert offline['flushed_events'] == 0

    cached = store.get_cached_bootstrap()
    cached['policy']['presentation_mode'] = 'technical'
    store.cache_bootstrap(cached)
    with pytest.raises(BoundaryError):
        supervisor.tick()


def test_signing_key_registration_offline_requires_verified_cached_bootstrap(tmp_path):
    private, key_id, public = keypair()
    trusted = write_trusted(tmp_path / 'trusted.json', {key_id: public})
    bootstrap = sign_bootstrap(make_bootstrap(), key_id, private)
    supervisor, api, _runtime, _paths, store = make_supervisor(
        tmp_path, bootstrap, config_overrides={'control_trusted_keys_file': trusted},
    )
    api.offline = True
    with pytest.raises(ApiError):
        supervisor.ensure_signing_key()

    # A cached signed bootstrap allows offline operation with an unregistered
    # local key that will be registered when the control plane returns.
    api.offline = False
    assert supervisor.tick()['state'] == 'running'
    store.set_meta('registered_key_id', '')
    supervisor._key = None
    supervisor._key_registered = False
    api.offline = True
    key = supervisor.ensure_signing_key()
    assert key_id_for(key).startswith('sup-')
    assert supervisor.tick()['state'] == 'running'

    # Tampering with the cache prevents using it offline even for key reuse.
    tampered = store.get_cached_bootstrap()
    tampered['policy']['presentation_mode'] = 'guided'
    store.cache_bootstrap(tampered)
    store.set_meta('registered_key_id', '')
    supervisor._key = None
    supervisor._key_registered = False
    with pytest.raises(BoundaryError):
        supervisor.ensure_signing_key()
