"""Session keys are stable, private from creation, and never follow symlinks."""

import os
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest

from src.common.session_key import load_or_create_session_key


def test_session_key_is_stable_and_private(tmp_path):
    instance = tmp_path / 'instance'
    previous_umask = os.umask(0)
    try:
        key = load_or_create_session_key(str(instance))
    finally:
        os.umask(previous_umask)
    assert len(key) == 32
    assert load_or_create_session_key(str(instance)) == key
    assert stat.S_IMODE(instance.stat().st_mode) == 0o700
    assert stat.S_IMODE((instance / 'secret.key').stat().st_mode) == 0o600


def test_existing_key_permissions_are_tightened_without_rotation(tmp_path):
    key_file = tmp_path / 'secret.key'
    key_file.write_bytes(b'k' * 32)
    tmp_path.chmod(0o777)
    key_file.chmod(0o666)
    assert load_or_create_session_key(str(tmp_path)) == b'k' * 32
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600


def test_concurrent_workers_share_one_key(tmp_path):
    instance = str(tmp_path / 'instance')
    with ThreadPoolExecutor(max_workers=8) as workers:
        keys = list(workers.map(load_or_create_session_key, [instance] * 16))
    assert len(set(keys)) == 1
    assert len(keys[0]) == 32


def test_session_key_symlink_is_rejected(tmp_path):
    outside = tmp_path / 'outside'
    outside.write_bytes(b'o' * 32)
    instance = tmp_path / 'instance'
    instance.mkdir()
    (instance / 'secret.key').symlink_to(outside)
    with pytest.raises(OSError):
        load_or_create_session_key(str(instance))
    assert outside.read_bytes() == b'o' * 32


def test_instance_directory_symlink_is_rejected(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    instance = tmp_path / 'instance'
    instance.symlink_to(outside, target_is_directory=True)
    with pytest.raises(OSError):
        load_or_create_session_key(str(instance))
    assert not (outside / 'secret.key').exists()


def test_corrupted_existing_key_fails_closed(tmp_path):
    (tmp_path / 'secret.key').write_bytes(b'incomplete')
    with pytest.raises(RuntimeError, match='exactly 32 bytes'):
        load_or_create_session_key(str(tmp_path))


def test_admin_bootstrap_does_not_print_password(monkeypatch, capsys, caplog):
    import app

    secret = 'bootstrap-password-never-log-this'
    monkeypatch.setenv('INITIAL_ADMIN_PASSWORD', secret)
    monkeypatch.setattr(app.Settings, 'get_value', lambda *args: None)
    passwords = []
    monkeypatch.setattr(app.Settings, 'set_admin_password', passwords.append)
    app._init_admin_password()
    assert passwords == [secret]
    output = capsys.readouterr()
    assert secret not in output.out + output.err + caplog.text
