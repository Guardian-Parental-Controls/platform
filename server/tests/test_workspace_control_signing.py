import base64
import stat
from copy import deepcopy
from pathlib import Path

import pytest

from src.workspaces import control_signing, service
from src.workspaces.security import verify_ed25519_signature
from workspace_test_utils import make_family


def test_supervisor_bootstrap_is_signed_and_verifiable(app, db_session):
    family = make_family(db_session)
    created = service.create_workspace({
        'managed_user_id': family['child'].id,
        'name': 'Signed bootstrap',
    })
    db_session.commit()
    workspace = service.get_workspace(created['workspace']['public_id'])
    bootstrap = service.supervisor_bootstrap(workspace)
    signature = bootstrap['control_signature']
    assert signature['algorithm'] == 'ed25519'
    assert signature['key_id'].startswith('cp-')
    assert len(base64.b64decode(signature['public_key'])) == 32
    payload = control_signing.bootstrap_signature_payload(bootstrap)
    assert verify_ed25519_signature(signature['public_key'], payload, signature['signature'])
    tampered = deepcopy(bootstrap)
    tampered['desired_state'] = 'deleted'
    assert not verify_ed25519_signature(
        signature['public_key'],
        control_signing.bootstrap_signature_payload(tampered),
        signature['signature'],
    )


def test_control_signing_key_is_private_persistent_and_rotates_by_path(tmp_path):
    key = control_signing.load_or_create_control_key(instance_path=tmp_path / 'instance')
    path = Path(tmp_path / 'instance' / 'control_signing_key.pem')
    assert Path(key['path']) == path
    assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0
    assert len(base64.b64decode(key['public_key'])) == 32
    again = control_signing.load_or_create_control_key(instance_path=tmp_path / 'instance')
    assert again['key_id'] == key['key_id']
    other = control_signing.load_or_create_control_key(instance_path=tmp_path / 'other')
    assert other['key_id'] != key['key_id']


def test_control_signing_key_file_rejects_symlink_and_invalid_length(tmp_path):
    real = tmp_path / 'real.pem'
    real.write_bytes(b'x' * 16)
    real.chmod(0o600)
    link = tmp_path / 'link.pem'
    link.symlink_to(real)
    with pytest.raises(control_signing.ControlSigningError):
        control_signing._ensure_private_file(link)
    short = tmp_path / 'short.pem'
    short.write_bytes(b'x' * 16)
    short.chmod(0o600)
    with pytest.raises(control_signing.ControlSigningError):
        control_signing._ensure_private_file(short)
