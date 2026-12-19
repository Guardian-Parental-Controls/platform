"""API tests for hardware BIOS baseline management."""

import json

import pytest

from src.models import AgentDevice, db
from src.common.settings import decrypt_setting, encrypt_setting


@pytest.fixture
def auth_client(client):
    with client.session_transaction() as sess:
        sess['logged_in'] = True
    return client


@pytest.fixture
def hardware_device(db_session):
    device = AgentDevice(
        system_id='sys-hardware-baseline',
        status='approved',
        secure_token='hardware-token',
        platform='linux',
        hardware_oem='dell',
        hardware_oem_model='Latitude 5420',
    )
    db_session.add(device)
    db_session.commit()
    return device


def test_hardware_baseline_status_requires_auth(client, hardware_device):
    response = client.get(f'/api/devices/{hardware_device.system_id}/hardware-baseline/status')
    assert response.status_code == 401


def test_hardware_baseline_status_defaults(auth_client, hardware_device):
    response = auth_client.get(f'/api/devices/{hardware_device.system_id}/hardware-baseline/status')
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['success'] is True
    assert payload['status']['hardware_oem'] == 'dell'
    assert payload['status']['supported'] is True


def test_apply_hardware_baseline_offline(auth_client, hardware_device, monkeypatch):
    monkeypatch.setattr(
        'src.device.hardware_baseline.AgentConnectionManager.is_online',
        lambda _system_id: False,
    )
    response = auth_client.post(f'/api/devices/{hardware_device.system_id}/hardware-baseline/apply', json={})
    assert response.status_code == 409


def test_apply_hardware_baseline_persists_receipt(auth_client, hardware_device, monkeypatch):
    receipt = {
        'platform': 'linux',
        'oem': 'dell',
        'overall': 'non_compliant',
        'settings': {
            'supervisor_password': {'applied': True},
            'usb_boot_disabled': {'applied': False},
            'secure_boot_enabled': {'applied': True},
        },
    }

    def fake_apply(self, username='', force_reset_password=False):
        return True, 'applied', {
            'receipt': receipt,
            'escrow_password': 'TestBiosPass123',
        }

    monkeypatch.setattr('src.device.hardware_baseline.AgentConnectionManager.is_online', lambda _system_id: True)
    monkeypatch.setattr('src.agent.helper.AgentClient.apply_hardware_baseline', fake_apply)

    response = auth_client.post(f'/api/devices/{hardware_device.system_id}/hardware-baseline/apply', json={})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['success'] is True

    refreshed = AgentDevice.query.get(hardware_device.system_id)
    assert refreshed.hardware_compliance_status == 'non_compliant'
    assert decrypt_setting(refreshed.bios_supervisor_password_escrow) == 'TestBiosPass123'


def test_reveal_escrowed_password(auth_client, hardware_device):
    hardware_device.bios_supervisor_password_escrow = encrypt_setting('RevealMeNow')
    db.session.commit()

    response = auth_client.post(f'/api/devices/{hardware_device.system_id}/hardware-baseline/reveal-password')
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['success'] is True
    assert payload['escrow_password'] == 'RevealMeNow'


def test_audit_hardware_baseline_persists_receipt(auth_client, hardware_device, monkeypatch):
    receipt = {
        'platform': 'linux',
        'oem': 'lenovo',
        'overall': 'compliant',
        'settings': {},
    }

    def fake_audit(self, username=''):
        return True, 'audited', {'receipt': receipt}

    monkeypatch.setattr('src.device.hardware_baseline.AgentConnectionManager.is_online', lambda _system_id: True)
    monkeypatch.setattr('src.agent.helper.AgentClient.audit_hardware_baseline', fake_audit)

    response = auth_client.post(f'/api/devices/{hardware_device.system_id}/hardware-baseline/audit', json={})
    assert response.status_code == 200
    refreshed = AgentDevice.query.get(hardware_device.system_id)
    assert refreshed.hardware_compliance_status == 'compliant'
    stored = json.loads(refreshed.hardware_compliance_json)
    assert stored['oem'] == 'lenovo'


@pytest.fixture
def bios_payloads(app, tmp_path, hardware_device, monkeypatch):
    hardware_device.platform = 'windows'
    db.session.commit()
    monkeypatch.setattr(app, 'static_folder', str(tmp_path))
    root = tmp_path / 'bios-payloads'
    (root / 'dell').mkdir(parents=True)
    (root / 'dell' / 'payload.zip').write_bytes(b'test payload')
    (root / 'manifest.json').write_text(json.dumps({'dell': {'archive': 'payload.zip'}}))
    return root


def test_agent_bios_payload_download(client, bios_payloads):
    import hashlib

    response = client.get('/api/agent/bios-payloads/dell', headers={'Authorization': 'Bearer hardware-token'})
    assert response.status_code == 200
    assert response.data == b'test payload'
    assert response.headers['X-Guardian-Payload-Sha256'] == hashlib.sha256(response.data).hexdigest()


@pytest.mark.parametrize('archive', ['../outside.zip', '/etc/passwd', '..', '.', 'dir/payload.zip', 'dir\\payload.zip', 42])
def test_agent_bios_payload_rejects_manifest_paths(client, bios_payloads, archive):
    (bios_payloads / 'manifest.json').write_text(json.dumps({'dell': {'archive': archive}}))
    response = client.get('/api/agent/bios-payloads/dell', headers={'Authorization': 'Bearer hardware-token'})
    assert response.status_code == 404


def test_agent_bios_payload_rejects_symlink_escape(client, bios_payloads, tmp_path):
    outside = tmp_path / 'outside.zip'
    outside.write_bytes(b'not a payload')
    (bios_payloads / 'dell' / 'escape.zip').symlink_to(outside)
    (bios_payloads / 'manifest.json').write_text(json.dumps({'dell': {'archive': 'escape.zip'}}))
    response = client.get('/api/agent/bios-payloads/dell', headers={'Authorization': 'Bearer hardware-token'})
    assert response.status_code == 404
    assert b'not a payload' not in response.data


def test_agent_bios_payload_requires_auth_and_supported_vendor(client, bios_payloads):
    assert client.get('/api/agent/bios-payloads/dell').status_code == 401
    response = client.get('/api/agent/bios-payloads/unknown', headers={'Authorization': 'Bearer hardware-token'})
    assert response.status_code == 400
