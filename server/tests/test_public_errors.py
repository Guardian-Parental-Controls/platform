"""API responses must not expose arbitrary internal exception messages."""

import pytest

from src.common.errors import ValidationError, public_error_message
from src.models import AgentDevice


def test_only_deliberate_validation_errors_are_public():
    assert public_error_message(ValidationError('enabled must be a boolean'), 'Invalid input') == 'enabled must be a boolean'
    assert public_error_message(ValueError('/private/path credential=secret'), 'Invalid input') == 'Invalid input'


@pytest.mark.parametrize('method,path,target,payload', [
    ('get', 'android-device-policy', 'android_device_policy.get_or_create_policy', None),
    ('put', 'android-device-policy', 'android_device_policy.upsert_policy', {}),
    ('get', 'screenshot-settings', 'screenshots.get_or_create_settings', None),
    ('put', 'screenshot-settings', 'screenshots.upsert_settings', {}),
])
def test_policy_api_hides_unexpected_value_errors(client, db_session, monkeypatch, method, path, target, payload):
    device = AgentDevice(system_id='errors-device', status='approved', platform='linux')
    db_session.add(device)
    db_session.commit()
    with client.session_transaction() as sess:
        sess['logged_in'] = True

    def fail(*args, **kwargs):
        raise ValueError('/private/path credential=secret')

    monkeypatch.setattr(f'src.blueprints.api.{target}', fail)
    response = getattr(client, method)(f'/api/devices/errors-device/{path}', json=payload)
    assert response.status_code == 400
    assert b'/private/path' not in response.data
    assert b'credential=secret' not in response.data


def test_restart_tasks_ignores_external_referrer(client, monkeypatch):
    import app

    with client.session_transaction() as sess:
        sess['logged_in'] = True
    monkeypatch.setattr(app.task_manager, 'restart', lambda: None)
    response = client.post('/restart-tasks', headers={'Referer': 'https://untrusted.example/'})
    assert response.status_code == 302
    assert response.headers['Location'].startswith('/')
    assert 'untrusted.example' not in response.headers['Location']
