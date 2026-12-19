"""File browser API, permissions, transfer, and cleanup tests."""

from __future__ import annotations

import hashlib
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.agent.helper import AgentConnectionManager
from src.models import (
    AgentDevice,
    FileJob,
    Household,
    HouseholdParentMembership,
    ManagedUser,
    ManagedUserShare,
    ParentAccount,
    db,
)


@pytest.fixture
def file_env(app, db_session, tmp_path, monkeypatch):
    app.config.update({
        'FILE_TRANSFER_DIR': str(tmp_path / 'file-transfers'),
        'FILE_TRANSFER_MAX_BYTES': 2 * 1024 * 1024,
        'FILE_PREVIEW_MAX_BYTES': 512 * 1024,
        'FILE_TRANSFER_JOB_TTL_SECONDS': 600,
        'FILE_BROWSE_JOB_TTL_SECONDS': 120,
    })
    online = {'linux-1'}
    calls = []

    monkeypatch.setattr(AgentConnectionManager, 'is_online', classmethod(lambda cls, sid: sid in online))

    def fake_send(cls, system_id, action, username='', args=None, timeout=15, queue_if_offline=True):
        calls.append({
            'system_id': system_id,
            'action': action,
            'username': username,
            'args': args or {},
            'timeout': timeout,
            'queue_if_offline': queue_if_offline,
        })
        assert queue_if_offline is False
        if action == 'file_access_request':
            return True, 'File access settings opened', {'opened': True}
        return True, 'File job accepted', {'job_id': (args or {}).get('job_id')}

    monkeypatch.setattr(AgentConnectionManager, 'send_command_sync', classmethod(fake_send))
    return {'online': online, 'calls': calls}


def _login(client):
    with client.session_transaction() as sess:
        sess['logged_in'] = True


def _device(db_session, system_id='linux-1', platform='linux', status='approved', household_id=None):
    device = AgentDevice(
        system_id=system_id,
        status=status,
        platform=platform,
        household_id=household_id,
        system_hostname=f'{platform}-host',
    )
    db_session.add(device)
    db_session.commit()
    return device


def _auth(token):
    return {'Authorization': f'Bearer {token}'}


def _post_job(client, payload, system_id='linux-1'):
    return client.post(f'/api/devices/{system_id}/files/jobs', json=payload)


def _create_download(client, file_env, operation='download', path='/home/ada/report.txt'):
    response = _post_job(client, {'operation': operation, 'storage_id': 'root', 'path': path})
    assert response.status_code == 202, response.get_json()
    data = response.get_json()
    job_id = data['job']['id']
    token = file_env['calls'][-1]['args']['token']
    assert token not in response.get_data(as_text=True)
    return job_id, token, data['job']


def _put_chunk(client, job_id, token, offset, data):
    return client.put(
        f'/agent/files/jobs/{job_id}/content?offset={offset}',
        data=data,
        headers=_auth(token),
        content_type='application/octet-stream',
    )


def _finish_download(client, job_id, token, content, name='report.txt', mime='text/plain'):
    response = _put_chunk(client, job_id, token, 0, content)
    assert response.status_code == 200, response.get_json()
    return client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={
            'success': True,
            'result': {
                'name': name,
                'size': len(content),
                'mime': mime,
                'sha256': hashlib.sha256(content).hexdigest(),
            },
        },
        headers=_auth(token),
    )


def test_capabilities_and_platform_support(client, file_env, db_session):
    _login(client)
    _device(db_session)
    response = client.get('/api/devices/linux-1/files/capabilities')
    assert response.status_code == 200
    capabilities = response.get_json()['capabilities']
    assert capabilities['supported'] is True
    assert capabilities['agent_online'] is True
    assert capabilities['permissions'] == {'browse': True, 'download': True, 'upload': True}

    _device(db_session, system_id='xbox-1', platform='xbox')
    response = client.get('/api/devices/xbox-1/files/capabilities')
    assert response.get_json()['capabilities']['supported'] is False
    response = _post_job(client, {'operation': 'roots'}, system_id='xbox-1')
    assert response.status_code == 400
    assert response.get_json()['code'] == 'unsupported_platform'


def test_root_browse_and_search_allow_empty_path(client, file_env, db_session):
    _login(client)
    _device(db_session)
    for payload in (
        {'operation': 'browse', 'storage_id': 'root', 'path': ''},
        {'operation': 'search', 'storage_id': 'root', 'path': '', 'query': 'notes'},
    ):
        response = _post_job(client, payload)
        assert response.status_code == 202, response.get_json()


def test_requires_login(client, file_env, db_session):
    _device(db_session)
    assert client.get('/api/devices/linux-1/files/capabilities').status_code == 401
    assert _post_job(client, {'operation': 'roots'}).status_code == 401


def test_android_file_access_settings_request(client, file_env, db_session):
    _login(client)
    _device(db_session, system_id='android-1', platform='android')
    file_env['online'].add('android-1')
    response = client.post('/api/devices/android-1/files/access/request', json={})
    assert response.status_code == 200
    assert response.get_json() == {'success': True, 'opened': True}
    assert file_env['calls'][-1]['action'] == 'file_access_request'
    assert file_env['calls'][-1]['queue_if_offline'] is False

    _device(db_session, system_id='linux-1', platform='linux')
    response = client.post('/api/devices/linux-1/files/access/request', json={})
    assert response.status_code == 400
    assert response.get_json()['code'] == 'unsupported_platform'


def test_offline_device_rejects_live_file_job(client, file_env, db_session):
    _login(client)
    _device(db_session, system_id='linux-offline')
    file_env['online'].clear()
    response = _post_job(client, {'operation': 'roots'}, system_id='linux-offline')
    assert response.status_code == 409
    assert response.get_json()['code'] == 'device_offline'
    assert file_env['calls'] == []


def test_old_or_broken_agent_surfaces_failure(client, file_env, db_session, monkeypatch):
    _login(client)
    _device(db_session)
    monkeypatch.setattr(
        AgentConnectionManager,
        'send_command_sync',
        classmethod(lambda cls, *a, **k: (False, "Unsupported action 'file_job_start'", None)),
    )
    response = _post_job(client, {'operation': 'roots'})
    assert response.status_code == 202
    job = response.get_json()['job']
    assert job['status'] == 'failed'
    assert job['error']['code'] == 'agent_unsupported'
    assert FileJob.query.filter_by(id=job['id']).one().token_hash is None


def test_household_file_permissions_are_explicit(client, file_env, db_session):
    household = Household(name='Home', enrollment_token='hh-token-1')
    other_household = Household(name='Other', enrollment_token='hh-token-2')
    db_session.add_all([household, other_household])
    db_session.flush()
    owner = ParentAccount(email='owner@example.com', name='Owner')
    member = ParentAccount(email='member@example.com', name='Member')
    limited = ParentAccount(email='limited@example.com', name='Limited')
    outsider = ParentAccount(email='outsider@example.com', name='Outsider')
    db_session.add_all([owner, member, limited, outsider])
    db_session.flush()
    db_session.add_all([
        HouseholdParentMembership(household_id=household.id, parent_account_id=owner.id, permissions_json={'is_owner': True}),
        HouseholdParentMembership(household_id=household.id, parent_account_id=member.id, permissions_json={}),
        HouseholdParentMembership(
            household_id=household.id,
            parent_account_id=limited.id,
            permissions_json={'can_browse_files': True, 'can_download_files': True, 'can_upload_files': False},
        ),
        HouseholdParentMembership(household_id=other_household.id, parent_account_id=outsider.id, permissions_json={'is_owner': True}),
    ])
    _device(db_session, household_id=household.id)
    child = ManagedUser(username='child', system_ip='127.0.0.1', household_id=household.id)
    db_session.add(child)
    db_session.flush()
    # Sharing access to a child in the household must not grant device file access.
    db_session.add(ManagedUserShare(
        parent_account_id=outsider.id,
        managed_user_id=child.id,
        permissions_json={'can_view_screentime': True, 'can_manage_policies': True},
    ))
    db_session.commit()

    def set_parent(parent):
        with client.session_transaction() as sess:
            sess['logged_in'] = True
            sess['parent_account_id'] = parent.id

    set_parent(owner)
    caps = client.get('/api/devices/linux-1/files/capabilities').get_json()['capabilities']
    assert caps['permissions'] == {'browse': True, 'download': True, 'upload': True}

    set_parent(member)
    caps = client.get('/api/devices/linux-1/files/capabilities').get_json()['capabilities']
    assert caps['permissions'] == {'browse': False, 'download': False, 'upload': False}
    assert _post_job(client, {'operation': 'roots'}).status_code == 403

    set_parent(limited)
    caps = client.get('/api/devices/linux-1/files/capabilities').get_json()['capabilities']
    assert caps['permissions'] == {'browse': True, 'download': True, 'upload': False}
    assert _post_job(client, {'operation': 'roots'}).status_code == 202
    upload = client.post(
        '/api/devices/linux-1/files/uploads',
        data={'storage_id': 'root', 'path': '/home', 'name': 'note.txt', 'file': (io.BytesIO(b'hello'), 'note.txt')},
        content_type='multipart/form-data',
    )
    assert upload.status_code == 403
    assert upload.get_json()['code'] == 'permission_denied'

    set_parent(outsider)
    assert client.get('/api/devices/linux-1/files/capabilities').status_code == 403


def test_download_job_complete_flow_and_content_headers(client, file_env, db_session):
    _login(client)
    _device(db_session)
    job_id, token, job = _create_download(client, file_env)
    assert job['status'] == 'running'
    assert file_env['calls'][-1]['action'] == 'file_job_start'
    assert file_env['calls'][-1]['queue_if_offline'] is False
    assert file_env['calls'][-1]['args']['operation'] == 'download'

    content = b'hello from the device\n'
    put = _put_chunk(client, job_id, token, 0, content[:7])
    assert put.status_code == 200
    assert put.get_json()['offset'] == 7
    mismatch = _put_chunk(client, job_id, token, 0, content[7:])
    assert mismatch.status_code == 409
    assert mismatch.get_json()['offset'] == 7
    put = _put_chunk(client, job_id, token, 7, content[7:])
    assert put.status_code == 200
    progress = client.post(
        f'/agent/files/jobs/{job_id}/progress',
        json={'current': len(content), 'total': len(content)},
        headers=_auth(token),
    )
    assert progress.status_code == 200
    result = client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={
            'success': True,
            'result': {
                'name': '../../report.txt',
                'size': len(content),
                'mime': 'text/plain',
                'sha256': hashlib.sha256(content).hexdigest(),
                'extra': 'ignored',
            },
        },
        headers=_auth(token),
    )
    assert result.status_code == 200, result.get_json()

    fetched = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']
    assert fetched['status'] == 'completed'
    assert fetched['result']['name'] == '.._.._report.txt'
    assert fetched['result']['sha256'] == hashlib.sha256(content).hexdigest()
    assert fetched['content_url'].endswith(f'/files/jobs/{job_id}/content')

    # Transfer token is revoked once the job reaches a terminal state.
    assert client.get(f'/agent/files/jobs/{job_id}', headers=_auth(token)).status_code == 401

    download = client.get(fetched['content_url'])
    assert download.status_code == 200
    assert download.data == content
    assert download.headers['Content-Type'].startswith('application/octet-stream')
    assert download.headers['Content-Disposition'].startswith('attachment;')
    assert 'report.txt' in download.headers['Content-Disposition']
    assert download.headers['Cache-Control'].startswith('no-store')
    assert download.headers['X-Content-Type-Options'] == 'nosniff'


def test_preview_classification_and_inline_safety(client, file_env, db_session):
    _login(client)
    _device(db_session)
    job_id, token, _job = _create_download(client, file_env, operation='preview', path='/home/ada/notes.txt')
    content = b'<script>alert(1)</script>\n' + (b'a' * (300 * 1024))
    response = _finish_download(client, job_id, token, content, name='notes.txt', mime='text/html')
    assert response.status_code == 200
    result = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']['result']
    assert result['preview_kind'] == 'text'
    assert result['preview_mime'] == 'text/plain'

    inline = client.get(f'/api/devices/linux-1/files/jobs/{job_id}/content')
    assert inline.status_code == 200
    assert inline.headers['Content-Type'].startswith('text/plain')
    assert inline.headers['X-Preview-Truncated'] == '1'
    assert len(inline.data) == 262144
    assert inline.headers['Content-Security-Policy'].startswith("default-src 'none'")

    attachment = client.get(f'/api/devices/linux-1/files/jobs/{job_id}/content?download=1')
    assert attachment.headers['Content-Type'].startswith('application/octet-stream')
    assert attachment.headers['Content-Disposition'].startswith('attachment;')
    assert len(attachment.data) == len(content)


def test_preview_rejects_oversize_and_integrity_mismatch(client, file_env, db_session):
    _login(client)
    _device(db_session)
    job_id, token, _ = _create_download(client, file_env, operation='preview', path='/home/ada/big.png')
    too_big = b'x' * (512 * 1024 + 1)
    response = _put_chunk(client, job_id, token, 0, too_big)
    assert response.status_code == 413
    failed = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']
    assert failed['status'] == 'failed'
    assert failed['error']['code'] == 'preview_too_large'
    assert client.get(f'/agent/files/jobs/{job_id}', headers=_auth(token)).status_code == 401

    job_id, token, _ = _create_download(client, file_env, operation='download', path='/home/ada/bad.bin')
    assert _put_chunk(client, job_id, token, 0, b'actual').status_code == 200
    bad_result = client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={
            'success': True,
            'result': {'name': 'bad.bin', 'size': 6, 'mime': 'application/octet-stream', 'sha256': '0' * 64},
        },
        headers=_auth(token),
    )
    assert bad_result.status_code == 422
    assert bad_result.get_json()['code'] == 'integrity_mismatch'
    failed = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']
    assert failed['status'] == 'failed'
    assert failed['retryable'] is True


def test_failed_download_retry_resumes_from_partial_offset(client, file_env, db_session, tmp_path):
    _login(client)
    _device(db_session)
    job_id, token, _ = _create_download(client, file_env)
    content = b'0123456789'
    assert _put_chunk(client, job_id, token, 0, content[:4]).status_code == 200
    failed = client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={'success': False, 'error_code': 'network_lost', 'error_message': 'Connection dropped'},
        headers=_auth(token),
    )
    assert failed.status_code == 200
    job = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']
    assert job['status'] == 'failed'
    assert job['retryable'] is True
    assert job['progress']['current'] == 4

    retry = client.post(f'/api/devices/linux-1/files/jobs/{job_id}/retry')
    assert retry.status_code == 202
    retried = retry.get_json()['job']
    assert retried['status'] == 'running'
    call = file_env['calls'][-1]
    assert call['args']['job_id'] == job_id
    assert call['args']['resume_offset'] == 4
    new_token = call['args']['token']
    assert new_token != token

    # Old token cannot be reused after retry.
    assert client.get(f'/agent/files/jobs/{job_id}', headers=_auth(old_token := token)).status_code == 401
    assert _put_chunk(client, job_id, new_token, 0, b'xxxx').status_code == 409
    assert _put_chunk(client, job_id, new_token, 4, content[4:]).status_code == 200
    done = client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={
            'success': True,
            'result': {
                'name': 'report.txt',
                'size': len(content),
                'mime': 'text/plain',
                'sha256': hashlib.sha256(content).hexdigest(),
            },
        },
        headers=_auth(new_token),
    )
    assert done.status_code == 200
    assert client.get(f'/api/devices/linux-1/files/jobs/{job_id}/content').data == content


def test_upload_flow_chunks_verification_and_source_cleanup(client, file_env, db_session):
    _login(client)
    _device(db_session)
    content = b'upload-content-' * 100
    response = client.post(
        '/api/devices/linux-1/files/uploads',
        data={
            'storage_id': 'root',
            'path': '/home/ada/Docs',
            'name': 'report.txt',
            'conflict_policy': 'rename',
            'file': (io.BytesIO(content), 'report.txt'),
        },
        content_type='multipart/form-data',
    )
    assert response.status_code == 202, response.get_json()
    job = response.get_json()['job']
    job_id = job['id']
    assert job['operation'] == 'upload'
    call = file_env['calls'][-1]
    assert call['args']['operation'] == 'upload'
    assert call['args']['spec']['conflict_policy'] == 'rename'
    assert call['args']['spec']['sha256'] == hashlib.sha256(content).hexdigest()
    token = call['args']['token']

    source_path = tmp_path_path = None
    source_path = Path(file_env['calls'][-1]['args']['spec']['name'])
    # The upload source is staged outside the database and served in chunks.
    first = client.get(f'/agent/files/jobs/{job_id}/content?offset=0&limit=100', headers=_auth(token))
    assert first.status_code == 200
    assert first.headers['X-File-Size'] == str(len(content))
    assert first.data == content[:100]
    second = client.get(f'/agent/files/jobs/{job_id}/content?offset=100&limit=1000', headers=_auth(token))
    assert second.data == content[100:1100]
    third = client.get(f'/agent/files/jobs/{job_id}/content?offset=1100&limit=1000', headers=_auth(token))
    assert third.data == content[1100:]
    beyond = client.get(f'/agent/files/jobs/{job_id}/content?offset={len(content) + 1}', headers=_auth(token))
    assert beyond.status_code == 416
    assert beyond.headers['X-File-Size'] == str(len(content))

    progress = client.post(
        f'/agent/files/jobs/{job_id}/progress',
        json={'current': len(content), 'total': len(content)},
        headers=_auth(token),
    )
    assert progress.status_code == 200
    result = client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={
            'success': True,
            'result': {
                'name': 'report (1).txt',
                'size': len(content),
                'sha256': hashlib.sha256(content).hexdigest(),
                'replaced': False,
            },
        },
        headers=_auth(token),
    )
    assert result.status_code == 200, result.get_json()
    done = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']
    assert done['status'] == 'completed'
    assert done['result']['name'] == 'report (1).txt'
    # Staged upload bytes are removed once the device verified the file.
    from src.device.files import job_file_path, UPLOAD_SOURCE_SUFFIX
    assert not job_file_path(job_id, UPLOAD_SOURCE_SUFFIX).exists()


def test_upload_limit_and_bad_multipart_name(client, file_env, db_session):
    _login(client)
    _device(db_session)
    too_big = b'x' * (2 * 1024 * 1024 + 1)
    response = client.post(
        '/api/devices/linux-1/files/uploads',
        data={'storage_id': 'root', 'path': '/home', 'name': 'big.bin', 'file': (io.BytesIO(too_big), 'big.bin')},
        content_type='multipart/form-data',
        headers={'Content-Length': str(len(too_big) + 1024)},
    )
    assert response.status_code == 413
    assert response.get_json()['code'] == 'file_too_large'
    assert file_env['calls'] == []

    traversal = client.post(
        '/api/devices/linux-1/files/uploads',
        data={'storage_id': 'root', 'path': '/home', 'name': '../evil.sh', 'file': (io.BytesIO(b'x'), 'evil.sh')},
        content_type='multipart/form-data',
    )
    assert traversal.status_code == 400


def test_cancel_job_clears_token_and_temp_files(client, file_env, db_session):
    _login(client)
    _device(db_session)
    job_id, token, _ = _create_download(client, file_env)
    assert _put_chunk(client, job_id, token, 0, b'partial').status_code == 200
    cancel = client.post(f'/api/devices/linux-1/files/jobs/{job_id}/cancel')
    assert cancel.status_code == 200
    job = cancel.get_json()['job']
    assert job['status'] == 'canceled'
    assert job['error']['code'] == 'canceled'
    assert job['retryable'] is True
    assert client.get(f'/agent/files/jobs/{job_id}', headers=_auth(token)).status_code == 401
    assert _put_chunk(client, job_id, token, 0, b'more').status_code == 401
    from src.device.files import job_file_path, TRANSFER_FILE_SUFFIX
    assert not job_file_path(job_id, TRANSFER_FILE_SUFFIX).exists()


def test_browse_and_search_results_are_normalized(client, file_env, db_session):
    _login(client)
    _device(db_session)
    response = _post_job(client, {
        'operation': 'browse',
        'storage_id': 'root',
        'path': '/home/ada',
        'show_hidden': True,
        'sort': 'name',
        'order': 'asc',
        'offset': 0,
        'limit': 50,
    })
    assert response.status_code == 202
    job_id = response.get_json()['job']['id']
    token = file_env['calls'][-1]['args']['token']
    result = client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={
            'success': True,
            'result': {
                'storage_id': 'root',
                'path': '/home/ada',
                'breadcrumbs': [{'name': 'Home', 'path': '/home'}, {'name': 'Ada', 'path': '/home/ada'}],
                'entries': [
                    {'name': 'photo.png', 'path': '/home/ada/photo.png', 'kind': 'file', 'size': 100, 'mime': 'image/png', 'writable': True},
                    {'name': 'notes.txt', 'path': '/home/ada/notes.txt', 'kind': 'file', 'size': 200, 'mime': 'text/plain'},
                    {'name': 'Docs', 'path': '/home/ada/Docs', 'kind': 'directory'},
                    {'name': '', 'path': '/bad', 'kind': 'file'},
                ],
                'total': 3,
                'next_offset': 3,
                'unexpected': 'ignored',
            },
        },
        headers=_auth(token),
    )
    assert result.status_code == 200
    stored = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']['result']
    assert 'unexpected' not in stored
    assert [entry['name'] for entry in stored['entries']] == ['photo.png', 'notes.txt', 'Docs']
    assert stored['entries'][0]['preview_kind'] == 'image'
    assert stored['entries'][0]['preview_mime'] == 'image/png'
    assert stored['entries'][1]['preview_kind'] == 'text'
    assert stored['entries'][2]['kind'] == 'directory'
    assert stored['breadcrumbs'][1]['path'] == '/home/ada'
    assert stored['next_offset'] == 3

    response = _post_job(client, {
        'operation': 'search', 'storage_id': 'root', 'path': '/home/ada', 'query': 'note', 'limit': 10,
    })
    assert response.status_code == 202
    job_id = response.get_json()['job']['id']
    token = file_env['calls'][-1]['args']['token']
    response = client.post(
        f'/agent/files/jobs/{job_id}/result',
        json={'success': True, 'result': {'query': 'note', 'entries': [], 'scanned': 42, 'truncated': True}},
        headers=_auth(token),
    )
    assert response.status_code == 200
    stored = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']['result']
    assert stored == {'query': 'note', 'entries': [], 'scanned': 42, 'truncated': True}


def test_job_cross_device_and_token_isolation(client, file_env, db_session):
    _login(client)
    _device(db_session)
    _device(db_session, system_id='linux-2')
    job_id, token, _ = _create_download(client, file_env)
    assert client.get(f'/api/devices/linux-2/files/jobs/{job_id}').status_code == 404
    assert client.post(f'/api/devices/linux-2/files/jobs/{job_id}/cancel').status_code == 404
    assert client.get(f'/agent/files/jobs/{job_id}').status_code == 401
    assert client.get(f'/agent/files/jobs/{job_id}', headers=_auth('not-the-token')).status_code == 401
    assert client.get(f'/agent/files/jobs/{"0" * 32}', headers=_auth(token)).status_code == 401
    # A token cannot be used on another job id or wrong operation.
    assert client.get(f'/agent/files/jobs/{job_id}/content', headers=_auth(token)).status_code == 400


def test_expired_job_cleanup_removes_temp_content(client, file_env, db_session):
    _login(client)
    _device(db_session)
    job_id, token, _ = _create_download(client, file_env)
    assert _put_chunk(client, job_id, token, 0, b'data').status_code == 200
    job = db_session.get(FileJob, job_id)
    job.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db_session.commit()
    # Agent token is no longer accepted after expiry.
    assert client.get(f'/agent/files/jobs/{job_id}', headers=_auth(token)).status_code == 401
    from src.device.files import job_file_path, TRANSFER_FILE_SUFFIX
    assert not job_file_path(job_id, TRANSFER_FILE_SUFFIX).exists()
    fetched = client.get(f'/api/devices/linux-1/files/jobs/{job_id}').get_json()['job']
    assert fetched['status'] == 'expired'
    assert fetched['content_url'] is None


def test_invalid_requests_have_stable_codes(client, file_env, db_session):
    _login(client)
    _device(db_session)
    cases = [
        ({'operation': 'nope'}, 'invalid_request'),
        ({'operation': 'browse'}, 'invalid_request'),
        ({'operation': 'browse', 'storage_id': 'root', 'path': '/', 'limit': 1000}, 'invalid_request'),
        ({'operation': 'browse', 'storage_id': 'root', 'path': '/', 'sort': 'bogus'}, 'invalid_request'),
        ({'operation': 'search', 'storage_id': 'root', 'path': '/', 'query': ''}, 'invalid_request'),
        ({'operation': 'download', 'storage_id': 'root', 'path': ''}, 'invalid_request'),
        ({'operation': 'roots', 'bad': object()}, 'invalid_request'),
    ]
    for payload, code in cases:
        if 'bad' in payload:
            continue
        response = _post_job(client, payload)
        assert response.status_code == 400, (payload, response.get_json())
        assert response.get_json()['code'] == code
    bad_json = client.post('/api/devices/linux-1/files/jobs', data='not-json', content_type='application/json')
    assert bad_json.status_code == 400
    assert bad_json.get_json()['code'] == 'invalid_request'
