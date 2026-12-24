from __future__ import annotations

import io
import json
import urllib.error
import urllib.request

import pytest

from guardian_windows_supervisor.api import WorkspaceApiClient, _NoRedirect
from guardian_windows_supervisor.errors import ApiError
from support import VALID_TOKEN, WS_ID


class FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body.encode('utf-8') if isinstance(body, str) else body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class FakeOpener:
    def __init__(self, status=200, body=None, error=None):
        self.status = status
        self.body = body if body is not None else {'success': True}
        self.error = error
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        if self.error is not None:
            raise self.error
        body = self.body if isinstance(self.body, str) else json.dumps(self.body)
        return FakeResponse(self.status, body)


def make_client(opener):
    return WorkspaceApiClient(
        'https://guardian.example/', WS_ID, VALID_TOKEN, timeout=7, opener=opener,
    )


def test_api_client_sends_bearer_and_scoped_paths():
    opener = FakeOpener(body={'success': True, 'state': {'desired_state': 'running'}})
    client = make_client(opener)
    assert client.get_state() == {'desired_state': 'running'}
    request, timeout = opener.requests[-1]
    assert request.full_url == f'https://guardian.example/api/workspaces/supervisor/{WS_ID}/state'
    assert request.get_method() == 'GET'
    assert request.get_header('Authorization') == f'Bearer {VALID_TOKEN}'
    assert timeout == 7

    opener.body = {'success': True, 'key': {'key_id': 'sup-x', 'public_key': 'abc'}}
    assert client.register_signing_key('sup-x', 'abc')['key_id'] == 'sup-x'
    request = opener.requests[-1][0]
    assert request.get_method() == 'POST'
    assert request.full_url.endswith('/signing-key')
    assert json.loads(request.data.decode('utf-8')) == {'key_id': 'sup-x', 'public_key': 'abc'}
    assert request.get_header('Content-type') == 'application/json'

    opener.body = {'success': True, 'workspace': {'public_id': WS_ID}}
    result = client.report_state(
        state='running', state_detail='started', desired_revision=3,
        supervisor_id='sup-host', resources={'runtime': 'windows-wsl2'},
    )
    assert result['public_id'] == WS_ID
    request = opener.requests[-1][0]
    payload = json.loads(request.data.decode('utf-8'))
    assert payload == {
        'state': 'running', 'state_detail': 'started', 'desired_revision': 3,
        'supervisor_id': 'sup-host', 'resources': {'runtime': 'windows-wsl2'},
    }

    opener.body = {'success': True, 'batch': {'batch_id': 'sup-1'}}
    assert client.submit_audit_batch({'batch_id': 'sup-1'})['batch']['batch_id'] == 'sup-1'
    assert opener.requests[-1][0].full_url.endswith('/audit-batches')

    opener.body = {'success': True, 'events': [], 'append_only': True}
    client.get_audit(limit=5, event_type='lifecycle')
    request = opener.requests[-1][0]
    assert request.full_url.endswith('/audit?limit=5&event_type=lifecycle')


def test_api_client_maps_http_and_offline_errors():
    error_body = json.dumps({'success': False, 'message': 'nope', 'code': 'bad_state', 'details': {'x': 1}}).encode()
    http_error = urllib.error.HTTPError(
        'https://guardian.example/x', 409, 'Conflict', {}, io.BytesIO(error_body),
    )
    client = make_client(FakeOpener(error=http_error))
    with pytest.raises(ApiError) as excinfo:
        client.get_state()
    error = excinfo.value
    assert error.status == 409
    assert error.code == 'bad_state'
    assert error.details == {'x': 1}
    assert str(error) == 'nope'
    assert error.transient is False
    assert error.offline is False

    for status, transient in ((429, True), (500, True), (502, True), (400, False)):
        err = urllib.error.HTTPError(
            'https://guardian.example/x', status, 'err', {},
            io.BytesIO(json.dumps({'message': 'error'}).encode()),
        )
        client = make_client(FakeOpener(error=err))
        with pytest.raises(ApiError) as caught:
            client.get_state()
        assert caught.value.status == status
        assert caught.value.transient is transient

    client = make_client(FakeOpener(error=urllib.error.URLError('offline')))
    with pytest.raises(ApiError) as offline:
        client.get_state()
    assert offline.value.status is None
    assert offline.value.transient is True
    assert offline.value.offline is True

    client = make_client(FakeOpener(error=TimeoutError()))
    with pytest.raises(ApiError) as timed_out:
        client.get_state()
    assert timed_out.value.transient is True

    client = make_client(FakeOpener(body='not json'))
    with pytest.raises(ApiError) as non_json:
        client.get_state()
    assert 'non-JSON' in str(non_json.value)

    client = make_client(FakeOpener(body={'success': False, 'message': 'rejected', 'code': 'x'}))
    with pytest.raises(ApiError):
        client.get_state()


def test_api_client_uses_no_proxy_and_no_redirects():
    client = WorkspaceApiClient('https://guardian.example', WS_ID, VALID_TOKEN)
    handlers = client._opener.handlers
    assert not any(getattr(handler, 'proxies', {}) for handler in handlers)
    assert any(isinstance(handler, _NoRedirect) for handler in handlers)
    assert _NoRedirect().redirect_request(None, None, 302, 'Found', {}, 'https://evil.example') is None
