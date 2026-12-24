import io
import json
import urllib.error

import pytest

from guardian_supervisor.api import WorkspaceApiClient
from guardian_supervisor.errors import ApiError

WS_ID = 'ws_abcdefghijklmnop'


class FakeResponse:
    def __init__(self, status, payload):
        self.status = status
        self._body = json.dumps(payload).encode('utf-8')

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class FakeOpener:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def make_client(opener, **kwargs):
    return WorkspaceApiClient(
        kwargs.pop('server_url', 'http://127.0.0.1:5000'), WS_ID, 'gws_sup_token',
        opener=opener, **kwargs,
    )


def test_api_client_sends_bearer_token_and_json_payload():
    opener = FakeOpener(FakeResponse(200, {'success': True, 'workspace': {'state': 'running'}}))
    client = make_client(opener, server_url='https://guardian.example/', timeout=7)
    result = client.report_state(state='running', state_detail='Ready', desired_revision=2, resources={'disk_used_bytes': 1})
    assert result == {'state': 'running'}
    request, timeout = opener.calls[0]
    assert timeout == 7
    assert request.full_url == f'https://guardian.example/api/workspaces/supervisor/{WS_ID}/state'
    assert request.method == 'POST'
    assert request.get_header('Authorization') == 'Bearer gws_sup_token'
    assert request.get_header('Content-type') == 'application/json'
    body = json.loads(request.data.decode('utf-8'))
    assert body['state'] == 'running'
    assert body['desired_revision'] == 2
    assert body['resources'] == {'disk_used_bytes': 1}


def test_api_client_maps_http_errors_to_structured_errors():
    body = io.BytesIO(json.dumps({'success': False, 'code': 'policy_version_conflict', 'message': 'Stale'}).encode())
    error = urllib.error.HTTPError(
        'http://127.0.0.1:5000/x', 409, 'Conflict', {}, body,
    )
    client = make_client(FakeOpener(error))
    with pytest.raises(ApiError) as captured:
        client.get_state()
    assert captured.value.status == 409
    assert captured.value.code == 'policy_version_conflict'
    assert str(captured.value) == 'Stale'
    assert captured.value.transient is False


def test_api_client_marks_network_failures_transient():
    client = make_client(FakeOpener(urllib.error.URLError('offline')))
    with pytest.raises(ApiError) as captured:
        client.get_state()
    assert captured.value.transient is True


def test_register_signing_key_unwraps_key_result():
    opener = FakeOpener(FakeResponse(200, {
        'success': True,
        'key': {'key_id': 'sup-1', 'public_key': 'abc', 'registered': True},
    }))
    client = make_client(opener)
    assert client.register_signing_key('sup-1', 'abc') == {
        'key_id': 'sup-1', 'public_key': 'abc', 'registered': True,
    }


def test_default_opener_disables_proxies_and_redirects():
    import urllib.request

    client = WorkspaceApiClient('http://127.0.0.1:5000', WS_ID, 'gws_sup_token')
    handlers = client._opener.handlers
    proxy = [handler for handler in handlers if isinstance(handler, urllib.request.ProxyHandler)]
    assert all(handler.proxies == {} for handler in proxy)
    redirect = [handler for handler in handlers if type(handler).__name__ == '_NoRedirect']
    assert redirect and redirect[0].redirect_request(None, None, 302, 'Found', {}, 'http://evil.example') is None

def test_api_client_review_package_and_grant_helpers():
    class SequenceOpener:
        def __init__(self):
            self.calls = []

        def open(self, request, timeout):
            self.calls.append((request.method, request.full_url, request.get_header('Authorization')))
            url = request.full_url
            if url.endswith('/network-grants'):
                payload = {'success': True, 'grants': [{'id': 1, 'status': 'active'}]}
            elif url.endswith('/reviews?status=needs_parent_review'):
                payload = {'success': True, 'reviews': [{'id': 2}]}
            elif url.endswith('/reviews/req%2F1'):
                payload = {'success': True, 'review': {'id': 3}}
            elif url.endswith('/reviews'):
                payload = {'success': True, 'duplicate': False, 'review': {'id': 4}}
            elif url.endswith('/reviews/4/annotations'):
                payload = {'success': True, 'annotation': {'id': 5}, 'review': {'id': 4}}
            elif url.endswith('/package-reports'):
                payload = {'success': True, 'duplicate': False, 'decision': {'verdict': 'allowed'}}
            elif url.endswith('/audit?limit=5&event_type=package'):
                payload = {'success': True, 'events': [], 'append_only': True}
            else:
                raise AssertionError(url)
            return FakeResponse(200, payload)

    opener = SequenceOpener()
    client = make_client(opener)
    assert client.get_network_grants() == [{'id': 1, 'status': 'active'}]
    assert client.list_reviews(status='needs_parent_review') == [{'id': 2}]
    assert client.get_review('req/1') == {'id': 3}
    assert client.submit_review_request({'request_id': 'r1'})['review'] == {'id': 4}
    assert client.add_review_annotation(4, 'Note')['annotation'] == {'id': 5}
    assert client.submit_package_report({'request_id': 'p1'})['decision'] == {'verdict': 'allowed'}
    assert client.get_audit(limit=5, event_type='package')['append_only'] is True
    assert all(call[2] == 'Bearer gws_sup_token' for call in opener.calls)
    assert any(call[1].endswith('/reviews/req%2F1') for call in opener.calls)


def test_api_client_report_snapshot_posts_payload():
    response_payload = {
        'success': True,
        'snapshot': {'file': '20260101T000000000000Z-abc123.tar.gz', 'sha256': 'a' * 64},
        'duplicate': False,
    }
    opener = FakeOpener(FakeResponse(200, response_payload))
    client = make_client(opener)
    payload = {
        'reason': 'scheduled',
        'snapshot': {
            'file': '20260101T000000000000Z-abc123.tar.gz',
            'sha256': 'a' * 64,
            'bytes': 10,
            'source_bytes': 20,
            'files': 1,
            'created_at': '2026-01-01T00:00:00Z',
        },
    }
    result = client.report_snapshot(payload)
    assert result == response_payload
    request, timeout = opener.calls[0]
    assert request.full_url == (
        f'http://127.0.0.1:5000/api/workspaces/supervisor/{WS_ID}/snapshots'
    )
    assert request.method == 'POST'
    assert request.get_header('Authorization') == 'Bearer gws_sup_token'
    assert request.get_header('Content-type') == 'application/json'
    assert json.loads(request.data.decode('utf-8')) == payload
    assert timeout == 15


def test_api_client_complete_backup_action_posts_and_quotes_request_id():
    response_payload = {
        'success': True,
        'action': {'id': 4, 'request_id': 'bak_req/1', 'kind': 'backup', 'status': 'complete'},
    }
    opener = FakeOpener(FakeResponse(200, response_payload))
    client = make_client(opener)
    payload = {
        'status': 'applied',
        'detail': 'Backup snapshot created.',
        'snapshot': {
            'file': 'snap.tar.gz',
            'sha256': 'b' * 64,
            'bytes': 10,
            'source_bytes': 20,
            'files': 1,
            'created_at': '2026-01-01T00:00:00Z',
        },
    }
    result = client.complete_backup_action('bak_req/1', payload)
    assert result == response_payload
    request, _timeout = opener.calls[0]
    assert request.full_url == (
        f'http://127.0.0.1:5000/api/workspaces/supervisor/{WS_ID}'
        '/backup-actions/bak_req%2F1/complete'
    )
    assert request.method == 'POST'
    assert request.get_header('Authorization') == 'Bearer gws_sup_token'
    assert request.get_header('Content-type') == 'application/json'
    assert json.loads(request.data.decode('utf-8')) == payload


def test_api_client_backup_action_conflict_is_non_transient_error():
    body = io.BytesIO(json.dumps({
        'success': False, 'code': 'backup_action_not_pending',
        'message': 'Backup action is not pending.',
    }).encode())
    error = urllib.error.HTTPError(
        'http://127.0.0.1:5000/x', 409, 'Conflict', {}, body,
    )
    client = make_client(FakeOpener(error))
    with pytest.raises(ApiError) as captured:
        client.complete_backup_action('bak_1', {'status': 'applied', 'detail': 'done'})
    assert captured.value.status == 409
    assert captured.value.code == 'backup_action_not_pending'
    assert captured.value.transient is False
