import io
import json
import urllib.error

import pytest

from guardian_viewer.client import SupervisorClient
from guardian_viewer.errors import ViewerApiError

WS = 'ws_abcdefghijklmnop'


class FakeResponse:
    def __init__(self, status, payload):
        self.status = status
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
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


def make_client(opener):
    return SupervisorClient('http://127.0.0.1:5000', WS, 'gws_sup_secret', opener=opener, timeout=6)


def test_client_sends_token_only_to_supervisor_paths():
    opener = FakeOpener(FakeResponse(200, {'success': True, 'reviews': [{'id': 1}]}))
    client = make_client(opener)
    assert client.list_reviews(status='needs_parent_review') == [{'id': 1}]
    request, timeout = opener.calls[0]
    assert timeout == 6
    assert request.full_url == f'http://127.0.0.1:5000/api/workspaces/supervisor/{WS}/reviews?status=needs_parent_review'
    assert request.get_header('Authorization') == 'Bearer gws_sup_secret'


class SequenceOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        return self.responses.pop(0)


def test_client_annotation_and_audit_payloads():
    opener = SequenceOpener([
        FakeResponse(200, {'success': True, 'review': {'id': 1}}),
        FakeResponse(200, {'success': True, 'annotation': {'id': 2}, 'review': {'id': 1}}),
        FakeResponse(200, {'success': True, 'events': [], 'append_only': True}),
    ])
    client = SupervisorClient('http://127.0.0.1:5000', WS, 'gws_sup_secret', opener=opener, timeout=6)
    assert client.get_review('r1') == {'id': 1}
    assert client.add_annotation('1', 'hello')['annotation'] == {'id': 2}
    request, _ = opener.calls[-1]
    assert request.full_url.endswith('/reviews/1/annotations')
    assert json.loads(request.data.decode()) == {'body': 'hello'}
    assert request.get_header('Content-type') == 'application/json'
    assert client.get_audit(limit=9)['append_only'] is True
    request, _ = opener.calls[-1]
    assert request.full_url.endswith('/audit?limit=9')


def test_client_audit_limit_and_errors_are_generic():
    body = io.BytesIO(json.dumps({'success': False, 'code': 'invalid', 'message': 'Bad'}).encode())
    error = urllib.error.HTTPError('http://x', 401, 'Unauthorized', {}, body)
    client = make_client(FakeOpener(error))
    with pytest.raises(ViewerApiError) as captured:
        client.list_reviews()
    assert captured.value.status_code == 502
    assert 'could not reach its local workspace service' in str(captured.value)
    assert 'secret' not in str(captured.value)


def test_client_network_failure_and_malformed_json():
    client = make_client(FakeOpener(urllib.error.URLError('offline')))
    with pytest.raises(ViewerApiError) as captured:
        client.get_audit()
    assert captured.value.status_code == 502
    assert captured.value.status == 0

    class BadResponse(FakeResponse):
        def __init__(self):
            self.status = 200
            self._body = b'not json'
    with pytest.raises(ViewerApiError):
        make_client(FakeOpener(BadResponse())).get_audit()


def test_client_404_passes_status():
    body = io.BytesIO(json.dumps({'success': False, 'code': 'review_not_found', 'message': 'Review not found.'}).encode())
    error = urllib.error.HTTPError('http://x', 404, 'Not Found', {}, body)
    with pytest.raises(ViewerApiError) as captured:
        make_client(FakeOpener(error)).get_review('99')
    assert captured.value.status_code == 404
    assert captured.value.upstream_code == 'review_not_found'
