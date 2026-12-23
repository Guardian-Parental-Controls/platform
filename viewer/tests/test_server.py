import http.client
import json
import threading

import pytest

from guardian_viewer.errors import ViewerApiError
from guardian_viewer.server import ViewerServer

RAW_REVIEW = {
    'id': 7,
    'request_id': 'review-request-secret',
    'action_type': 'share',
    'action_label': 'Sharing a project',
    'project_name': 'Story',
    'target': 'example.com',
    'description': 'Share my story',
    'status': 'needs_parent_review',
    'outcome': 'blocked',
    'summary': 'A parent needs to look at this.',
    'requested_by': 'child',
    'created_at': '2026-12-23T19:00:00+00:00',
    'snapshot_digest': 'f' * 64,
    'policy_version': 3,
    'context': {'grant_request': {'expires_in_minutes': 60}},
    'findings': [{
        'category': 'content',
        'title': 'Content check',
        'explanation': 'Paused for a parent to decide.',
        'source': 'static-mvp-1',
        'evidence': {'path': 'story.txt', 'line': 2, 'snippet': 'secret snippet'},
        'internal_score': 0.99,
    }],
    'annotations': [{
        'id': 3, 'author': 'child', 'body': 'This is my story', 'created_at': '2026-12-23T19:01:00+00:00',
        'internal': 'hidden',
    }],
}


class FakeClient:
    def __init__(self):
        self.reviews = [dict(RAW_REVIEW)]
        self.events = [
            {'event_id': 'evt_1', 'event_type': 'review.requested', 'actor': 'child', 'action': 'review.requested',
             'outcome': 'blocked', 'occurred_at': '2026-12-23T19:00:00+00:00', 'data': {'project': 'Story'}},
            {'event_id': 'evt_2', 'event_type': 'annotation', 'actor': 'child', 'action': 'review.annotation',
             'outcome': 'recorded', 'occurred_at': '2026-12-23T19:01:00+00:00', 'data': {}},
        ]
        self.calls = []
        self.next_annotation = 4

    def list_reviews(self, status=None):
        self.calls.append(('list_reviews', status))
        if status:
            return [review for review in self.reviews if review['status'] == status]
        return [dict(review) for review in self.reviews]

    def get_review(self, review_ref):
        self.calls.append(('get_review', review_ref))
        if str(review_ref) == '404':
            raise ViewerApiError('Review not found.', status=404, code='review_not_found')
        for review in self.reviews:
            if str(review['id']) == str(review_ref):
                return dict(review)
        raise ViewerApiError('Review not found.', status=404, code='review_not_found')

    def add_annotation(self, review_ref, body):
        self.calls.append(('add_annotation', review_ref, body))
        review = next(item for item in self.reviews if str(item['id']) == str(review_ref))
        note = {'id': self.next_annotation, 'author': 'child', 'body': body, 'created_at': '2026-12-23T19:02:00+00:00', 'internal': 'hidden'}
        self.next_annotation += 1
        review['annotations'] = list(review.get('annotations') or []) + [note]
        return {'annotation': note, 'review': dict(review)}

    def get_audit(self, limit=50):
        self.calls.append(('get_audit', limit))
        return {'events': self.events[:limit], 'append_only': True}


@pytest.fixture
def fake_client():
    return FakeClient()


@pytest.fixture
def viewer_server(config, fake_client):
    server = ViewerServer(config, client=fake_client)
    thread = threading.Thread(target=server.httpd.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=3)


def raw_request(port, method, path, *, headers=None, body=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, data
    finally:
        connection.close()


def login(server):
    status, headers, _ = raw_request(server.port, 'GET', f'/?viewer_token={server.session_token}')
    assert status == 302
    assert headers['location'] == '/'
    cookie = headers['set-cookie'].split(';', 1)[0]
    return cookie


def json_body(payload):
    return json.dumps(payload).encode('utf-8')


def test_bootstrap_requires_token_and_sets_cookie(viewer_server):
    port = viewer_server.port
    status, headers, body = raw_request(port, 'GET', '/healthz')
    assert status == 200
    assert json.loads(body) == {'success': True, 'service': 'guardian-viewer'}

    status, _, _ = raw_request(port, 'GET', '/')
    assert status == 401
    status, _, _ = raw_request(port, 'GET', '/?viewer_token=wrong')
    assert status == 401
    status, _, _ = raw_request(port, 'GET', '/api/reviews')
    assert status == 401

    status, headers, _ = raw_request(port, 'GET', f'/?viewer_token={viewer_server.session_token}')
    assert status == 302
    assert headers['location'] == '/'
    cookie_header = headers['set-cookie']
    assert 'guardian_viewer_session=' in cookie_header
    assert 'HttpOnly' in cookie_header
    assert 'SameSite=Strict' in cookie_header
    assert viewer_server.session_token not in viewer_server.launch_url().replace(f'?viewer_token={viewer_server.session_token}', '')


def test_page_and_assets_have_security_headers(viewer_server):
    port = viewer_server.port
    cookie = login(viewer_server)
    status, headers, body = raw_request(port, 'GET', '/', headers={'Cookie': cookie})
    assert status == 200
    assert b'My workspace' in body
    assert b'/assets/app.js' in body
    assert viewer_server.session_token.encode() not in body
    assert 'default-src' in headers['content-security-policy']
    assert headers['x-content-type-options'] == 'nosniff'
    assert headers['x-frame-options'] == 'DENY'
    assert headers['cache-control'] == 'no-store'

    status, headers, body = raw_request(port, 'GET', '/assets/app.js')
    assert status == 200
    assert 'javascript' in headers['content-type']
    assert b'X-Guardian-Viewer' in body
    status, headers, _ = raw_request(port, 'GET', '/assets/app.css')
    assert status == 200
    assert 'text/css' in headers['content-type']
    status, _, _ = raw_request(port, 'GET', '/assets/server.py')
    assert status == 404


def test_reviews_endpoint_projects_fields_and_forwards_status(viewer_server, fake_client):
    cookie = login(viewer_server)
    status, headers, body = raw_request(viewer_server.port, 'GET', '/api/reviews', headers={'Cookie': cookie})
    assert status == 200
    payload = json.loads(body)
    review = payload['reviews'][0]
    assert review['id'] == 7
    assert review['status'] == 'needs_parent_review'
    assert review['findings'][0]['evidence']['path'] == 'story.txt'
    assert review['annotations'][0]['body'] == 'This is my story'
    serialized = body.decode()
    for forbidden in ['review-request-secret', 'snapshot_digest', 'policy_version', 'grant_request', 'internal_score', 'hidden']:
        assert forbidden not in serialized
    assert 'gws_sup_' not in serialized

    status, _, body = raw_request(viewer_server.port, 'GET', '/api/reviews?status=needs_parent_review', headers={'Cookie': cookie})
    assert status == 200
    assert fake_client.calls[-1] == ('list_reviews', 'needs_parent_review')
    status, _, _ = raw_request(viewer_server.port, 'GET', '/api/reviews?status=bad%20status', headers={'Cookie': cookie})
    assert status == 400


def test_single_review_and_upstream_not_found(viewer_server):
    cookie = login(viewer_server)
    status, _, body = raw_request(viewer_server.port, 'GET', '/api/reviews/7', headers={'Cookie': cookie})
    assert status == 200
    assert json.loads(body)['review']['id'] == 7
    too_long = '1' * 13
    status, _, _ = raw_request(viewer_server.port, 'GET', f'/api/reviews/{too_long}', headers={'Cookie': cookie})
    assert status == 404
    status, _, body = raw_request(viewer_server.port, 'GET', '/api/reviews/404', headers={'Cookie': cookie})
    assert status == 404
    assert json.loads(body)['code'] == 'review_not_found'


def test_annotation_requires_header_validation_and_forwards_clean_body(viewer_server, fake_client):
    port = viewer_server.port
    cookie = login(viewer_server)
    path = '/api/reviews/7/annotations'
    good_headers = {
        'Cookie': cookie,
        'Content-Type': 'application/json',
        'X-Guardian-Viewer': '1',
    }
    status, _, _ = raw_request(port, 'POST', path, headers={'Cookie': cookie, 'Content-Type': 'application/json'}, body=json_body({'body': 'x'}))
    assert status == 403
    status, _, _ = raw_request(port, 'POST', path, headers={**good_headers, 'Content-Type': 'text/plain'}, body=json_body({'body': 'x'}))
    assert status == 400
    for bad in [{}, {'body': '   '}, {'body': 'x' * 1001}, {'body': 'ok', 'author': 'parent'}, {'body': 3}]:
        status, _, _ = raw_request(port, 'POST', path, headers=good_headers, body=json_body(bad))
        assert status == 400
    status, _, _ = raw_request(port, 'POST', path, headers=good_headers, body=b'x' * 5000)
    assert status == 400
    status, _, body = raw_request(port, 'POST', path, headers=good_headers, body=json_body({'body': '  This is my own story  '}))
    assert status == 201
    payload = json.loads(body)
    assert payload['annotation']['body'] == 'This is my own story'
    assert payload['annotation']['author'] == 'child'
    assert 'internal' not in payload['annotation']
    assert payload['review']['status'] == 'needs_parent_review'
    assert ('add_annotation', '7', 'This is my own story') in fake_client.calls


def test_annotation_missing_cookie_rejected(viewer_server, fake_client):
    status, _, _ = raw_request(
        viewer_server.port, 'POST', '/api/reviews/7/annotations',
        headers={'Content-Type': 'application/json', 'X-Guardian-Viewer': '1'},
        body=json_body({'body': 'x'}),
    )
    assert status == 401
    assert not any(call[0] == 'add_annotation' for call in fake_client.calls)


def test_audit_is_read_only_and_limited(viewer_server, fake_client):
    cookie = login(viewer_server)
    status, _, body = raw_request(viewer_server.port, 'GET', '/api/audit?limit=1', headers={'Cookie': cookie})
    assert status == 200
    payload = json.loads(body)
    assert payload['append_only'] is True
    assert [event['event_id'] for event in payload['events']] == ['evt_1']
    assert fake_client.calls[-1] == ('get_audit', 1)
    for query in ['limit=0', 'limit=101', 'limit=abc']:
        status, _, _ = raw_request(viewer_server.port, 'GET', f'/api/audit?{query}', headers={'Cookie': cookie})
        assert status == 400
    status, _, _ = raw_request(viewer_server.port, 'GET', '/api/audit', headers={'Cookie': cookie})
    assert status == 200
    assert fake_client.calls[-1] == ('get_audit', 30)


def test_admin_routes_are_absent(viewer_server):
    cookie = login(viewer_server)
    for method, path in [
        ('GET', '/api/workspaces'),
        ('POST', '/api/lifecycle'),
        ('POST', '/api/reviews/7/resolve'),
        ('POST', '/api/workspaces/ws_abcdefghijklmnop/policy'),
        ('GET', '/api/network-grants'),
    ]:
        status, _, _ = raw_request(
            viewer_server.port, method, path,
            headers={'Cookie': cookie, 'Content-Type': 'application/json', 'X-Guardian-Viewer': '1'},
            body=json_body({}) if method == 'POST' else None,
        )
        assert status == 404
