"""Supervisor-submitted dynamic review analysis evidence is bounded and advisory."""

import json

import pytest

from src.models import WorkspaceAuditEvent
from src.workspaces import service
from src.workspaces.review import evaluate_review_request, serialize_review
from workspace_test_utils import create_workspace, make_family


def _review_workspace(db_session):
    family = make_family(db_session)
    created = create_workspace(db_session, family['child'], name='Review Evidence')
    public_id = created['workspace']['public_id']
    token = created['supervisor_token']
    workspace = service.get_workspace(public_id)
    result = evaluate_review_request(workspace, {
        'request_id': 'dyn-review-1',
        'action_type': 'export_file',
        'project_name': 'Notes',
        'target': 'family-drive',
        'files': [{'path': 'notes.txt', 'content': 'Hello family\n'}],
        'snapshot_digest': 'a' * 64,
    })
    db_session.commit()
    assert result['review']['status'] == 'allowed'
    return workspace, public_id, token, result['review']['id']


def test_supervisor_analysis_is_stored_as_advisory_evidence(app, client, db_session):
    workspace, public_id, token, review_id = _review_workspace(db_session)
    payload = {
        'analyzer_version': 'review-runner-test-1',
        'status': 'completed',
        'exit_code': 0,
        'observations': [{'kind': 'network', 'message': 'Network is disabled by construction.'}],
        'filesystem_diff': {'workspace': {'created': ['out.txt'], 'modified': [], 'deleted': []}},
        'contextual_notes': [{'text': 'The script only wrote a local result file.'}],
    }
    response = client.post(
        f'/api/workspaces/supervisor/{public_id}/reviews/{review_id}/analysis',
        json=payload,
        headers={'Authorization': f'Bearer {token}'},
    )
    assert response.status_code == 201, response.get_data(as_text=True)
    data = response.get_json()
    assert data['success'] is True
    review = data['review']
    assert review['status'] == 'allowed'
    assert review['outcome'] == 'allowed'
    assert review['dynamic_analysis']['analyzer_version'] == 'review-runner-test-1'
    assert review['dynamic_analysis']['status'] == 'completed'
    assert review['dynamic_analysis']['advisory_only'] is True
    assert review['dynamic_analysis']['observations'][0]['kind'] == 'network'

    db_session.remove()
    row = service.get_workspace(public_id)
    serialized = serialize_review(next(
        item for item in row.reviews if item.id == review_id
    ))
    assert serialized['dynamic_analysis']['observations'][0]['kind'] == 'network'
    events = WorkspaceAuditEvent.query.filter_by(
        workspace_id=row.id, action='review.dynamic_analysis',
    ).all()
    assert len(events) == 1
    assert events[0].event_type == 'review'
    assert events[0].data_json['advisory_only'] is True
    assert (row.reviews[0].context_json or {}).get('dynamic_analysis') is not None


def test_analysis_validation_bounds_and_authentication(app, client, db_session):
    _workspace, public_id, token, review_id = _review_workspace(db_session)
    headers = {'Authorization': f'Bearer {token}'}
    url = f'/api/workspaces/supervisor/{public_id}/reviews/{review_id}/analysis'

    assert client.post(url, json={'status': 'completed'}, headers={}).status_code == 401
    assert client.post(url, json={'status': 'completed'}).status_code == 401
    assert client.post(url, json={'analyzer_version': 'x', 'status': 'completed', 'extra': 1}, headers=headers).status_code == 400
    assert client.post(url, json={'analyzer_version': 'x', 'status': 'bogus'}, headers=headers).status_code == 400
    too_large = {
        'analyzer_version': 'x',
        'status': 'completed',
        'contextual_notes': [{'text': 'a' * 4001}],
    }
    assert client.post(url, json=too_large, headers=headers).status_code == 400
    nested = {'analyzer_version': 'x', 'status': 'completed', 'observations': {'a': {'b': {'c': {'d': {'e': {'f': {'g': {'h': {'i': 1}}}}}}}}}}
    assert client.post(url, json=nested, headers=headers).status_code == 400
    many = {'analyzer_version': 'x', 'status': 'completed', 'observations': [1] * 51}
    assert client.post(url, json=many, headers=headers).status_code == 400
    bad_json = client.post(
        url, data=json.dumps({'bad': 1}), content_type='application/json', headers=headers,
    )
    assert bad_json.status_code == 400


def test_analysis_rejects_other_workspace_and_missing_review(app, client, db_session):
    _workspace, public_id, token, review_id = _review_workspace(db_session)
    family2 = make_family(db_session, suffix='b')
    created2 = create_workspace(db_session, family2['child'], name='Other')
    other_public = created2['workspace']['public_id']
    other_token = created2['supervisor_token']

    payload = {'analyzer_version': 'x', 'status': 'completed'}
    response = client.post(
        f'/api/workspaces/supervisor/{other_public}/reviews/{review_id}/analysis',
        json=payload,
        headers={'Authorization': f'Bearer {other_token}'},
    )
    assert response.status_code == 404
    response = client.post(
        f'/api/workspaces/supervisor/{public_id}/reviews/not-a-review/analysis',
        json=payload,
        headers={'Authorization': f'Bearer {token}'},
    )
    assert response.status_code == 404
