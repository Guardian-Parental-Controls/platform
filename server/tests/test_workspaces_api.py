"""HTTP API, authorization, tenant isolation and UI smoke tests for workspaces."""

from __future__ import annotations

import json

import pytest

from src.models import HouseholdParentMembership, ManagedUser, db
from src.models.workspace import Workspace
from src.workspaces import service
from src.workspaces.audit import list_audit_events
from src.workspaces.packages import evaluate_package_report
from src.workspaces.review import evaluate_review_request

from workspace_test_utils import (
    auth_headers,
    create_workspace,
    generate_signing_key,
    login_parent,
    make_family,
    signed_batch,
)


@pytest.fixture
def family(db_session):
    return make_family(db_session, permissions={'is_owner': True})


@pytest.fixture
def workspace(family, db_session):
    created = create_workspace(db_session, family['child'])
    return {
        'row': service.get_workspace(created['workspace']['public_id']),
        'token': created['supervisor_token'],
        'public_id': created['workspace']['public_id'],
    }


def test_workspaces_require_login(client, workspace):
    urls = [
        ('get', f"/api/workspaces/{workspace['public_id']}"),
        ('get', '/api/workspaces'),
        ('get', '/api/workspaces/profiles'),
        ('post', f"/api/workspaces/{workspace['public_id']}/lifecycle"),
        ('get', f"/api/workspaces/supervisor/{workspace['public_id']}/state"),
    ]
    for method, url in urls:
        response = getattr(client, method)(url, json={})
        assert response.status_code == 401, (method, url)
        assert response.get_json()['success'] is False


def test_profiles_endpoint_lists_catalogue_and_boundary(client, family):
    login_parent(client, family['parent'])
    response = client.get('/api/workspaces/profiles')
    assert response.status_code == 200
    data = response.get_json()
    assert data['success'] is True
    assert data['default_profile_key'] == 'starter'
    assert [item['key'] for item in data['profiles']] == ['starter', 'security-lab']
    assert data['boundary']['host_home_mounted'] is False
    assert 'not a policy setting' in data['boundary_note']
    assert all('image_url' not in item for item in data['profiles'])


class TestParentWorkspaceApi:
    def test_create_list_detail_and_token_shown_once(self, client, family, db_session):
        login_parent(client, family['parent'])
        response = client.post('/api/workspaces', json={
            'managed_user_id': family['child'].id,
            'name': 'Robot project',
            'profile_key': 'starter',
            'policy': {'presentation_mode': 'guided'},
            'note': 'First workspace',
        })
        assert response.status_code == 201
        data = response.get_json()
        assert data['success'] is True
        token = data['supervisor_token']
        assert token.startswith('gws_sup_')
        assert 'shown once' in data['notice']
        public_id = data['workspace']['public_id']
        assert data['workspace']['name'] == 'Robot project'
        assert data['workspace']['policy']['note'] == 'First workspace'
        assert data['workspace']['policy']['settings']['presentation_mode'] == 'guided'

        listing = client.get('/api/workspaces')
        assert listing.status_code == 200
        payload = listing.get_json()
        assert [item['public_id'] for item in payload['workspaces']] == [public_id]
        # The token is never returned by list or detail endpoints.
        assert 'supervisor_token' not in json.dumps(payload)

        detail = client.get(f'/api/workspaces/{public_id}')
        assert detail.status_code == 200
        detail_data = detail.get_json()
        assert detail_data['public_id'] == public_id
        assert detail_data['policy_versions'][0]['version'] == 1
        assert detail_data['summary']['mode'] == 'guided'
        assert detail_data['content_categories']
        assert detail_data['age_profiles']
        assert detail_data['presentation_modes'] == ['automatic', 'guided', 'technical']
        assert 'supervisor_token' not in json.dumps(detail_data)
        assert 'supervisor_token_hash' not in detail_data

        row = Workspace.query.filter_by(public_id=public_id).first()
        assert row.supervisor_token_hash != token

    @pytest.mark.parametrize('payload,status,code', [
        ({'name': 'x'}, 400, 'invalid_workspace'),
        ({'managed_user_id': '1', 'name': 'x'}, 400, 'invalid_workspace'),
        ({'managed_user_id': True, 'name': 'x'}, 400, 'invalid_workspace'),
        ({'managed_user_id': 1, 'name': ''}, 400, 'invalid_workspace'),
        ({'managed_user_id': 1, 'name': 'x', 'extra': 1}, 400, 'invalid_workspace'),
        ({'managed_user_id': 1, 'name': 'x', 'profile_key': 'nope'}, 400, 'unknown_profile'),
        ({'managed_user_id': 1, 'name': 'x', 'policy': {'host_access': True}}, 400, 'isolation_boundary_fixed'),
    ])
    def test_create_validation(self, client, family, payload, status, code):
        login_parent(client, family['parent'])
        if isinstance(payload.get('managed_user_id'), int) and not isinstance(payload.get('managed_user_id'), bool):
            payload = dict(payload, managed_user_id=family['child'].id)
        response = client.post('/api/workspaces', json=payload)
        assert response.status_code == status
        data = response.get_json()
        assert data['success'] is False
        assert data['code'] == code

    def test_create_unknown_child_and_bad_json(self, client, family):
        login_parent(client, family['parent'])
        missing = client.post('/api/workspaces', json={'managed_user_id': 9999, 'name': 'x'})
        assert missing.status_code == 403
        bad = client.post('/api/workspaces', data='not json', content_type='application/json')
        assert bad.status_code == 400
        array = client.post('/api/workspaces', json=[])
        assert array.status_code == 400

    def test_list_filters_by_accessible_child(self, client, family, db_session):
        other = make_family(db_session, suffix='other')
        login_parent(client, family['parent'])
        ws_a = create_workspace(db_session, family['child'])['workspace']['public_id']
        ws_other = create_workspace(db_session, other['child'])['workspace']['public_id']
        response = client.get('/api/workspaces')
        assert [item['public_id'] for item in response.get_json()['workspaces']] == [ws_a]
        filtered = client.get(f"/api/workspaces?managed_user_id={family['child'].id}")
        assert [item['public_id'] for item in filtered.get_json()['workspaces']] == [ws_a]
        denied = client.get(f"/api/workspaces?managed_user_id={other['child'].id}")
        assert denied.status_code == 403
        bad = client.get('/api/workspaces?managed_user_id=abc')
        assert bad.status_code == 400
        assert ws_other != ws_a

    def test_rename_and_deleted_listing(self, client, family, db_session):
        login_parent(client, family['parent'])
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        renamed = client.patch(f'/api/workspaces/{public_id}', json={'name': '  New Name  '})
        assert renamed.status_code == 200
        assert renamed.get_json()['workspace']['name'] == 'New Name'

        bad = client.patch(f'/api/workspaces/{public_id}', json={'name': ''})
        assert bad.status_code == 400
        extra = client.patch(f'/api/workspaces/{public_id}', json={'name': 'x', 'managed_user_id': 1})
        assert extra.status_code == 400

        deleted = client.post(f'/api/workspaces/{public_id}/lifecycle', json={'action': 'delete'})
        assert deleted.status_code == 200
        assert client.get(f'/api/workspaces/{public_id}').status_code == 404
        assert client.get('/api/workspaces').get_json()['workspaces'] == []
        included = client.get('/api/workspaces?include_deleted=1')
        rows = included.get_json()['workspaces']
        assert len(rows) == 1
        assert rows[0]['deleted_at'] is not None
        # A deleted workspace cannot be changed further.
        assert client.post(f'/api/workspaces/{public_id}/lifecycle', json={'action': 'launch'}).status_code == 404
        renamed_deleted = client.patch(f'/api/workspaces/{public_id}', json={'name': 'x'})
        assert renamed_deleted.status_code == 404

    def test_role_permissions_read_vs_manage(self, client, family, db_session):
        # A parent membership without can_manage_policies may view but not manage.
        limited_parent = __import__('src.models', fromlist=['ParentAccount']).ParentAccount(
            email='limited@example.com', name='Limited Parent',
        )
        db_session.add(limited_parent)
        db_session.flush()
        db_session.add(HouseholdParentMembership(
            household_id=family['household'].id,
            parent_account_id=limited_parent.id,
            permissions_json={},
        ))
        db_session.commit()
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        login_parent(client, limited_parent)
        assert client.get('/api/workspaces').status_code == 200
        assert client.get(f'/api/workspaces/{public_id}').status_code == 200
        assert client.post('/api/workspaces', json={'managed_user_id': family['child'].id, 'name': 'x'}).status_code == 403
        assert client.patch(f'/api/workspaces/{public_id}', json={'name': 'x'}).status_code == 403
        assert client.post(f'/api/workspaces/{public_id}/lifecycle', json={'action': 'pause'}).status_code == 403
        assert client.put(f'/api/workspaces/{public_id}/policy', json={'settings': {}}).status_code == 403
        assert client.post(f'/api/workspaces/{public_id}/policy/rollback', json={'target_version': 1}).status_code == 403
        assert client.post(f'/api/workspaces/{public_id}/supervisor-token/rotate').status_code == 403

    def test_supervisor_token_rotation_invalidates_old_token(self, client, family, db_session):
        login_parent(client, family['parent'])
        created = create_workspace(db_session, family['child'])
        public_id = created['workspace']['public_id']
        old_token = created['supervisor_token']
        assert client.get(
            f'/api/workspaces/supervisor/{public_id}/state',
            headers=auth_headers(old_token),
        ).status_code == 200

        rotated = client.post(f'/api/workspaces/{public_id}/supervisor-token/rotate')
        assert rotated.status_code == 200
        data = rotated.get_json()
        assert data['success'] is True
        new_token = data['supervisor_token']
        assert new_token.startswith('gws_sup_')
        assert new_token != old_token
        assert 'shown once' in data['notice']
        assert 'supervisor_token' not in data['workspace']

        assert client.get(
            f'/api/workspaces/supervisor/{public_id}/state',
            headers=auth_headers(old_token),
        ).status_code == 401
        assert client.get(
            f'/api/workspaces/supervisor/{public_id}/state',
            headers=auth_headers(new_token),
        ).status_code == 200
        db_session.expire_all()
        row = Workspace.query.filter_by(public_id=public_id).first()
        assert row.supervisor_token_hash != new_token
        events = list_audit_events(row)
        rotated_events = [event for event in events if event['event_type'] == 'supervisor_token_rotated']
        assert len(rotated_events) == 1
        assert rotated_events[0]['action'] == 'supervisor.token_rotate'
        assert 'supervisor_token' not in rotated_events[0]['data']
        assert new_token not in json.dumps(rotated_events[0])

    def test_lifecycle_endpoint_forwards_to_service(self, client, family, db_session):
        login_parent(client, family['parent'])
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        for action in ['launch', 'pause', 'stop', 'reset_tools', 'reset_clean']:
            response = client.post(f'/api/workspaces/{public_id}/lifecycle', json={'action': action, 'note': 'test'})
            assert response.status_code == 200
            data = response.get_json()
            assert data['success'] is True
            assert data['action'] == action
        invalid = client.post(f'/api/workspaces/{public_id}/lifecycle', json={'action': 'destroy-host'})
        assert invalid.status_code == 400
        assert invalid.get_json()['code'] == 'invalid_lifecycle_action'
        missing = client.post(f'/api/workspaces/{public_id}/lifecycle', json={})
        assert missing.status_code == 400
        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['desired_revision'] == 6
        assert detail['pending_action'] == 'reset_clean'


class TestPolicyApi:
    def test_preview_apply_versions_conflict_and_rollback(self, client, family, db_session):
        login_parent(client, family['parent'])
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']

        preview = client.post(f'/api/workspaces/{public_id}/policy/preview', json={
            'settings': {'presentation_mode': 'technical', 'network': {'web_enabled': False}},
        })
        assert preview.status_code == 200
        preview_data = preview.get_json()['preview']
        assert preview_data['changed'] is True
        assert preview_data['current_version'] == 1
        assert preview_data['effects']
        assert preview_data['boundary']['host_device_access'] is False
        paths = {change['path'] for change in preview_data['changes']}
        assert paths == {'presentation_mode', 'network.web_enabled'}

        applied = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'presentation_mode': 'guided'},
            'note': 'Use guided mode',
            'expected_version': 1,
        })
        assert applied.status_code == 200
        applied_data = applied.get_json()
        assert applied_data['changed'] is True
        assert applied_data['policy']['version'] == 2
        assert applied_data['policy']['note'] == 'Use guided mode'
        assert applied_data['workspace']['policy_version'] == 2

        conflict = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'presentation_mode': 'automatic'},
            'expected_version': 1,
        })
        assert conflict.status_code == 409
        conflict_data = conflict.get_json()
        assert conflict_data['code'] == 'policy_version_conflict'
        assert conflict_data['details']['current_version'] == 2

        versions = client.get(f'/api/workspaces/{public_id}/policy/versions')
        assert versions.status_code == 200
        version_data = versions.get_json()
        assert version_data['current_version'] == 2
        assert [item['version'] for item in version_data['versions']] == [2, 1]
        assert version_data['boundary']['container_socket'] is False

        rollback = client.post(f'/api/workspaces/{public_id}/policy/rollback', json={
            'target_version': 1, 'note': 'Revert experiment',
        })
        assert rollback.status_code == 200
        rollback_data = rollback.get_json()
        assert rollback_data['changed'] is True
        assert rollback_data['policy']['version'] == 3
        assert rollback_data['policy']['rolled_back_from_version'] == 1
        assert rollback_data['workspace']['policy']['settings']['presentation_mode'] == 'automatic'

        missing_target = client.post(f'/api/workspaces/{public_id}/policy/rollback', json={})
        assert missing_target.status_code == 400
        unknown = client.post(f'/api/workspaces/{public_id}/policy/rollback', json={'target_version': 99})
        assert unknown.status_code == 404

    def test_direct_policy_body_and_boundary_error(self, client, family, db_session):
        login_parent(client, family['parent'])
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        applied = client.post(f'/api/workspaces/{public_id}/policy', json={'presentation_mode': 'guided'})
        assert applied.status_code == 200
        assert applied.get_json()['policy']['version'] == 2

        boundary = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'review': {'external_actions': {'hardware_access': 'review'}}},
        })
        assert boundary.status_code == 400
        assert boundary.get_json()['code'] == 'isolation_boundary_fixed'

        unknown = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'review': {'external_actions': {'export_file': 'allowed'}}},
        })
        assert unknown.status_code == 400
        assert unknown.get_json()['code'] == 'gate_bypass_not_allowed'

        extra = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {}, 'other': 1,
        })
        assert extra.status_code == 400
        assert extra.get_json()['code'] == 'invalid_request'


class TestParentActivityApi:
    def test_packages_are_read_only_for_parents(self, client, family, workspace, db_session):
        login_parent(client, family['parent'])
        evaluate_package_report(workspace['row'], {
            'request_id': 'api-pkg-1', 'ecosystem': 'npm', 'name': 'left-pad', 'version': '1.3.0',
            'source': 'registry.npmjs.org', 'source_verified': True, 'artifact_digest': 'sha256:' + 'a' * 64,
            'scan_status': 'completed', 'signature_verified': True,
            'malicious_findings': [], 'vulnerabilities': [],
        })
        db_session.commit()
        response = client.get(f"/api/workspaces/{workspace['public_id']}/packages")
        assert response.status_code == 200
        data = response.get_json()
        assert data['workspace_id'] == workspace['public_id']
        assert data['parent_adjudication'] is False
        assert data['decisions'][0]['verdict'] == 'allowed'
        assert data['inventory'][0]['status'] == 'checked'
        assert 'not asked to approve' in data['note']
        for path in ['/packages/1/approve', '/packages/1/override', '/packages/approve']:
            assert client.post(f"/api/workspaces/{workspace['public_id']}{path}", json={}).status_code in {404, 405}

    def test_reviews_list_detail_resolve_and_annotations(self, client, family, workspace, db_session):
        login_parent(client, family['parent'])
        files = [{'path': 'story.txt', 'content': 'A graphic gore scene follows.'}]
        created = evaluate_review_request(workspace['row'], {
            'request_id': 'api-review-1', 'action_type': 'export_file', 'project_name': 'Story',
            'target': 'story.zip', 'files': files,
        })
        db_session.commit()
        review_id = created['review']['id']

        listed = client.get(f"/api/workspaces/{workspace['public_id']}/reviews")
        assert listed.status_code == 200
        assert len(listed.get_json()['reviews']) == 1
        by_status = client.get(f"/api/workspaces/{workspace['public_id']}/reviews?status=needs_parent_review")
        assert len(by_status.get_json()['reviews']) == 1
        assert client.get(f"/api/workspaces/{workspace['public_id']}/reviews?status=allowed").get_json()['reviews'] == []

        detail = client.get(f"/api/workspaces/{workspace['public_id']}/reviews/api-review-1")
        assert detail.status_code == 200
        assert detail.get_json()['review']['id'] == review_id
        assert detail.get_json()['review']['findings'][0]['evidence']['path'] == 'story.txt'
        assert client.get(f"/api/workspaces/{workspace['public_id']}/reviews/99999").status_code == 404

        # A parent note is recorded as parent context and cannot resolve the review.
        note = client.post(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}/annotations", json={
            'body': 'Can you add more detail?',
        })
        assert note.status_code == 201
        assert note.get_json()['annotation']['author'] == 'parent'
        spoof = client.post(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}/annotations", json={
            'body': 'x', 'author': 'child',
        })
        assert spoof.status_code == 400
        after_note = client.get(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}").get_json()['review']
        assert after_note['status'] == 'needs_parent_review'
        assert len(after_note['annotations']) == 1

        bad_note = client.post(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}/annotations", json={'body': ''})
        assert bad_note.status_code == 400
        extra_note = client.post(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}/annotations", json={
            'body': 'ok', 'extra': 1,
        })
        assert extra_note.status_code == 400

        resolved = client.post(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}/resolve", json={
            'decision': 'keep_paused', 'note': 'Let us talk first.',
        })
        assert resolved.status_code == 200
        review = resolved.get_json()['review']
        assert review['status'] == 'kept_paused'
        assert review['outcome'] == 'blocked'
        assert review['resolution_note'] == 'Let us talk first.'
        again = client.post(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}/resolve", json={'decision': 'allow'})
        assert again.status_code == 409
        bad_decision = client.post(f"/api/workspaces/{workspace['public_id']}/reviews/{review_id}/resolve", json={'decision': 'x'})
        assert bad_decision.status_code in {400, 409}

    def test_network_grant_list_and_revoke(self, client, family, workspace, db_session):
        login_parent(client, family['parent'])
        result = evaluate_review_request(workspace['row'], {
            'request_id': 'api-net-1', 'action_type': 'project_network_grant', 'project_name': 'Weather',
            'destinations': ['api.example.com'], 'protocols': ['https'], 'expires_in_minutes': 60,
            'files': [{'path': 'main.py', 'content': 'print(1)'}],
        })
        db_session.commit()
        grant_id = result['grant']['id']
        grants = client.get(f"/api/workspaces/{workspace['public_id']}/network-grants").get_json()['grants']
        assert [item['id'] for item in grants] == [grant_id]
        assert grants[0]['destinations'] == ['api.example.com']

        bad_body = client.post(
            f"/api/workspaces/{workspace['public_id']}/network-grants/{grant_id}/revoke",
            data='x', content_type='application/json',
        )
        assert bad_body.status_code == 400
        revoked = client.post(f"/api/workspaces/{workspace['public_id']}/network-grants/{grant_id}/revoke", json={
            'note': 'Project finished',
        })
        assert revoked.status_code == 200
        assert revoked.get_json()['grant']['status'] == 'revoked'
        assert revoked.get_json()['grant']['note'] == 'Project finished'
        assert client.get(f"/api/workspaces/{workspace['public_id']}/network-grants").get_json()['grants'] == []
        with_revoked = client.get(f"/api/workspaces/{workspace['public_id']}/network-grants?include_revoked=1").get_json()['grants']
        assert len(with_revoked) == 1 and with_revoked[0]['status'] == 'revoked'
        assert client.post(f"/api/workspaces/{workspace['public_id']}/network-grants/99999/revoke", json={}).status_code == 404

    def test_audit_and_summary_endpoints(self, client, family, workspace, db_session):
        login_parent(client, family['parent'])
        evaluate_package_report(workspace['row'], {
            'request_id': 'api-audit-pkg', 'ecosystem': 'pypi', 'name': 'requests', 'version': '2.0.0',
            'source': 'pypi.org', 'source_verified': True, 'artifact_digest': 'sha256:' + 'b' * 64,
            'scan_status': 'completed', 'signature_verified': True,
            'malicious_findings': [{'id': 'MAL-1', 'summary': 'Bad package'}], 'vulnerabilities': [],
        })
        db_session.commit()
        audit = client.get(f"/api/workspaces/{workspace['public_id']}/audit")
        assert audit.status_code == 200
        payload = audit.get_json()
        assert payload['append_only'] is True
        assert payload['last_sequence'] == 0
        assert payload['batches'] == []
        event_types = {event['event_type'] for event in payload['events']}
        assert {'workspace_created', 'policy', 'package'} <= event_types

        filtered = client.get(f"/api/workspaces/{workspace['public_id']}/audit?event_type=package").get_json()
        assert len(filtered['events']) == 1
        assert filtered['events'][0]['outcome'] == 'blocked'
        limited = client.get(f"/api/workspaces/{workspace['public_id']}/audit?limit=1").get_json()
        assert len(limited['events']) == 1

        bad_limit = client.get(f"/api/workspaces/{workspace['public_id']}/audit?limit=abc").get_json()
        assert bad_limit['code'] == 'invalid_request'
        bad_time = client.get(f"/api/workspaces/{workspace['public_id']}/audit?since=not-a-time")
        assert bad_time.status_code == 400

        summary = client.get(f"/api/workspaces/{workspace['public_id']}/summary?mode=automatic")
        assert summary.status_code == 200
        summary_data = summary.get_json()['summary']
        assert summary_data['mode'] == 'automatic'
        assert any(line['kind'] == 'packages_blocked' for line in summary_data['lines'])
        assert summary_data['guarantees']
        technical = client.get(f"/api/workspaces/{workspace['public_id']}/summary?mode=technical").get_json()['summary']
        assert technical['mode'] == 'technical'
        guided = client.get(f"/api/workspaces/{workspace['public_id']}/summary?mode=guided").get_json()['summary']
        assert guided['mode'] == 'guided'
        assert client.get(f"/api/workspaces/{workspace['public_id']}/summary?mode=expert").status_code == 400
        assert client.get(f"/api/workspaces/{workspace['public_id']}/summary?days=abc").status_code == 400


class TestSupervisorApi:
    def test_bearer_authentication_and_cross_workspace_isolation(self, client, db_session):
        family = make_family(db_session)
        created_a = create_workspace(db_session, family['child'])
        token_a = created_a['supervisor_token']
        ws_a = created_a['workspace']['public_id']
        created_b = create_workspace(db_session, family['child'], name='B')
        token_b = created_b['supervisor_token']
        ws_b = created_b['workspace']['public_id']

        assert client.get(f'/api/workspaces/supervisor/{ws_a}/state').status_code == 401
        assert client.get(f'/api/workspaces/supervisor/{ws_a}/state', headers=auth_headers('wrong')).status_code == 401
        assert client.get(f'/api/workspaces/supervisor/{ws_a}/state', headers={'Authorization': token_a}).status_code == 401
        # Workspace B token cannot read workspace A.
        assert client.get(f'/api/workspaces/supervisor/{ws_a}/state', headers=auth_headers(token_b)).status_code == 401
        assert client.get(f'/api/workspaces/supervisor/{ws_a}/state', headers=auth_headers(token_a)).status_code == 200
        # A supervisor token is not a parent session and cannot call parent APIs.
        assert client.get('/api/workspaces', headers=auth_headers(token_a)).status_code == 401
        assert client.put(f'/api/workspaces/{ws_a}/policy', json={'settings': {}}, headers=auth_headers(token_a)).status_code == 401
        assert client.post(f'/api/workspaces/{ws_a}/reviews/1/resolve', json={'decision': 'allow'}, headers=auth_headers(token_a)).status_code == 401
        # Unsupported endpoints for the supervisor role do not exist.
        assert client.post(f'/api/workspaces/supervisor/{ws_a}/lifecycle', json={'action': 'stop'}, headers=auth_headers(token_a)).status_code == 404
        assert client.post(f'/api/workspaces/supervisor/{ws_a}/packages/1/approve', json={}, headers=auth_headers(token_a)).status_code == 404

    def test_state_bootstrap_and_report(self, client, family, workspace):
        url = f"/api/workspaces/supervisor/{workspace['public_id']}/state"
        headers = auth_headers(workspace['token'])
        bootstrap = client.get(url, headers=headers)
        assert bootstrap.status_code == 200
        state = bootstrap.get_json()['state']
        assert state['desired_state'] == 'running'
        assert state['desired_revision'] == 1
        assert state['pending_action'] == 'launch'
        assert state['policy']['presentation_mode'] == 'automatic'
        assert state['boundary']['lan_access'] is False
        assert state['profile']['key'] == 'starter'
        assert state['network_grants'] == []
        assert state['workspace']['policy_version'] == 1

        reported = client.post(url, headers=headers, json={
            'state': 'running', 'state_detail': 'ready', 'desired_revision': 1,
            'supervisor_id': 'local-supervisor', 'resources': {'cpu_cores': 2},
        })
        assert reported.status_code == 200
        assert reported.get_json()['workspace']['state'] == 'running'
        assert reported.get_json()['state']['pending_action'] is None
        assert reported.get_json()['state']['supervisor']['revision_ack'] == 1

        bad = client.post(url, headers=headers, json={'state': 'rooted'})
        assert bad.status_code == 400
        extra = client.post(url, headers=headers, json={'state': 'running', 'host_mount': '/home'})
        assert extra.status_code == 400

    def test_signing_key_and_signed_audit_batch_visibility(self, client, family, workspace, db_session):
        headers = auth_headers(workspace['token'])
        ws_url = f"/api/workspaces/supervisor/{workspace['public_id']}"
        key_status = client.get(f'{ws_url}/signing-key', headers=headers)
        assert key_status.status_code == 200
        assert key_status.get_json()['key']['registered'] is False

        private_key, public_key = generate_signing_key()
        registered = client.post(f'{ws_url}/signing-key', headers=headers, json={
            'key_id': 'sup-key-http', 'public_key': public_key,
        })
        assert registered.status_code == 200
        assert registered.get_json()['key']['registered'] is True
        conflict = client.post(f'{ws_url}/signing-key', headers=headers, json={
            'key_id': 'another', 'public_key': generate_signing_key()[1],
        })
        assert conflict.status_code == 409

        payload = signed_batch(
            private_key, 'sup-key-http', workspace['public_id'], '0' * 64,
            [
                {'event_id': 'evt-http-1', 'sequence': 1, 'event_type': 'package', 'actor': 'gate', 'action': 'package.download', 'outcome': 'blocked', 'rule_id': 'malicious_package'},
                {'event_id': 'evt-http-2', 'sequence': 2, 'event_type': 'network_grant', 'actor': 'supervisor', 'action': 'grant.activate', 'outcome': 'active', 'rule_id': 'public_hostname_grant'},
            ],
            batch_id='batch-http-1',
        )
        submitted = client.post(f'{ws_url}/audit-batches', headers=headers, json=payload)
        assert submitted.status_code == 201
        body = submitted.get_json()
        assert body['duplicate'] is False
        assert body['batch']['event_count'] == 2
        replay = client.post(f'{ws_url}/audit-batches', headers=headers, json=payload)
        assert replay.status_code == 200
        assert replay.get_json()['duplicate'] is True
        tampered = dict(payload, signature=payload['signature'][:-2] + 'AA')
        conflicting = client.post(f'{ws_url}/audit-batches', headers=headers, json=tampered)
        assert conflicting.status_code == 409
        assert conflicting.get_json()['code'] == 'audit_batch_conflict'
        last_hash = body['events'][-1]['hash']
        next_batch = signed_batch(
            private_key, 'sup-key-http', workspace['public_id'], body['batch']['hash'],
            [{'event_id': 'evt-http-3', 'sequence': 3, 'event_type': 'review', 'outcome': 'blocked'}],
            batch_id='batch-http-2', previous_event_hash=last_hash,
        )
        next_batch['signature'] = next_batch['signature'][:-2] + 'AA'
        bad = client.post(f'{ws_url}/audit-batches', headers=headers, json=next_batch)
        assert bad.status_code == 400
        assert bad.get_json()['code'] == 'invalid_audit_signature'

        supervisor_events = client.get(f'{ws_url}/audit', headers=headers).get_json()
        assert supervisor_events['append_only'] is True
        assert supervisor_events['last_sequence'] == 2
        assert len([e for e in supervisor_events['events'] if e['origin'] == 'supervisor']) == 2

        # Parent sees the same append-only events and summary cites them.
        login_parent(client, family['parent'])
        parent_audit = client.get(f"/api/workspaces/{workspace['public_id']}/audit").get_json()
        parent_ids = {event['event_id'] for event in parent_audit['events']}
        assert {'evt-http-1', 'evt-http-2'} <= parent_ids
        assert parent_audit['last_sequence'] == 2
        assert len(parent_audit['batches']) == 1
        summary = client.get(f"/api/workspaces/{workspace['public_id']}/summary?mode=technical").get_json()['summary']
        cited = {eid for line in summary['lines'] for eid in line['evidence']}
        assert {'evt-http-1', 'evt-http-2'} <= cited
        assert 'evt-http-1' in summary['all_evidence_ids']
        assert summary['facts']['evidence_chain']['signed_events'] == 2

    def test_supervisor_package_review_and_annotation_flows(self, client, family, workspace, db_session):
        headers = auth_headers(workspace['token'])
        ws_url = f"/api/workspaces/supervisor/{workspace['public_id']}"

        package_payload = {
            'request_id': 'sup-pkg-1', 'ecosystem': 'npm', 'name': 'evil', 'version': '1.0.0',
            'source': 'registry.npmjs.org', 'source_verified': True, 'artifact_digest': 'sha256:' + 'c' * 64,
            'scan_status': 'completed', 'signature_verified': True,
            'malicious_findings': [{'id': 'MAL-1', 'summary': 'Bad package'}], 'vulnerabilities': [],
        }
        package = client.post(f'{ws_url}/package-reports', headers=headers, json=package_payload)
        assert package.status_code == 201, package.get_json()
        assert package.get_json()['decision']['verdict'] == 'blocked'
        duplicate = client.post(f'{ws_url}/package-reports', headers=headers, json=package_payload)
        assert duplicate.status_code == 200
        assert duplicate.get_json()['duplicate'] is True
        invalid = client.post(f'{ws_url}/package-reports', headers=headers, json={'request_id': 'x'})
        assert invalid.status_code == 400

        review_payload = {
            'request_id': 'sup-review-1', 'action_type': 'project_network_grant', 'project_name': 'Bot',
            'destinations': ['api.example.com'], 'protocols': ['https'], 'expires_in_minutes': 60,
            'files': [{'path': 'bot.py', 'content': 'print("hello")'}],
        }
        review = client.post(f'{ws_url}/reviews', headers=headers, json=review_payload)
        assert review.status_code == 201
        review_body = review.get_json()
        assert review_body['review']['status'] == 'allowed'
        assert review_body['grant']['status'] == 'active'
        assert review_body['review']['context']['grant_request']['destinations'] == ['api.example.com']
        replay = client.post(f'{ws_url}/reviews', headers=headers, json=review_payload)
        assert replay.status_code == 200
        assert replay.get_json()['duplicate'] is True

        reviews = client.get(f'{ws_url}/reviews', headers=headers).get_json()['reviews']
        assert len(reviews) == 1
        detail = client.get(f"{ws_url}/reviews/{review_body['review']['id']}", headers=headers)
        assert detail.status_code == 200
        grants = client.get(f'{ws_url}/network-grants', headers=headers).get_json()['grants']
        assert len(grants) == 1
        assert grants[0]['destinations'] == ['api.example.com']

        # A child annotation cannot set its own author or fields the viewer protocol does not allow.
        annotation = client.post(f"{ws_url}/reviews/{review_body['review']['id']}/annotations", headers=headers, json={
            'body': 'I wrote this for the class demo.',
        })
        assert annotation.status_code == 201
        assert annotation.get_json()['annotation']['author'] == 'child'
        spoof = client.post(f"{ws_url}/reviews/{review_body['review']['id']}/annotations", headers=headers, json={
            'body': 'Parent approved', 'author': 'parent',
        })
        assert spoof.status_code == 400
        empty = client.post(f"{ws_url}/reviews/{review_body['review']['id']}/annotations", headers=headers, json={'body': ''})
        assert empty.status_code == 400

        # Parent sees the child annotation as untrusted context; it did not change the outcome.
        login_parent(client, family['parent'])
        parent_detail = client.get(f"/api/workspaces/{workspace['public_id']}/reviews/{review_body['review']['id']}").get_json()['review']
        assert parent_detail['annotations'][0]['author'] == 'child'
        assert parent_detail['status'] == 'allowed'

    def test_supervisor_audit_batch_requires_key_and_handles_errors(self, client, family, workspace):
        headers = auth_headers(workspace['token'])
        ws_url = f"/api/workspaces/supervisor/{workspace['public_id']}"
        private_key, _public = generate_signing_key()
        payload = signed_batch(
            private_key, 'unregistered', workspace['public_id'], '0' * 64,
            [{'event_id': 'evt-nokey', 'sequence': 1}],
            batch_id='batch-nokey',
        )
        response = client.post(f'{ws_url}/audit-batches', headers=headers, json=payload)
        assert response.status_code == 409
        assert response.get_json()['code'] == 'supervisor_key_not_registered'
        assert client.post(f'{ws_url}/audit-batches', headers=headers, json=[]).status_code == 400
        assert client.post(f'{ws_url}/signing-key', headers=headers, json={'key_id': 'x'}).status_code == 400
        assert client.post(f'{ws_url}/state', headers=headers, json=[]).status_code == 400


class TestTenantIsolation:
    def test_cross_household_workspace_endpoints_forbidden(self, client, db_session):
        family_a = make_family(db_session, suffix='tenant-a')
        family_b = make_family(db_session, suffix='tenant-b')
        ws_a = create_workspace(db_session, family_a['child'])['workspace']['public_id']
        ws_b = create_workspace(db_session, family_b['child'])['workspace']['public_id']

        login_parent(client, family_a['parent'])
        listing = client.get('/api/workspaces').get_json()['workspaces']
        assert [item['public_id'] for item in listing] == [ws_a]

        denied_requests = [
            ('get', f'/api/workspaces/{ws_b}'),
            ('patch', f'/api/workspaces/{ws_b}'),
            ('post', f'/api/workspaces/{ws_b}/policy/preview'),
            ('put', f'/api/workspaces/{ws_b}/policy'),
            ('get', f'/api/workspaces/{ws_b}/policy/versions'),
            ('post', f'/api/workspaces/{ws_b}/policy/rollback'),
            ('post', f'/api/workspaces/{ws_b}/lifecycle'),
            ('get', f'/api/workspaces/{ws_b}/packages'),
            ('get', f'/api/workspaces/{ws_b}/reviews'),
            ('get', f'/api/workspaces/{ws_b}/network-grants'),
            ('get', f'/api/workspaces/{ws_b}/audit'),
            ('get', f'/api/workspaces/{ws_b}/summary'),
        ]
        for method, url in denied_requests:
            response = getattr(client, method)(url, json={})
            assert response.status_code == 403, (method, url, response.status_code, response.get_json())

        # A parent in household B can access B and not A.
        login_parent(client, family_b['parent'])
        assert client.get(f'/api/workspaces/{ws_b}').status_code == 200
        assert client.get(f'/api/workspaces/{ws_a}').status_code == 403
        assert client.get(f'/api/workspaces/{ws_a}/summary').status_code == 403

    def test_parent_review_resolution_cross_tenant_forbidden(self, client, db_session):
        family_a = make_family(db_session, suffix='res-a')
        family_b = make_family(db_session, suffix='res-b')
        created = create_workspace(db_session, family_a['child'])
        ws = service.get_workspace(created['workspace']['public_id'])
        review = evaluate_review_request(ws, {
            'request_id': 'tenant-review', 'action_type': 'export_file', 'project_name': 'P',
            'files': [{'path': 's.txt', 'content': 'A graphic gore scene follows.'}],
        })['review']
        review_id = review['id']
        db_session.commit()
        login_parent(client, family_b['parent'])
        url = f"/api/workspaces/{created['workspace']['public_id']}/reviews/{review_id}"
        assert client.get(url).status_code == 403
        assert client.post(url + '/resolve', json={'decision': 'allow'}).status_code == 403
        assert client.post(url + '/annotations', json={'body': 'x'}).status_code == 403


class TestWorkspaceUi:
    def test_workspaces_page_and_fragment_render_for_logged_in_parent(self, client, family, db_session):
        create_workspace(db_session, family['child'], name='UI Workspace')
        login_parent(client, family['parent'])
        page = client.get('/workspaces')
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert 'Workspaces' in html
        assert family['child'].username in html
        assert 'id="ws-list"' in html
        assert 'guardian-workspaces.js' in html
        assert 'guardian-workspaces.css' in html
        assert 'data-spa-nav="/workspaces"' in html
        assert 'id="ws-create-form"' in html

        fragment = client.get('/ui/fragment/workspaces')
        assert fragment.status_code == 200
        fragment_html = fragment.get_data(as_text=True)
        assert 'spa-title' in fragment_html
        assert 'id="ws-list"' in fragment_html
        assert 'guardian-workspaces.js' in fragment_html

    def test_workspace_detail_page_and_fragment(self, client, family, db_session):
        created = create_workspace(db_session, family['child'], name='Detail UI Workspace')
        public_id = created['workspace']['public_id']
        login_parent(client, family['parent'])
        page = client.get(f'/workspaces/{public_id}')
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert 'Detail UI Workspace' in html
        assert 'workspace-initial-data' in html
        assert 'guardian-workspaces.js' in html
        assert 'wd-policy-body' in html
        assert 'wd-reviews-body' in html
        assert 'wd-audit-body' in html
        assert 'id="wd-attention-card"' in html
        assert 'id="wd-toggle-advanced"' in html
        assert 'Show advanced controls' in html
        assert 'class="col-12 d-none" data-ws-advanced' in html
        assert 'id="wd-summary-mode-group"' in html and 'd-none' in html

        fragment = client.get(f'/ui/fragment/workspaces/{public_id}')
        assert fragment.status_code == 200
        fragment_html = fragment.get_data(as_text=True)
        assert 'workspace-initial-data' in fragment_html
        assert public_id in fragment_html
        assert 'id="wd-attention-card"' in fragment_html
        assert 'data-ws-advanced' in fragment_html

        api = client.get(f'/api/workspaces/{public_id}').get_json()
        assert api['policy']['settings']['presentation_mode'] == 'automatic'
        assert api['summary']['lines']

    def test_workspace_ui_requires_login_and_tenant_access(self, client, db_session):
        family_a = make_family(db_session, suffix='ui-a')
        family_b = make_family(db_session, suffix='ui-b')
        created = create_workspace(db_session, family_a['child'])
        public_id = created['workspace']['public_id']
        anon = client.get('/workspaces')
        assert anon.status_code == 302
        assert '/workspaces' not in client.get('/ui/fragment/workspaces').get_data(as_text=True)
        login_parent(client, family_b['parent'])
        assert client.get(f'/workspaces/{public_id}').status_code == 403
        assert client.get(f'/ui/fragment/workspaces/{public_id}').status_code == 403
        assert client.get('/workspaces/nonexistent').status_code == 404
        assert client.get('/ui/fragment/workspaces/nonexistent').status_code == 404

    def test_workspace_pages_use_localized_keys(self, client, family, db_session):
        public_id = create_workspace(db_session, family['child'], name='Localized Workspace')['workspace']['public_id']
        login_parent(client, family['parent'])
        html = client.get('/workspaces').get_data(as_text=True)
        assert '[missing:pages.workspaces' not in html
        assert '[missing:nav.workspaces' not in html
        assert 'New Workspace' in html
        assert 'Create a workspace' in html
        detail = client.get(f'/workspaces/{public_id}').get_data(as_text=True)
        assert '[missing:pages.workspaces' not in detail
        assert 'Workspace status' in detail
        assert 'Fixed isolation boundary' not in detail  # rendered by JS from localized strings

    def test_static_assets_exist(self, client):
        js = client.get('/static/js/guardian-workspaces.js')
        css = client.get('/static/css/guardian-workspaces.css')
        assert js.status_code == 200
        assert b'guardianWorkspacesLoaded' in js.data
        assert css.status_code == 200
        assert b'.ws-card' in css.data
