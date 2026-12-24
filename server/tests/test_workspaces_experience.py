"""Tests for policy layers, backups, security lab and display sessions."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from src.models import HouseholdParentMembership, ParentAccount
from src.models.workspace import (
    WorkspaceDisplaySession,
    WorkspacePolicyLayer,
    WorkspacePolicyVersion,
    WorkspaceSecurityLab,
    WorkspaceSnapshot,
)
from src.workspaces import backups, display, layers, security_lab, service
from src.workspaces.audit import list_audit_events
from src.workspaces.errors import (
    PolicyBoundaryError,
    WorkspaceConflict,
    WorkspaceNotFound,
    WorkspaceValidationError,
)
from src.workspaces.policy import (
    default_policy,
    extract_policy_patch,
    normalize_policy,
    preview_policy,
    prune_policy_patch,
    resolve_policy,
)
from src.workspaces.security import sha256_hex, utc_now

from workspace_test_utils import (
    auth_headers,
    create_workspace,
    login_parent,
    make_family,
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


def _fresh_workspace(db_session, public_id):
    db_session.expire_all()
    return service.get_workspace(public_id)


def _audit_events(db_session, public_id):
    db_session.expire_all()
    return list_audit_events(service.get_workspace(public_id), limit=1000)


def _limited_parent(db_session, household):
    parent = ParentAccount(email=f'limited-{household.id}@example.com', name='Limited Parent')
    db_session.add(parent)
    db_session.flush()
    db_session.add(HouseholdParentMembership(
        household_id=household.id,
        parent_account_id=parent.id,
        permissions_json={},
    ))
    db_session.commit()
    return parent


def _mark_running(client, db_session, public_id, supervisor_token):
    response = client.post(
        f'/api/workspaces/supervisor/{public_id}/state',
        headers=auth_headers(supervisor_token),
        json={
            'state': 'running',
            'state_detail': 'ready',
            'desired_revision': 1,
            'supervisor_id': 'test-supervisor',
        },
    )
    assert response.status_code == 200, response.get_json()
    db_session.expire_all()
    return response.get_json()['workspace']


def _snapshot_payload(file_name='projects-1.tar', sha256=None, **snapshot_overrides):
    snapshot = {
        'file': file_name,
        'sha256': sha256 or 'a' * 64,
        'bytes': 2048,
        'source_bytes': 1024,
        'files': 7,
    }
    snapshot.update(snapshot_overrides)
    return {'reason': 'manual', 'snapshot': snapshot}


def _running_workspace(client, db_session, child, name='Running Workspace'):
    created = create_workspace(db_session, child, name=name)
    public_id = created['workspace']['public_id']
    token = created['supervisor_token']
    _mark_running(client, db_session, public_id, token)
    return public_id, token


class TestPolicyLayers:
    def test_household_layer_create_update_conflict_preview_and_audit(
        self, client, family, db_session,
    ):
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        household_id = family['household'].id
        login_parent(client, family['parent'])

        created = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'presentation_mode': 'guided'},
            'note': 'family default',
        })
        assert created.status_code == 200
        body = created.get_json()
        assert body['success'] is True
        assert body['changed'] is True
        layer = body['layer']
        assert isinstance(layer['id'], int)
        assert layer['scope'] == 'household'
        assert layer['target_id'] == household_id
        assert layer['settings'] == {'presentation_mode': 'guided'}
        assert layer['version'] == 1
        assert layer['note'] == 'family default'
        assert layer['updated_by'] == 'parent'
        layer_id = layer['id']

        updated = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'network': {'web_enabled': False}},
            'expected_version': 1,
        })
        assert updated.status_code == 200
        updated_data = updated.get_json()
        assert updated_data['changed'] is True
        assert updated_data['layer']['version'] == 2
        assert updated_data['layer']['settings'] == {
            'presentation_mode': 'guided',
            'network': {'web_enabled': False},
        }

        conflict = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'audit': {'retention_days': 30}},
            'expected_version': 1,
        })
        assert conflict.status_code == 409
        conflict_data = conflict.get_json()
        assert conflict_data['success'] is False
        assert conflict_data['code'] == 'policy_layer_version_conflict'
        assert conflict_data['details']['current_version'] == 2

        listing = client.get(f'/api/workspaces/policy-layers?household_id={household_id}')
        assert listing.status_code == 200
        listed_layers = listing.get_json()['layers']
        assert len(listed_layers) == 1
        assert listed_layers[0]['version'] == 2

        events = [event for event in _audit_events(db_session, public_id)
                  if event['action'] == 'policy_layer.update']
        assert len(events) == 2
        first, second = events
        assert first['event_type'] == 'policy'
        assert first['origin'] == 'guardian'
        assert first['actor'] == 'parent'
        assert first['outcome'] == 'applied'
        assert first['rule_id'] == 'household_policy_layer'
        assert first['data']['layer_scope'] == 'household'
        assert first['data']['layer_target_id'] == household_id
        assert first['data']['layer_version'] == 1
        assert first['data']['settings'] == {'presentation_mode': 'guided'}
        assert second['data']['layer_version'] == 2
        assert second['data']['previous_version'] == 1
        assert second['data']['settings'] == {
            'presentation_mode': 'guided',
            'network': {'web_enabled': False},
        }

    def test_policy_layer_preview_endpoint(self, client, family, db_session):
        household_id = family['household'].id
        login_parent(client, family['parent'])
        created = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'presentation_mode': 'guided'},
        })
        assert created.status_code == 200
        layer_id = created.get_json()['layer']['id']

        preview = client.post('/api/workspaces/policy-layers/preview', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'network': {'web_enabled': False}},
        })
        assert preview.status_code == 200
        preview_data = preview.get_json()['preview']
        assert preview_data['changed'] is True
        assert preview_data['settings']['presentation_mode'] == 'guided'
        assert preview_data['settings']['network']['web_enabled'] is False
        assert {change['path'] for change in preview_data['changes']} == {
            'presentation_mode', 'network.web_enabled',
        }
        assert preview_data['effects']
        assert preview_data['existing']['id'] == layer_id
        assert preview_data['boundary']['host_device_access'] is False

    def test_layer_precedence_workspace_override_and_partial_create_policy(
        self, client, family, db_session,
    ):
        household_id = family['household'].id
        child_id = family['child'].id
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        login_parent(client, family['parent'])

        household_layer = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {
                'presentation_mode': 'guided',
                'network': {'web_enabled': False},
                'backups': {'enabled': True},
            },
        })
        assert household_layer.status_code == 200
        child_layer = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'child',
            'target_id': child_id,
            'settings': {'presentation_mode': 'technical'},
        })
        assert child_layer.status_code == 200
        assert child_layer.get_json()['layer']['target_id'] == child_id
        assert child_layer.get_json()['layer']['scope'] == 'child'

        filtered = client.get(
            f'/api/workspaces/policy-layers?household_id={household_id}&child_id={child_id}'
        )
        assert filtered.status_code == 200
        assert [layer['scope'] for layer in filtered.get_json()['layers']] == [
            'child', 'household',
        ]

        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        settings = detail['policy']['settings']
        assert settings['presentation_mode'] == 'technical'
        assert settings['network']['web_enabled'] is False
        assert settings['network']['allow_project_grants'] is True
        assert settings['backups'] == {'enabled': True, 'interval_minutes': 60, 'keep': 3}
        assert detail['policy_layers']['household']['settings'] == {
            'presentation_mode': 'guided',
            'network': {'web_enabled': False},
            'backups': {'enabled': True},
        }
        assert detail['policy_layers']['child']['settings'] == {
            'presentation_mode': 'technical',
        }
        assert detail['policy_layers']['child']['target_id'] == child_id
        assert detail['backups']['schedule'] == {
            'enabled': True, 'interval_minutes': 60, 'keep': 3,
        }
        row = _fresh_workspace(db_session, public_id)
        assert service.current_policy_settings(row) == settings

        # Workspace policy overrides the child layer.
        applied = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'presentation_mode': 'guided'},
            'expected_version': 1,
        })
        assert applied.status_code == 200
        assert applied.get_json()['policy']['version'] == 2
        assert applied.get_json()['policy']['settings']['presentation_mode'] == 'guided'
        row = _fresh_workspace(db_session, public_id)
        assert service.current_policy_settings(row)['presentation_mode'] == 'guided'
        assert row.policies[-1].overrides_json == {'presentation_mode': 'guided'}

        # Creating a workspace with a partial policy respects layers and defaults.
        created = client.post('/api/workspaces', json={
            'managed_user_id': child_id,
            'name': 'Partial Policy Workspace',
            'policy': {
                'presentation_mode': 'automatic',
                'backups': {'interval_minutes': 30},
            },
        })
        assert created.status_code == 201
        created_data = created.get_json()
        created_policy = created_data['workspace']['policy']
        assert created_policy['version'] == 1
        assert created_policy['source'] == 'initial'
        created_settings = created_policy['settings']
        assert created_settings['presentation_mode'] == 'automatic'
        assert created_settings['network']['web_enabled'] is False
        assert created_settings['backups'] == {
            'enabled': True, 'interval_minutes': 30, 'keep': 3,
        }
        second_public_id = created_data['workspace']['public_id']
        second_row = _fresh_workspace(db_session, second_public_id)
        initial_version = WorkspacePolicyVersion.query.filter_by(
            workspace_id=second_row.id, version=1,
        ).one()
        assert initial_version.overrides_json == {
            'presentation_mode': 'automatic',
            'backups': {'interval_minutes': 30},
        }
        second_detail = client.get(f'/api/workspaces/{second_public_id}').get_json()
        assert second_detail['policy']['settings']['presentation_mode'] == 'automatic'
        assert second_detail['backups']['schedule']['interval_minutes'] == 30
        created_event = next(
            event for event in _audit_events(db_session, second_public_id)
            if event['event_type'] == 'workspace_created'
        )
        assert created_event['data']['workspace_overrides'] == ['backups', 'presentation_mode']

    def test_layer_update_changes_existing_workspaces_effective_settings_and_audit(
        self, client, family, db_session,
    ):
        household_id = family['household'].id
        ws_a = create_workspace(db_session, family['child'])['workspace']['public_id']
        ws_b = create_workspace(db_session, family['child'], name='Second')['workspace']['public_id']
        login_parent(client, family['parent'])

        created = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'presentation_mode': 'guided'},
        })
        assert created.status_code == 200
        for public_id in (ws_a, ws_b):
            detail = client.get(f'/api/workspaces/{public_id}').get_json()
            assert detail['policy']['settings']['presentation_mode'] == 'guided'
            assert detail['policy_version'] == 1

        updated = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'backups': {'enabled': True}},
            'expected_version': 1,
        })
        assert updated.status_code == 200
        assert updated.get_json()['layer']['version'] == 2

        for public_id in (ws_a, ws_b):
            detail = client.get(f'/api/workspaces/{public_id}').get_json()
            settings = detail['policy']['settings']
            assert settings['presentation_mode'] == 'guided'
            assert settings['backups']['enabled'] is True
            assert detail['policy_version'] == 1
            events = [event for event in _audit_events(db_session, public_id)
                      if event['action'] == 'policy_layer.update']
            assert len(events) == 2
            assert events[-1]['data']['layer_version'] == 2
            assert events[-1]['data']['settings'] == {
                'presentation_mode': 'guided',
                'backups': {'enabled': True},
            }
            assert events[-1]['policy_version'] == 1

    def test_layer_delete_returns_previous_and_resets_effective_policy(
        self, client, family, db_session,
    ):
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        household_id = family['household'].id
        child_id = family['child'].id
        login_parent(client, family['parent'])

        household = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'presentation_mode': 'guided'},
        })
        assert household.status_code == 200
        household_layer_id = household.get_json()['layer']['id']
        child = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'child',
            'target_id': child_id,
            'settings': {'presentation_mode': 'technical'},
        })
        assert child.status_code == 200
        child_layer_id = child.get_json()['layer']['id']

        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['policy']['settings']['presentation_mode'] == 'technical'

        deleted = client.delete(f'/api/workspaces/policy-layers/{child_layer_id}')
        assert deleted.status_code == 200
        deleted_data = deleted.get_json()
        assert deleted_data['success'] is True
        assert deleted_data['deleted']['id'] == child_layer_id
        assert deleted_data['deleted']['scope'] == 'child'
        assert deleted_data['deleted']['target_id'] == child_id
        assert deleted_data['deleted']['settings'] == {'presentation_mode': 'technical'}
        assert deleted_data['deleted']['version'] == 1

        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['policy']['settings']['presentation_mode'] == 'guided'
        assert detail['policy_layers']['child']['settings'] == {}
        assert detail['policy_layers']['child']['version'] is None
        assert detail['policy_layers']['child']['id'] is None
        row = _fresh_workspace(db_session, public_id)
        assert service.current_policy_settings(row)['presentation_mode'] == 'guided'

        delete_events = [event for event in _audit_events(db_session, public_id)
                         if event['action'] == 'policy_layer.delete']
        assert len(delete_events) == 1
        assert delete_events[0]['outcome'] == 'deleted'
        assert delete_events[0]['data']['layer_scope'] == 'child'
        assert delete_events[0]['data']['previous_settings'] == {
            'presentation_mode': 'technical',
        }
        assert delete_events[0]['data']['previous_version'] == 1

        deleted_household = client.delete(f'/api/workspaces/policy-layers/{household_layer_id}')
        assert deleted_household.status_code == 200
        assert deleted_household.get_json()['deleted']['settings'] == {
            'presentation_mode': 'guided',
        }
        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['policy']['settings']['presentation_mode'] == 'automatic'
        assert detail['policy']['settings']['backups'] == {
            'enabled': False, 'interval_minutes': 60, 'keep': 3,
        }
        assert detail['policy_layers']['household']['settings'] == {}
        row = _fresh_workspace(db_session, public_id)
        assert service.current_policy_settings(row)['presentation_mode'] == 'automatic'

        assert client.delete(f'/api/workspaces/policy-layers/{child_layer_id}').status_code == 404

    @pytest.mark.parametrize('settings,code', [
        ({'extra': 1}, 'unknown_policy_setting'),
        ({'backups': {'nope': True}}, 'unknown_policy_setting'),
        ({'presentation_mode': 'expert'}, 'invalid_policy'),
        ({'audit': {'retention_days': 3}}, 'invalid_policy'),
        ({'backups': {'enabled': 'yes'}}, 'invalid_policy'),
        ({'backups': {'interval_minutes': 14}}, 'invalid_policy'),
        ({'backups': {'interval_minutes': 1441}}, 'invalid_policy'),
        ({'backups': {'keep': 0}}, 'invalid_policy'),
        ({'backups': {'keep': 11}}, 'invalid_policy'),
        ({'host_access': True}, 'isolation_boundary_fixed'),
        ({'network': {'lan_access': True}}, 'isolation_boundary_fixed'),
        ({'backups': {'lan_access': True}}, 'isolation_boundary_fixed'),
    ])
    def test_policy_layer_invalid_settings_rejected(
        self, client, family, db_session, settings, code,
    ):
        login_parent(client, family['parent'])
        response = client.put('/api/workspaces/policy-layers', json={
            'household_id': family['household'].id,
            'scope': 'household',
            'settings': settings,
        })
        assert response.status_code == 400
        data = response.get_json()
        assert data['success'] is False
        assert data['code'] == code
        assert WorkspacePolicyLayer.query.count() == 0

    def test_policy_layer_malformed_requests_rejected(self, client, family, db_session):
        login_parent(client, family['parent'])
        household_id = family['household'].id
        child_id = family['child'].id
        cases = [
            ({}, 'invalid_policy_layer'),
            ({'household_id': 'x', 'scope': 'household', 'settings': {}}, 'invalid_policy_layer'),
            ({'household_id': True, 'scope': 'household', 'settings': {}}, 'invalid_policy_layer'),
            ({'household_id': household_id, 'scope': 'bogus', 'settings': {}}, 'invalid_policy_layer'),
            ({
                'household_id': household_id, 'scope': 'household',
                'target_id': household_id + 1, 'settings': {},
            }, 'invalid_policy_layer'),
            ({'household_id': household_id, 'scope': 'household', 'settings': []}, 'invalid_policy_layer'),
            ({'household_id': household_id, 'scope': 'child', 'settings': {}}, 'invalid_policy_layer'),
            ({
                'household_id': household_id, 'scope': 'household',
                'settings': {}, 'unexpected': 1,
            }, 'invalid_request'),
            ({
                'household_id': household_id, 'scope': 'household',
                'settings': {}, 'expected_version': '1',
            }, 'invalid_policy_layer'),
            ({
                'household_id': household_id, 'scope': 'child', 'target_id': child_id,
                'settings': {}, 'expected_version': True,
            }, 'invalid_policy_layer'),
        ]
        for payload, code in cases:
            response = client.put('/api/workspaces/policy-layers', json=payload)
            assert response.status_code == 400, (payload, response.get_json())
            assert response.get_json()['code'] == code, payload

        bad_json = client.put(
            '/api/workspaces/policy-layers', data='{', content_type='application/json',
        )
        assert bad_json.status_code == 400
        assert bad_json.get_json()['code'] == 'invalid_request'
        list_body = client.post('/api/workspaces/policy-layers', json=[])
        assert list_body.status_code == 400
        assert list_body.get_json()['code'] == 'invalid_request'
        preview_missing = client.post('/api/workspaces/policy-layers/preview', json={
            'household_id': household_id, 'scope': 'household',
        })
        assert preview_missing.status_code == 400
        assert preview_missing.get_json()['code'] == 'invalid_policy_layer'
        assert client.get('/api/workspaces/policy-layers?household_id=abc').status_code == 400
        assert client.get(
            f'/api/workspaces/policy-layers?household_id={household_id}&child_id=abc'
        ).status_code == 400

    def test_child_layer_target_must_belong_to_household(self, client, db_session):
        family_a = make_family(db_session, suffix='target-a')
        family_b = make_family(db_session, suffix='target-b')
        household_a = family_a['household'].id
        login_parent(client, family_a['parent'])
        wrong_child = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_a,
            'scope': 'child',
            'target_id': family_b['child'].id,
            'settings': {'presentation_mode': 'guided'},
        })
        assert wrong_child.status_code == 404, wrong_child.get_json()
        assert wrong_child.get_json()['code'] == 'not_found'
        missing_child = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_a,
            'scope': 'child',
            'target_id': 999999,
            'settings': {'presentation_mode': 'guided'},
        })
        assert missing_child.status_code == 404, missing_child.get_json()
        assert missing_child.get_json()['code'] == 'not_found'
        listing = client.get(
            f'/api/workspaces/policy-layers?household_id={household_a}'
            f"&child_id={family_b['child'].id}"
        )
        assert listing.status_code == 404

    def test_layer_tenant_isolation_and_local_admin(self, client, db_session):
        family_a = make_family(db_session, suffix='layer-a')
        family_b = make_family(db_session, suffix='layer-b')
        household_a, household_b = family_a['household'].id, family_b['household'].id
        child_a = family_a['child'].id
        create_workspace(db_session, family_a['child'])

        login_parent(client, family_a['parent'])
        created = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_a,
            'scope': 'household',
            'settings': {'presentation_mode': 'guided'},
        })
        assert created.status_code == 200
        layer_a_id = created.get_json()['layer']['id']

        login_parent(client, family_b['parent'])
        assert client.get(
            f'/api/workspaces/policy-layers?household_id={household_a}'
        ).status_code == 403
        assert client.put('/api/workspaces/policy-layers', json={
            'household_id': household_a,
            'scope': 'household',
            'settings': {'presentation_mode': 'technical'},
        }).status_code == 403
        assert client.post('/api/workspaces/policy-layers/preview', json={
            'household_id': household_a,
            'scope': 'household',
            'settings': {'presentation_mode': 'technical'},
        }).status_code == 403
        assert client.delete(f'/api/workspaces/policy-layers/{layer_a_id}').status_code == 403
        own = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_b,
            'scope': 'household',
            'settings': {'presentation_mode': 'technical'},
        })
        assert own.status_code == 200

        # No concrete parent identity behaves as the single-tenant local admin.
        with client.session_transaction() as sess:
            sess['logged_in'] = True
            sess.pop('parent_account_id', None)
        assert client.get(
            f'/api/workspaces/policy-layers?household_id={household_a}'
        ).status_code == 200
        update = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_a,
            'scope': 'household',
            'settings': {'backups': {'enabled': True}},
            'expected_version': 1,
        })
        assert update.status_code == 200
        assert update.get_json()['layer']['version'] == 2
        child_layer = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_a,
            'scope': 'child',
            'target_id': child_a,
            'settings': {'audit': {'retention_days': 30}},
        })
        assert child_layer.status_code == 200
        assert child_layer.get_json()['layer']['target_id'] == child_a
        filtered = client.get(
            f'/api/workspaces/policy-layers?household_id={household_a}&child_id={child_a}'
        )
        assert filtered.status_code == 200
        assert [layer['scope'] for layer in filtered.get_json()['layers']] == [
            'child', 'household',
        ]
        assert client.get('/api/workspaces/policy-layers').status_code == 400

    def test_workspace_override_survives_layer_change_and_rollback(
        self, client, family, db_session,
    ):
        household_id = family['household'].id
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        login_parent(client, family['parent'])

        applied = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'presentation_mode': 'technical'},
            'expected_version': 1,
        })
        assert applied.status_code == 200
        assert applied.get_json()['policy']['version'] == 2

        layer = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {
                'presentation_mode': 'guided',
                'backups': {'enabled': True},
            },
        })
        assert layer.status_code == 200
        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['policy']['settings']['presentation_mode'] == 'technical'
        assert detail['policy']['settings']['backups']['enabled'] is True

        next_change = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'backups': {'keep': 5}},
            'expected_version': 2,
        })
        assert next_change.status_code == 200
        assert next_change.get_json()['policy']['version'] == 3
        row = _fresh_workspace(db_session, public_id)
        version3 = WorkspacePolicyVersion.query.filter_by(
            workspace_id=row.id, version=3,
        ).one()
        assert version3.overrides_json == {
            'presentation_mode': 'technical',
            'backups': {'keep': 5},
        }
        assert service.current_policy_settings(row)['backups']['keep'] == 5

        rollback = client.post(f'/api/workspaces/{public_id}/policy/rollback', json={
            'target_version': 2,
        })
        assert rollback.status_code == 200
        rollback_policy = rollback.get_json()['policy']
        assert rollback_policy['version'] == 4
        assert rollback_policy['settings']['presentation_mode'] == 'technical'
        assert rollback_policy['settings']['backups'] == {
            'enabled': True, 'interval_minutes': 60, 'keep': 3,
        }
        row = _fresh_workspace(db_session, public_id)
        version4 = WorkspacePolicyVersion.query.filter_by(
            workspace_id=row.id, version=4,
        ).one()
        assert version4.overrides_json == {'presentation_mode': 'technical'}

        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        household_layer_id = detail['policy_layers']['household']['id']
        deleted = client.delete(f'/api/workspaces/policy-layers/{household_layer_id}')
        assert deleted.status_code == 200

        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        # The workspace override survives the household layer going away.
        assert detail['policy']['settings']['presentation_mode'] == 'technical'
        assert detail['policy']['settings']['backups']['enabled'] is False
        row = _fresh_workspace(db_session, public_id)
        assert service.current_policy_settings(row)['presentation_mode'] == 'technical'

    def test_apply_setting_back_to_inherited_value_removes_override(
        self, client, family, db_session,
    ):
        household_id = family['household'].id
        public_id = create_workspace(db_session, family['child'])['workspace']['public_id']
        login_parent(client, family['parent'])
        layer = client.put('/api/workspaces/policy-layers', json={
            'household_id': household_id,
            'scope': 'household',
            'settings': {'presentation_mode': 'guided'},
        })
        assert layer.status_code == 200
        layer_id = layer.get_json()['layer']['id']

        override = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'presentation_mode': 'technical'},
            'expected_version': 1,
        })
        assert override.status_code == 200
        row = _fresh_workspace(db_session, public_id)
        version2 = WorkspacePolicyVersion.query.filter_by(
            workspace_id=row.id, version=2,
        ).one()
        assert version2.overrides_json == {'presentation_mode': 'technical'}
        assert service.current_policy_settings(row)['presentation_mode'] == 'technical'

        reset = client.put(f'/api/workspaces/{public_id}/policy', json={
            'settings': {'presentation_mode': 'guided'},
            'expected_version': 2,
        })
        assert reset.status_code == 200
        reset_policy = reset.get_json()['policy']
        assert reset_policy['version'] == 3
        assert reset_policy['settings']['presentation_mode'] == 'guided'
        row = _fresh_workspace(db_session, public_id)
        version3 = WorkspacePolicyVersion.query.filter_by(
            workspace_id=row.id, version=3,
        ).one()
        assert version3.overrides_json == {}
        assert service.current_policy_settings(row)['presentation_mode'] == 'guided'

        deleted = client.delete(f'/api/workspaces/policy-layers/{layer_id}')
        assert deleted.status_code == 200
        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['policy']['settings']['presentation_mode'] == 'automatic'

    def test_layer_helpers_and_effective_default_for_layers(self, db_session):
        assert layers._get_path({'a': {'b': 1}}, 'a.b') == 1
        assert layers._get_path({'a': {}}, 'a.b', 'fallback') == 'fallback'
        updated = {'a': {'b': 1}}
        layers._set_path(updated, 'a.c', 2)
        assert updated == {'a': {'b': 1, 'c': 2}}
        layers._delete_path(updated, 'a.c')
        layers._delete_path(updated, 'a.b')
        assert updated == {}
        family = make_family(db_session, suffix='helpers')
        effective = layers.effective_default_for_layers(
            family['household'].id, family['child'].id,
            overrides={'presentation_mode': 'technical'},
        )
        assert effective['presentation_mode'] == 'technical'
        assert effective['backups'] == {
            'enabled': False, 'interval_minutes': 60, 'keep': 3,
        }


class TestBackupPolicyHelpers:
    def test_backups_defaults_bounds_and_types(self):
        assert default_policy()['backups'] == {
            'enabled': False, 'interval_minutes': 60, 'keep': 3,
        }
        assert normalize_policy({'backups': {'enabled': True}})['backups'] == {
            'enabled': True, 'interval_minutes': 60, 'keep': 3,
        }
        assert normalize_policy(
            {'backups': {'interval_minutes': 15, 'keep': 1}}
        )['backups']['interval_minutes'] == 15
        assert normalize_policy(
            {'backups': {'interval_minutes': 1440, 'keep': 10}}
        )['backups'] == {'enabled': False, 'interval_minutes': 1440, 'keep': 10}
        assert normalize_policy({'backups': {'enabled': False}})['backups']['enabled'] is False

    @pytest.mark.parametrize('patch,code', [
        ({'backups': {'enabled': 1}}, 'invalid_policy'),
        ({'backups': {'enabled': 'true'}}, 'invalid_policy'),
        ({'backups': {'interval_minutes': 14}}, 'invalid_policy'),
        ({'backups': {'interval_minutes': 1441}}, 'invalid_policy'),
        ({'backups': {'interval_minutes': True}}, 'invalid_policy'),
        ({'backups': {'interval_minutes': '60'}}, 'invalid_policy'),
        ({'backups': {'keep': 0}}, 'invalid_policy'),
        ({'backups': {'keep': 11}}, 'invalid_policy'),
        ({'backups': {'keep': False}}, 'invalid_policy'),
        ({'backups': 'yes'}, 'invalid_policy'),
        ({'backups': {'unknown': True}}, 'unknown_policy_setting'),
        ({'backups': {'lan_access': True}}, 'isolation_boundary_fixed'),
    ])
    def test_backups_invalid_settings(self, patch, code):
        with pytest.raises(WorkspaceValidationError) as exc:
            normalize_policy(patch)
        assert exc.value.code == code

    def test_backups_preview_effects_and_layer_resolution(self):
        preview = preview_policy(default_policy(), {
            'backups': {'enabled': True, 'interval_minutes': 30, 'keep': 5},
        })
        assert preview['changed'] is True
        changes = {change['path']: change for change in preview['changes']}
        assert set(changes) == {
            'backups.enabled', 'backups.interval_minutes', 'backups.keep',
        }
        assert all(change['effect'] for change in changes.values())
        assert preview['settings']['backups'] == {
            'enabled': True, 'interval_minutes': 30, 'keep': 5,
        }
        resolved = resolve_policy([
            {'backups': {'enabled': True}},
            {'backups': {'keep': 5}},
            {'presentation_mode': 'technical'},
        ])
        assert resolved['backups'] == {
            'enabled': True, 'interval_minutes': 60, 'keep': 5,
        }
        assert resolved['presentation_mode'] == 'technical'

    def test_backups_extract_and_prune_helpers(self):
        patch = extract_policy_patch({
            'backups': {'enabled': True},
            'network': {'web_enabled': False},
        })
        assert patch == {
            'backups': {'enabled': True},
            'network': {'web_enabled': False},
        }
        assert extract_policy_patch({'backups': {'keep': 5}}) == {
            'backups': {'keep': 5},
        }
        with pytest.raises(PolicyBoundaryError):
            extract_policy_patch({'host_access': True})
        with pytest.raises(WorkspaceValidationError) as exc:
            extract_policy_patch({'backups': {'unknown': True}})
        assert exc.value.code == 'unknown_policy_setting'

        base = default_policy()
        pruned = prune_policy_patch({
            'presentation_mode': 'automatic',
            'backups': {'enabled': False, 'interval_minutes': 30, 'keep': 3},
            'network': {'web_enabled': False},
        }, base)
        assert pruned == {
            'backups': {'interval_minutes': 30},
            'network': {'web_enabled': False},
        }
        assert prune_policy_patch({'backups': {'enabled': False}}, base) == {}
        assert prune_policy_patch({'backups': {}}, base) == {}


class TestBackupsWorkflow:
    def test_supervisor_snapshot_report_duplicate_conflict_and_audit(
        self, client, family, workspace, db_session,
    ):
        url = f"/api/workspaces/supervisor/{workspace['public_id']}/snapshots"
        headers = auth_headers(workspace['token'])
        payload = _snapshot_payload(
            'projects-2026.tar.gz',
            bytes=4096,
            source_bytes=2048,
            files=12,
            created_at='2026-01-02T03:04:05Z',
        )
        payload['request_id'] = 'snap-request-1'

        created = client.post(url, headers=headers, json=payload)
        assert created.status_code == 201
        body = created.get_json()
        assert body['success'] is True
        assert body['duplicate'] is False
        snapshot = body['snapshot']
        assert isinstance(snapshot['id'], int)
        assert snapshot['file_name'] == 'projects-2026.tar.gz'
        assert snapshot['sha256'] == 'a' * 64
        assert snapshot['bytes'] == 4096
        assert snapshot['source_bytes'] == 2048
        assert snapshot['files'] == 12
        assert snapshot['reason'] == 'manual'
        assert snapshot['request_id'] == 'snap-request-1'
        assert snapshot['created_by'] == 'supervisor'
        assert snapshot['created_at'] == '2026-01-02T03:04:05Z'
        assert WorkspaceSnapshot.query.count() == 1

        events = [event for event in _audit_events(db_session, workspace['public_id'])
                  if event['event_type'] == 'backup']
        snapshot_events = [event for event in events if event['action'] == 'backup.snapshot']
        assert len(snapshot_events) == 1
        event = snapshot_events[0]
        assert event['origin'] == 'guardian'
        assert event['actor'] == 'supervisor'
        assert event['outcome'] == 'recorded'
        assert event['target'] == 'projects-2026.tar.gz'
        assert event['rule_id'] == 'manual'
        assert event['data']['snapshot_id'] == snapshot['id']
        assert event['data']['sha256'] == 'a' * 64
        assert event['data']['request_id'] == 'snap-request-1'

        duplicate = client.post(url, headers=headers, json=payload)
        assert duplicate.status_code == 200
        duplicate_body = duplicate.get_json()
        assert duplicate_body['duplicate'] is True
        assert duplicate_body['snapshot']['id'] == snapshot['id']
        db_session.expire_all()
        assert WorkspaceSnapshot.query.count() == 1
        assert len([
            event for event in _audit_events(db_session, workspace['public_id'])
            if event['action'] == 'backup.snapshot'
        ]) == 1

        conflict_payload = _snapshot_payload('projects-2026.tar.gz', sha256='b' * 64)
        conflict = client.post(url, headers=headers, json=conflict_payload)
        assert conflict.status_code == 409
        conflict_body = conflict.get_json()
        assert conflict_body['success'] is False
        assert conflict_body['code'] == 'snapshot_file_conflict'

        second_file = _snapshot_payload('projects-2026-copy.tar.gz')
        second = client.post(url, headers=headers, json=second_file)
        assert second.status_code == 201
        assert second.get_json()['duplicate'] is False
        db_session.expire_all()
        assert WorkspaceSnapshot.query.count() == 2

    @pytest.mark.parametrize('payload', [
        {'reason': 'manual', 'snapshot': {'file': '../escape.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'dir/escape.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'dir\\escape.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': '.hidden.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'a' * 256, 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'A' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'abc',
                                          'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                          'bytes': -1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                          'bytes': True, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1.5}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1,
                                          'extra': True}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1}},
        {'reason': 'Bad Reason', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                              'bytes': 1, 'source_bytes': 1, 'files': 1}},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1,
                                          'created_at': '2026-01-01T00:00:00'}},
        {'reason': 'manual', 'snapshot': 'not-an-object'},
        {'reason': 'manual', 'snapshot': {'file': 'ok.tar', 'sha256': 'a' * 64,
                                          'bytes': 1, 'source_bytes': 1, 'files': 1},
         'unexpected': True},
        {'reason': 'manual'},
    ])
    def test_supervisor_snapshot_validation(self, client, workspace, payload):
        response = client.post(
            f"/api/workspaces/supervisor/{workspace['public_id']}/snapshots",
            headers=auth_headers(workspace['token']),
            json=payload,
        )
        assert response.status_code == 400, (payload, response.get_json())
        data = response.get_json()
        assert data['success'] is False
        assert data['code'] == 'invalid_backup'
        assert WorkspaceSnapshot.query.count() == 0

    def test_supervisor_snapshot_malformed_body(self, client, workspace):
        url = f"/api/workspaces/supervisor/{workspace['public_id']}/snapshots"
        headers = auth_headers(workspace['token'])
        assert client.post(
            url, headers=headers, data='{', content_type='application/json',
        ).get_json()['code'] == 'invalid_request'
        assert client.post(url, headers=headers, json=[]).status_code == 400

    def test_parent_backups_view_actions_and_supervisor_bootstrap(
        self, client, family, db_session,
    ):
        created = create_workspace(db_session, family['child'], policy={
            'backups': {'enabled': True, 'interval_minutes': 30, 'keep': 2},
        })
        public_id = created['workspace']['public_id']
        supervisor_token = created['supervisor_token']
        login_parent(client, family['parent'])

        view = client.get(f'/api/workspaces/{public_id}/backups')
        assert view.status_code == 200
        view_data = view.get_json()
        assert view_data['success'] is True
        assert view_data['snapshots'] == []
        assert view_data['actions'] == []
        assert view_data['pending_actions'] == []
        assert view_data['schedule'] == {
            'enabled': True, 'interval_minutes': 30, 'keep': 2,
        }
        assert 'project files only' in view_data['note']

        requested = client.post(f'/api/workspaces/{public_id}/backups/actions', json={
            'kind': 'backup',
            'note': 'Before a big change',
        })
        assert requested.status_code == 201
        action = requested.get_json()['action']
        assert action['request_id'].startswith('bak_')
        assert action['kind'] == 'backup'
        assert action['status'] == 'pending'
        assert action['note'] == 'Before a big change'
        assert action['requested_by'] == 'parent'
        assert action['snapshot_id'] is None
        assert action['snapshot_file'] is None
        assert action['completed_at'] is None
        request_id = action['request_id']

        view = client.get(f'/api/workspaces/{public_id}/backups').get_json()
        assert len(view['actions']) == 1
        assert view['actions'][0]['request_id'] == request_id
        assert len(view['pending_actions']) == 1
        pending = view['pending_actions'][0]
        assert pending['id'] == action['id']
        assert pending['request_id'] == request_id
        assert pending['kind'] == 'backup'
        assert pending['snapshot_file'] is None
        assert pending['note'] == 'Before a big change'

        state = client.get(
            f'/api/workspaces/supervisor/{public_id}/state',
            headers=auth_headers(supervisor_token),
        ).get_json()['state']
        assert state['backup_schedule'] == {
            'enabled': True, 'interval_minutes': 30, 'keep': 2,
        }
        assert state['policy']['backups'] == state['backup_schedule']
        assert state['backup_actions'] == [pending]

        events = [event for event in _audit_events(db_session, public_id)
                  if event['action'] == 'backup.request']
        assert len(events) == 1
        assert events[0]['event_type'] == 'backup'
        assert events[0]['actor'] == 'parent'
        assert events[0]['outcome'] == 'requested'
        assert events[0]['data']['request_id'] == request_id
        assert events[0]['data']['kind'] == 'backup'
        assert events[0]['data']['note'] == 'Before a big change'

        # A snapshot reported by the supervisor appears in the parent view and detail.
        reported = client.post(
            f'/api/workspaces/supervisor/{public_id}/snapshots',
            headers=auth_headers(supervisor_token),
            json=_snapshot_payload('baseline.tar'),
        )
        assert reported.status_code == 201
        snapshot_id = reported.get_json()['snapshot']['id']
        view = client.get(f'/api/workspaces/{public_id}/backups').get_json()
        assert [item['id'] for item in view['snapshots']] == [snapshot_id]
        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['backups']['schedule']['enabled'] is True
        assert detail['backups']['snapshots'][0]['file_name'] == 'baseline.tar'
        assert detail['backups']['actions'][0]['request_id'] == request_id

        restore = client.post(f'/api/workspaces/{public_id}/backups/actions', json={
            'kind': 'restore',
            'snapshot_id': snapshot_id,
            'note': 'Restore baseline',
        })
        assert restore.status_code == 201
        restore_action = restore.get_json()['action']
        assert restore_action['kind'] == 'restore'
        assert restore_action['status'] == 'pending'
        assert restore_action['snapshot_id'] == snapshot_id
        assert restore_action['snapshot_file'] == 'baseline.tar'
        assert restore_action['snapshot']['file_name'] == 'baseline.tar'

        by_file = client.post(f'/api/workspaces/{public_id}/backups/actions', json={
            'kind': 'restore',
            'snapshot_file': 'baseline.tar',
        })
        assert by_file.status_code == 201
        assert by_file.get_json()['action']['snapshot_id'] == snapshot_id

    def test_parent_backup_action_validation(self, client, family, workspace, db_session):
        public_id = workspace['public_id']
        login_parent(client, family['parent'])
        url = f'/api/workspaces/{public_id}/backups/actions'

        cases = [
            ({}, 'invalid_backup'),
            ({'kind': 'destroy'}, 'invalid_backup'),
            ({'kind': 'restore'}, 'invalid_backup'),
            ({'kind': 'restore', 'snapshot_id': True}, 'invalid_backup'),
            ({'kind': 'restore', 'snapshot_id': 999}, 'not_found'),
            ({'kind': 'restore', 'snapshot_file': '../x.tar'}, 'invalid_backup'),
            ({'kind': 'restore', 'snapshot_file': 'missing.tar'}, 'not_found'),
            ({'kind': 'backup', 'snapshot_id': 1}, 'invalid_backup'),
            ({'kind': 'backup', 'note': 'x', 'extra': 1}, 'invalid_backup'),
        ]
        for payload, code in cases:
            response = client.post(url, json=payload)
            assert response.status_code in ({404} if code == 'not_found' else {400}), (
                payload, response.status_code, response.get_json(),
            )
            assert response.get_json()['code'] == code, payload
        malformed = client.post(url, data='{', content_type='application/json')
        assert malformed.status_code == 400
        assert malformed.get_json()['code'] == 'invalid_request'

    def test_supervisor_complete_applied_backup_creates_snapshot_and_audit(
        self, client, family, workspace, db_session,
    ):
        public_id = workspace['public_id']
        supervisor_headers = auth_headers(workspace['token'])
        login_parent(client, family['parent'])

        requested = client.post(f'/api/workspaces/{public_id}/backups/actions', json={
            'kind': 'backup', 'note': 'Backup now',
        })
        assert requested.status_code == 201
        request_id = requested.get_json()['action']['request_id']
        complete_url = (
            f'/api/workspaces/supervisor/{public_id}/backup-actions/{request_id}/complete'
        )

        snapshot_payload = _snapshot_payload('applied.tar', bytes=3000, source_bytes=1500, files=4)
        completed = client.post(complete_url, headers=supervisor_headers, json={
            'status': 'applied',
            'detail': 'Saved to local disk',
            'snapshot': snapshot_payload['snapshot'],
        })
        assert completed.status_code == 200, completed.get_json()
        action = completed.get_json()['action']
        assert action['status'] == 'applied'
        assert action['detail'] == 'Saved to local disk'
        assert action['completed_at'] is not None
        assert action['snapshot_id'] is not None
        assert action['result']['file_name'] == 'applied.tar'
        assert action['result']['sha256'] == 'a' * 64
        snapshot_id = action['snapshot_id']

        db_session.expire_all()
        assert WorkspaceSnapshot.query.count() == 1
        stored_snapshot = WorkspaceSnapshot.query.one()
        assert stored_snapshot.id == snapshot_id
        assert stored_snapshot.file_name == 'applied.tar'
        assert stored_snapshot.sha256 == 'a' * 64
        assert stored_snapshot.bytes == 3000
        assert stored_snapshot.source_bytes == 1500
        assert stored_snapshot.files == 4
        assert stored_snapshot.created_by == 'supervisor'
        assert stored_snapshot.request_id == request_id

        view = client.get(f'/api/workspaces/{public_id}/backups').get_json()
        assert [item['id'] for item in view['snapshots']] == [snapshot_id]
        assert view['actions'][0]['status'] == 'applied'
        assert view['actions'][0]['snapshot']['id'] == snapshot_id
        assert view['pending_actions'] == []

        complete_events = [event for event in _audit_events(db_session, public_id)
                           if event['action'] == 'backup.complete']
        assert len(complete_events) == 1
        assert complete_events[0]['event_type'] == 'backup'
        assert complete_events[0]['actor'] == 'supervisor'
        assert complete_events[0]['outcome'] == 'recorded'
        assert complete_events[0]['target'] == 'applied.tar'
        assert complete_events[0]['data']['request_id'] == request_id

        repeat = client.post(complete_url, headers=supervisor_headers, json={
            'status': 'applied', 'snapshot': snapshot_payload['snapshot'],
        })
        assert repeat.status_code == 409
        assert repeat.get_json()['code'] == 'backup_action_already_completed'

        # The completion response should serialize the snapshot linked to the action.
        assert action['snapshot_file'] == 'applied.tar'
        assert action['snapshot']['file_name'] == 'applied.tar'

    def test_supervisor_complete_failed_and_restore_actions(
        self, client, family, workspace, db_session,
    ):
        public_id = workspace['public_id']
        supervisor_headers = auth_headers(workspace['token'])
        login_parent(client, family['parent'])

        reported = client.post(
            f'/api/workspaces/supervisor/{public_id}/snapshots',
            headers=supervisor_headers,
            json=_snapshot_payload('baseline.tar'),
        )
        assert reported.status_code == 201
        snapshot_id = reported.get_json()['snapshot']['id']

        failed_request = client.post(f'/api/workspaces/{public_id}/backups/actions', json={
            'kind': 'backup',
        })
        failed_request_id = failed_request.get_json()['action']['request_id']
        failed = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/{failed_request_id}/complete',
            headers=supervisor_headers,
            json={'status': 'failed', 'detail': 'Disk full'},
        )
        assert failed.status_code == 200
        failed_action = failed.get_json()['action']
        assert failed_action['status'] == 'failed'
        assert failed_action['detail'] == 'Disk full'
        assert failed_action['completed_at'] is not None
        assert failed_action['snapshot_id'] is None
        db_session.expire_all()
        assert WorkspaceSnapshot.query.count() == 1
        failed_events = [
            event for event in _audit_events(db_session, public_id)
            if event['action'] == 'backup.complete' and event['outcome'] == 'failed'
        ]
        assert len(failed_events) == 1
        assert failed_events[0]['data']['detail'] == 'Disk full'
        assert failed_events[0]['data']['request_id'] == failed_request_id
        assert client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/{failed_request_id}/complete',
            headers=supervisor_headers,
            json={'status': 'failed'},
        ).status_code == 409

        restore_request = client.post(f'/api/workspaces/{public_id}/backups/actions', json={
            'kind': 'restore', 'snapshot_id': snapshot_id, 'note': 'Rollback project',
        })
        restore_request_id = restore_request.get_json()['action']['request_id']
        restore = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/{restore_request_id}/complete',
            headers=supervisor_headers,
            json={'status': 'applied', 'detail': 'Files restored'},
        )
        assert restore.status_code == 200
        restore_action = restore.get_json()['action']
        assert restore_action['kind'] == 'restore'
        assert restore_action['status'] == 'applied'
        assert restore_action['detail'] == 'Files restored'
        assert restore_action['completed_at'] is not None
        restore_events = [event for event in _audit_events(db_session, public_id)
                          if event['action'] == 'restore.complete']
        assert len(restore_events) == 1
        assert restore_events[0]['event_type'] == 'restore'
        assert restore_events[0]['outcome'] == 'applied'
        assert restore_events[0]['target'] == 'baseline.tar'
        assert restore_events[0]['data']['request_id'] == restore_request_id
        assert client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/{restore_request_id}/complete',
            headers=supervisor_headers,
            json={'status': 'applied'},
        ).status_code == 409

    def test_supervisor_complete_backup_action_validation(
        self, client, family, workspace, db_session,
    ):
        public_id = workspace['public_id']
        headers = auth_headers(workspace['token'])
        login_parent(client, family['parent'])
        missing_snapshot_id = client.post(
            f'/api/workspaces/{public_id}/backups/actions', json={'kind': 'backup'},
        ).get_json()['action']['request_id']

        missing_snapshot = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/'
            f'{missing_snapshot_id}/complete',
            headers=headers,
            json={'status': 'applied'},
        )
        assert missing_snapshot.status_code == 400
        assert missing_snapshot.get_json()['code'] == 'invalid_backup'
        view = client.get(f'/api/workspaces/{public_id}/backups').get_json()
        assert view['actions'][0]['status'] == 'pending'

        invalid_status = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/'
            f'{missing_snapshot_id}/complete',
            headers=headers,
            json={'status': 'done'},
        )
        assert invalid_status.status_code == 400
        assert invalid_status.get_json()['code'] == 'invalid_backup'

        extra_field = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/'
            f'{missing_snapshot_id}/complete',
            headers=headers,
            json={'status': 'failed', 'extra': True},
        )
        assert extra_field.status_code == 400
        assert extra_field.get_json()['code'] == 'invalid_backup'

        unknown = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/nope/complete',
            headers=headers,
            json={'status': 'failed'},
        )
        assert unknown.status_code == 404
        assert unknown.get_json()['code'] == 'not_found'
        malformed = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/'
            f'{missing_snapshot_id}/complete',
            headers=headers,
            data='{',
            content_type='application/json',
        )
        assert malformed.status_code == 400
        assert malformed.get_json()['code'] == 'invalid_request'

    def test_backup_action_queue_limit(self, client, family, workspace, db_session):
        public_id = workspace['public_id']
        login_parent(client, family['parent'])
        request_ids = []
        for index in range(backups.MAX_PENDING_ACTIONS):
            response = client.post(
                f'/api/workspaces/{public_id}/backups/actions',
                json={'kind': 'backup', 'note': f'backup {index}'},
            )
            assert response.status_code == 201
            request_ids.append(response.get_json()['action']['request_id'])
        full = client.post(
            f'/api/workspaces/{public_id}/backups/actions',
            json={'kind': 'backup', 'note': 'too many'},
        )
        assert full.status_code == 409
        assert full.get_json()['code'] == 'backup_action_queue_full'

        completed = client.post(
            f'/api/workspaces/supervisor/{public_id}/backup-actions/'
            f'{request_ids[0]}/complete',
            headers=auth_headers(workspace['token']),
            json={'status': 'failed', 'detail': 'cancelled'},
        )
        assert completed.status_code == 200
        after = client.post(
            f'/api/workspaces/{public_id}/backups/actions',
            json={'kind': 'backup', 'note': 'fits now'},
        )
        assert after.status_code == 201

    def test_backup_service_deleted_workspace_conflicts(self, db_session, family):
        created = create_workspace(db_session, family['child'])
        row = service.get_workspace(created['workspace']['public_id'])
        service.apply_lifecycle_action(row, 'delete')
        db_session.flush()
        with pytest.raises(WorkspaceConflict) as exc:
            backups.request_action(row, {'kind': 'backup'})
        assert exc.value.code == 'workspace_deleted'

    def test_backup_parent_auth_tenant_and_permission_checks(self, client, db_session):
        family_a = make_family(db_session, suffix='backup-a')
        family_b = make_family(db_session, suffix='backup-b')
        created = create_workspace(db_session, family_a['child'])
        public_id = created['workspace']['public_id']
        token = created['supervisor_token']

        assert client.get(f'/api/workspaces/{public_id}/backups').status_code == 401
        assert client.post(
            f'/api/workspaces/{public_id}/backups/actions', json={'kind': 'backup'},
        ).status_code == 401
        assert client.get(
            f'/api/workspaces/{public_id}/backups', headers=auth_headers(token),
        ).status_code == 401

        login_parent(client, family_b['parent'])
        assert client.get(f'/api/workspaces/{public_id}/backups').status_code == 403
        assert client.post(
            f'/api/workspaces/{public_id}/backups/actions', json={'kind': 'backup'},
        ).status_code == 403

        limited = _limited_parent(db_session, family_a['household'])
        login_parent(client, limited)
        assert client.get(f'/api/workspaces/{public_id}/backups').status_code == 200
        assert client.post(
            f'/api/workspaces/{public_id}/backups/actions', json={'kind': 'backup'},
        ).status_code == 403


class TestSecurityLab:
    def test_security_lab_workspace_creation_confirmation_and_provisioning(
        self, client, family, db_session,
    ):
        login_parent(client, family['parent'])
        child_id = family['child'].id
        base = {
            'managed_user_id': child_id,
            'name': 'Security Practice',
            'profile_key': 'security-lab',
        }
        for payload, code in [
            (base, 'security_lab_confirmation_required'),
            ({**base, 'security_lab_confirmation': False}, 'security_lab_confirmation_required'),
            ({**base, 'security_lab_confirmation': 1}, 'invalid_workspace'),
            ({**base, 'security_lab_confirmation': 'yes'}, 'invalid_workspace'),
            ({
                'managed_user_id': child_id,
                'name': 'Starter',
                'profile_key': 'starter',
                'security_lab_confirmation': True,
            }, 'invalid_workspace'),
        ]:
            response = client.post('/api/workspaces', json=payload)
            assert response.status_code == 400, (payload, response.get_json())
            data = response.get_json()
            assert data['success'] is False
            assert data['code'] == code, payload
        assert WorkspaceSecurityLab.query.count() == 0

        created = client.post('/api/workspaces', json={
            **base, 'security_lab_confirmation': True,
        })
        assert created.status_code == 201, created.get_json()
        data = created.get_json()
        workspace = data['workspace']
        assert workspace['profile_key'] == 'security-lab'
        assert workspace['profile']['requires_vm'] is True
        lab = workspace['security_lab']
        assert lab['provisioned'] is True
        assert lab['lab_id'].startswith('lab_')
        assert lab['status'] == 'pending_runtime'
        assert lab['profile_key'] == 'security-lab'
        assert lab['runtime'] == 'kvm-vm'
        assert lab['requires_vm'] is True
        assert lab['no_real_internet'] is True
        assert lab['synthetic_targets_only'] is True
        assert [target['key'] for target in lab['targets']] == [
            'practice-web', 'practice-forum', 'practice-api',
        ]
        assert all(target['host'].endswith('.lab.invalid') for target in lab['targets'])
        assert lab['confirmation']['confirmed_isolated_lab'] is True
        assert lab['confirmation']['no_real_internet'] is True
        assert lab['confirmation']['synthetic_targets_only'] is True
        assert lab['created_by'] == 'parent'
        assert 'separate VM supervisor' in lab['notice']

        public_id = workspace['public_id']
        db_session.expire_all()
        assert WorkspaceSecurityLab.query.count() == 1
        stored = WorkspaceSecurityLab.query.one()
        assert stored.workspace.public_id == public_id
        assert stored.lab_id == lab['lab_id']
        assert stored.status == 'pending_runtime'

        events = [event for event in _audit_events(db_session, public_id)
                  if event['event_type'] == 'security_lab']
        assert len(events) == 1
        event = events[0]
        assert event['action'] == 'security_lab.provision'
        assert event['actor'] == 'parent'
        assert event['outcome'] == 'provisioned'
        assert event['rule_id'] == 'security-lab-profile'
        assert event['target'] == lab['lab_id']
        assert event['data']['lab_id'] == lab['lab_id']
        assert event['data']['status'] == 'pending_runtime'
        assert event['data']['synthetic_targets_only'] is True
        assert event['data']['targets'] == ['practice-web', 'practice-forum', 'practice-api']

        view = client.get(f'/api/workspaces/{public_id}/security-lab')
        assert view.status_code == 200
        view_data = view.get_json()
        assert view_data['lab']['lab_id'] == lab['lab_id']
        assert view_data['lab']['status'] == 'pending_runtime'
        assert [target['key'] for target in view_data['targets']] == [
            'practice-web', 'practice-forum', 'practice-api',
        ]
        detail = client.get(f'/api/workspaces/{public_id}').get_json()
        assert detail['security_lab']['lab_id'] == lab['lab_id']

    def test_security_lab_view_provision_idempotency_and_non_lab_rejection(
        self, client, family, db_session,
    ):
        lab_created = create_workspace(
            db_session, family['child'],
            name='Lab Workspace',
            profile_key='security-lab',
            security_lab_confirmation=True,
        )
        lab_public_id = lab_created['workspace']['public_id']
        original_lab_id = lab_created['workspace']['security_lab']['lab_id']
        starter_created = create_workspace(db_session, family['child'], name='Starter Workspace')
        starter_public_id = starter_created['workspace']['public_id']
        login_parent(client, family['parent'])

        # Simulate a lab workspace without its control-plane record yet.
        db_session.expire_all()
        row = service.get_workspace(lab_public_id)
        db_session.delete(row.security_lab)
        db_session.commit()

        view = client.get(f'/api/workspaces/{lab_public_id}/security-lab')
        assert view.status_code == 200
        unprovisioned = view.get_json()['lab']
        assert unprovisioned['provisioned'] is False
        assert unprovisioned['status'] == 'not_provisioned'
        assert unprovisioned['lab_id'] is None
        assert [target['key'] for target in view.get_json()['targets']] == [
            'practice-web', 'practice-forum', 'practice-api',
        ]

        for payload, code in [
            ({}, 'security_lab_confirmation_required'),
            ({'confirm_isolated_lab': False}, 'security_lab_confirmation_required'),
            ({'confirm_isolated_lab': 1}, 'security_lab_confirmation_required'),
            ({'confirm_isolated_lab': True, 'extra': True}, 'invalid_security_lab'),
            ({'confirm_isolated_lab': True, 'note': 'x' * 241}, 'invalid_security_lab'),
        ]:
            response = client.post(
                f'/api/workspaces/{lab_public_id}/security-lab/provision', json=payload,
            )
            assert response.status_code == 400, (payload, response.get_json())
            assert response.get_json()['code'] == code, payload

        provisioned = client.post(
            f'/api/workspaces/{lab_public_id}/security-lab/provision',
            json={'confirm_isolated_lab': True, 'note': 'Lab ready'},
        )
        assert provisioned.status_code == 201
        body = provisioned.get_json()
        assert body['success'] is True
        assert body['created'] is True
        assert body['lab']['provisioned'] is True
        assert body['lab']['lab_id'].startswith('lab_')
        assert body['lab']['lab_id'] != original_lab_id
        assert body['lab']['status'] == 'pending_runtime'
        assert len(body['targets']) == 3
        new_lab_id = body['lab']['lab_id']
        db_session.expire_all()
        assert WorkspaceSecurityLab.query.count() == 1
        provisioning_events = [
            event for event in _audit_events(db_session, lab_public_id)
            if event['action'] == 'security_lab.provision'
        ]
        assert len(provisioning_events) == 2  # one from original create, one new provision
        assert provisioning_events[-1]['data']['note'] == 'Lab ready'

        again = client.post(
            f'/api/workspaces/{lab_public_id}/security-lab/provision',
            json={'confirm_isolated_lab': True},
        )
        assert again.status_code == 200
        again_body = again.get_json()
        assert again_body['created'] is False
        assert again_body['lab']['lab_id'] == new_lab_id
        db_session.expire_all()
        assert WorkspaceSecurityLab.query.count() == 1
        assert len([
            event for event in _audit_events(db_session, lab_public_id)
            if event['action'] == 'security_lab.provision'
        ]) == 2

        starter_view = client.get(f'/api/workspaces/{starter_public_id}/security-lab')
        assert starter_view.status_code == 200
        starter_lab = starter_view.get_json()['lab']
        assert starter_lab['provisioned'] is False
        assert starter_lab['status'] == 'not_provisioned'
        assert starter_lab['lab_id'] is None
        assert len(starter_view.get_json()['targets']) == 3
        starter_detail = client.get(f'/api/workspaces/{starter_public_id}').get_json()
        assert starter_detail['security_lab']['status'] == 'not_provisioned'

        refused = client.post(
            f'/api/workspaces/{starter_public_id}/security-lab/provision',
            json={'confirm_isolated_lab': True},
        )
        assert refused.status_code == 400
        assert refused.get_json()['code'] == 'not_security_lab_workspace'
        missing_confirm = client.post(
            f'/api/workspaces/{starter_public_id}/security-lab/provision', json={},
        )
        assert missing_confirm.status_code == 400
        assert missing_confirm.get_json()['code'] == 'security_lab_confirmation_required'
        malformed = client.post(
            f'/api/workspaces/{starter_public_id}/security-lab/provision',
            data='{', content_type='application/json',
        )
        assert malformed.status_code == 400
        assert malformed.get_json()['code'] == 'invalid_request'

    def test_security_lab_tenant_auth_and_permissions(self, client, db_session):
        family_a = make_family(db_session, suffix='lab-a')
        family_b = make_family(db_session, suffix='lab-b')
        created = create_workspace(
            db_session, family_a['child'],
            profile_key='security-lab',
            security_lab_confirmation=True,
        )
        public_id = created['workspace']['public_id']
        token = created['supervisor_token']

        assert client.get(f'/api/workspaces/{public_id}/security-lab').status_code == 401
        assert client.post(
            f'/api/workspaces/{public_id}/security-lab/provision',
            json={'confirm_isolated_lab': True},
        ).status_code == 401
        assert client.get(
            f'/api/workspaces/{public_id}/security-lab', headers=auth_headers(token),
        ).status_code == 401

        login_parent(client, family_b['parent'])
        assert client.get(f'/api/workspaces/{public_id}/security-lab').status_code == 403
        assert client.post(
            f'/api/workspaces/{public_id}/security-lab/provision',
            json={'confirm_isolated_lab': True},
        ).status_code == 403

        limited = _limited_parent(db_session, family_a['household'])
        login_parent(client, limited)
        assert client.get(f'/api/workspaces/{public_id}/security-lab').status_code == 200
        assert client.post(
            f'/api/workspaces/{public_id}/security-lab/provision',
            json={'confirm_isolated_lab': True},
        ).status_code == 403


class TestDisplaySessions:
    def test_display_session_requires_running_and_validates_ttl(
        self, client, family, db_session,
    ):
        created = create_workspace(db_session, family['child'])
        public_id = created['workspace']['public_id']
        token = created['supervisor_token']
        login_parent(client, family['parent'])

        not_running = client.post(f'/api/workspaces/{public_id}/display-sessions', json={})
        assert not_running.status_code == 409
        assert not_running.get_json()['code'] == 'workspace_not_running'

        _mark_running(client, db_session, public_id, token)
        for ttl in (0, 61, -1, True, '15'):
            response = client.post(
                f'/api/workspaces/{public_id}/display-sessions',
                json={'ttl_minutes': ttl},
            )
            assert response.status_code == 400, ttl
            assert response.get_json()['code'] == 'invalid_display_session'
        extra = client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={'extra': True},
        )
        assert extra.status_code == 400
        assert extra.get_json()['code'] == 'invalid_request'
        malformed = client.post(
            f'/api/workspaces/{public_id}/display-sessions',
            data='{', content_type='application/json',
        )
        assert malformed.status_code == 400
        assert malformed.get_json()['code'] == 'invalid_request'
        list_body = client.post(f'/api/workspaces/{public_id}/display-sessions', json=[])
        assert list_body.status_code == 400
        assert list_body.get_json()['code'] == 'invalid_request'

        paused = client.post(
            f'/api/workspaces/supervisor/{public_id}/state',
            headers=auth_headers(token),
            json={'state': 'paused', 'desired_revision': 1},
        )
        assert paused.status_code == 200
        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        ).get_json()['code'] == 'workspace_not_running'

    def test_display_session_create_list_token_once_and_audit(
        self, client, family, db_session,
    ):
        public_id, _token = _running_workspace(client, db_session, family['child'])
        login_parent(client, family['parent'])
        created = client.post(
            f'/api/workspaces/{public_id}/display-sessions',
            json={'ttl_minutes': 5},
        )
        assert created.status_code == 201
        body = created.get_json()
        assert body['success'] is True
        token = body['token']
        assert token.startswith('gws_dsp_')
        assert 'shown once' in body['notice']
        session = body['session']
        assert session['session_id'].startswith('dsp_')
        assert session['workspace_id'] == public_id
        assert session['status'] == 'pending'
        assert session['issued_by'] == 'parent'
        assert session['display_protocol'] == 'rfb'
        assert session['transport'] == 'rfb-websocket'
        assert session['activated_at'] is None
        assert session['used_at'] is None
        assert session['revoked_at'] is None
        assert 'token' not in session
        assert token not in json.dumps(session)

        row = WorkspaceDisplaySession.query.filter_by(session_id=session['session_id']).one()
        assert row.token_hash != token
        assert row.token_hash == sha256_hex(token.encode('utf-8'))
        assert row.status == 'pending'
        assert row.workspace_id == service.get_workspace(public_id).id

        listing = client.get(f'/api/workspaces/{public_id}/display-sessions')
        assert listing.status_code == 200
        list_json = listing.get_json()
        assert list_json['success'] is True
        assert [item['session_id'] for item in list_json['sessions']] == [session['session_id']]
        assert token not in json.dumps(list_json)
        assert 'token_hash' not in json.dumps(list_json)

        events = [event for event in _audit_events(db_session, public_id)
                  if event['event_type'] == 'display']
        assert len(events) == 1
        event = events[0]
        assert event['action'] == 'display.session_create'
        assert event['actor'] == 'parent'
        assert event['outcome'] == 'issued'
        assert event['target'] == session['session_id']
        assert event['data']['session_id'] == session['session_id']
        assert event['data']['ttl_minutes'] == 5
        assert event['data']['transport'] == 'rfb-websocket'
        assert event['data']['display_protocol'] == 'rfb'
        assert token not in json.dumps(event)

        second = client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={'ttl_minutes': 10},
        )
        assert second.status_code == 201
        second_token = second.get_json()['token']
        second_session_id = second.get_json()['session']['session_id']
        assert second_token != token
        sessions = {
            item['session_id']: item
            for item in client.get(
                f'/api/workspaces/{public_id}/display-sessions'
            ).get_json()['sessions']
        }
        assert sessions[session['session_id']]['status'] == 'expired'
        assert sessions[second_session_id]['status'] == 'pending'

        expired_activation = client.post(
            f'/api/workspaces/supervisor/{public_id}/display-sessions/activate',
            headers=auth_headers(_token),
            json={'token': token},
        )
        assert expired_activation.status_code == 409
        assert expired_activation.get_json()['code'] == 'display_session_expired'

    def test_display_session_activate_replay_wrong_workspace_and_audit(
        self, client, family, db_session,
    ):
        public_a, token_a = _running_workspace(
            client, db_session, family['child'], name='Display A',
        )
        public_b, token_b = _running_workspace(
            client, db_session, family['child'], name='Display B',
        )
        login_parent(client, family['parent'])
        created_a = client.post(f'/api/workspaces/{public_a}/display-sessions', json={})
        created_b = client.post(f'/api/workspaces/{public_b}/display-sessions', json={})
        assert created_a.status_code == 201 and created_b.status_code == 201
        session_a = created_a.get_json()['session']
        token_display_a = created_a.get_json()['token']
        token_display_b = created_b.get_json()['token']

        activate_url = f'/api/workspaces/supervisor/{public_a}/display-sessions/activate'
        assert client.post(
            activate_url, json={'token': token_display_a},
        ).status_code == 401
        assert client.post(
            activate_url,
            headers=auth_headers('wrong-supervisor-token'),
            json={'token': token_display_a},
        ).status_code == 401

        activated = client.post(
            activate_url, headers=auth_headers(token_a), json={'token': token_display_a},
        )
        assert activated.status_code == 200
        body = activated.get_json()
        assert body['success'] is True
        session = body['session']
        assert session['session_id'] == session_a['session_id']
        assert session['status'] == 'active'
        assert session['activated_at'] is not None
        assert session['used_at'] is not None
        assert session['workspace_id'] == public_a
        assert token_display_a not in json.dumps(body)

        db_session.expire_all()
        row = WorkspaceDisplaySession.query.filter_by(session_id=session_a['session_id']).one()
        assert row.status == 'active'
        assert row.activated_at is not None and row.used_at is not None

        replay = client.post(
            activate_url, headers=auth_headers(token_a), json={'token': token_display_a},
        )
        assert replay.status_code == 409
        assert replay.get_json()['code'] == 'display_token_used'

        wrong_workspace = client.post(
            activate_url, headers=auth_headers(token_a), json={'token': token_display_b},
        )
        assert wrong_workspace.status_code == 401
        assert wrong_workspace.get_json()['code'] == 'display_token_invalid'
        wrong_workspace_b = client.post(
            f'/api/workspaces/supervisor/{public_b}/display-sessions/activate',
            headers=auth_headers(token_b),
            json={'token': token_display_a},
        )
        assert wrong_workspace_b.status_code == 401
        assert wrong_workspace_b.get_json()['code'] == 'display_token_invalid'

        for payload in [
            {},
            {'token': 'gws_dsp_notreal'},
            {'token': 'not-a-display-token'},
            {'token': 123},
            {'token': None},
        ]:
            invalid = client.post(
                activate_url, headers=auth_headers(token_a), json=payload,
            )
            assert invalid.status_code == 401, payload
            assert invalid.get_json()['code'] == 'display_token_invalid'

        extra = client.post(
            activate_url,
            headers=auth_headers(token_a),
            json={'token': token_display_b, 'extra': True},
        )
        assert extra.status_code == 400
        assert extra.get_json()['code'] == 'invalid_display_session'
        malformed = client.post(
            activate_url,
            headers=auth_headers(token_a),
            data='{',
            content_type='application/json',
        )
        assert malformed.status_code == 400
        assert malformed.get_json()['code'] == 'invalid_request'

        activate_events = [
            event for event in _audit_events(db_session, public_a)
            if event['action'] == 'display.session_activate'
        ]
        assert len(activate_events) == 1
        event = activate_events[0]
        assert event['actor'] == 'supervisor'
        assert event['outcome'] == 'activated'
        assert event['target'] == session_a['session_id']
        assert event['data']['session_id'] == session_a['session_id']
        assert token_display_a not in json.dumps(activate_events)
        assert not [
            event for event in _audit_events(db_session, public_b)
            if event['action'] == 'display.session_activate'
        ]

    def test_display_session_revoke_pending_active_and_revoked_activation(
        self, client, family, db_session,
    ):
        public_id, supervisor_token = _running_workspace(client, db_session, family['child'])
        login_parent(client, family['parent'])

        pending_created = client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        ).get_json()
        pending_sid = pending_created['session']['session_id']
        pending_token = pending_created['token']
        revoked_pending = client.post(
            f'/api/workspaces/{public_id}/display-sessions/{pending_sid}/revoke',
        )
        assert revoked_pending.status_code == 200
        pending_session = revoked_pending.get_json()['session']
        assert pending_session['status'] == 'revoked'
        assert pending_session['revoked_at'] is not None
        assert pending_session['activated_at'] is None
        revoked_activation = client.post(
            f'/api/workspaces/supervisor/{public_id}/display-sessions/activate',
            headers=auth_headers(supervisor_token),
            json={'token': pending_token},
        )
        assert revoked_activation.status_code == 409
        assert revoked_activation.get_json()['code'] == 'display_session_revoked'

        active_created = client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        ).get_json()
        active_sid = active_created['session']['session_id']
        active_token = active_created['token']
        activated = client.post(
            f'/api/workspaces/supervisor/{public_id}/display-sessions/activate',
            headers=auth_headers(supervisor_token),
            json={'token': active_token},
        )
        assert activated.status_code == 200
        revoked_active = client.post(
            f'/api/workspaces/{public_id}/display-sessions/{active_sid}/revoke',
        )
        assert revoked_active.status_code == 200
        active_session = revoked_active.get_json()['session']
        assert active_session['status'] == 'revoked'
        assert active_session['revoked_at'] is not None
        assert active_session['activated_at'] is not None
        revoked_at = active_session['revoked_at']
        again = client.post(
            f'/api/workspaces/{public_id}/display-sessions/{active_sid}/revoke',
        )
        assert again.status_code == 200
        assert again.get_json()['session']['status'] == 'revoked'
        assert again.get_json()['session']['revoked_at'] == revoked_at
        revoked_active_activation = client.post(
            f'/api/workspaces/supervisor/{public_id}/display-sessions/activate',
            headers=auth_headers(supervisor_token),
            json={'token': active_token},
        )
        assert revoked_active_activation.status_code == 409
        assert revoked_active_activation.get_json()['code'] == 'display_session_revoked'

        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions/dsp_missing/revoke',
        ).status_code == 404
        other_public, _other_token = _running_workspace(
            client, db_session, family['child'], name='Other Display',
        )
        wrong_workspace = client.post(
            f'/api/workspaces/{other_public}/display-sessions/{active_sid}/revoke',
        )
        assert wrong_workspace.status_code == 404

        revoke_events = [
            event for event in _audit_events(db_session, public_id)
            if event['action'] == 'display.session_revoke'
        ]
        assert len(revoke_events) == 2
        assert {event['target'] for event in revoke_events} == {pending_sid, active_sid}
        assert all(event['actor'] == 'parent' for event in revoke_events)
        assert all(event['outcome'] == 'revoked' for event in revoke_events)

    def test_display_session_expired_rejected(self, client, family, db_session):
        public_id, supervisor_token = _running_workspace(client, db_session, family['child'])
        login_parent(client, family['parent'])
        created = client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        ).get_json()
        sid = created['session']['session_id']
        token = created['token']
        row = WorkspaceDisplaySession.query.filter_by(session_id=sid).one()
        row.expires_at = utc_now() - timedelta(minutes=1)
        db_session.commit()

        listing = client.get(f'/api/workspaces/{public_id}/display-sessions').get_json()
        assert listing['sessions'][0]['status'] == 'expired'
        db_session.expire_all()
        assert WorkspaceDisplaySession.query.filter_by(session_id=sid).one().status == 'pending'

        activate_url = f'/api/workspaces/supervisor/{public_id}/display-sessions/activate'
        expired = client.post(
            activate_url, headers=auth_headers(supervisor_token), json={'token': token},
        )
        assert expired.status_code == 409
        assert expired.get_json()['code'] == 'display_session_expired'
        listing = client.get(f'/api/workspaces/{public_id}/display-sessions').get_json()
        assert listing['sessions'][0]['status'] == 'expired'
        repeat = client.post(
            activate_url, headers=auth_headers(supervisor_token), json={'token': token},
        )
        assert repeat.status_code == 409
        assert repeat.get_json()['code'] == 'display_session_expired'

    def test_display_session_auth_tenant_and_permissions(self, client, db_session):
        family_a = make_family(db_session, suffix='display-a')
        family_b = make_family(db_session, suffix='display-b')
        public_id, supervisor_token = _running_workspace(client, db_session, family_a['child'])
        login_parent(client, family_a['parent'])
        created = client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        )
        assert created.status_code == 201
        sid = created.get_json()['session']['session_id']

        login_parent(client, family_b['parent'])
        assert client.get(f'/api/workspaces/{public_id}/display-sessions').status_code == 403
        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        ).status_code == 403
        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions/{sid}/revoke',
        ).status_code == 403

        with client.session_transaction() as sess:
            sess.clear()
        assert client.get(f'/api/workspaces/{public_id}/display-sessions').status_code == 401
        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        ).status_code == 401
        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions/{sid}/revoke',
        ).status_code == 401
        assert client.get(
            f'/api/workspaces/{public_id}/display-sessions',
            headers=auth_headers(supervisor_token),
        ).status_code == 401

        limited = _limited_parent(db_session, family_a['household'])
        login_parent(client, limited)
        assert client.get(f'/api/workspaces/{public_id}/display-sessions').status_code == 200
        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions', json={},
        ).status_code == 403
        assert client.post(
            f'/api/workspaces/{public_id}/display-sessions/{sid}/revoke',
        ).status_code == 403

    def test_display_service_deleted_workspace_and_ttl_conflict(self, db_session, family):
        created = create_workspace(db_session, family['child'])
        row = service.get_workspace(created['workspace']['public_id'])
        with pytest.raises(WorkspaceValidationError) as exc:
            display.create_display_session(row, ttl_minutes=0)
        assert exc.value.code == 'invalid_display_session'
        service.apply_lifecycle_action(row, 'delete')
        db_session.flush()
        with pytest.raises(WorkspaceConflict) as exc:
            display.create_display_session(row)
        assert exc.value.code == 'workspace_deleted'


class TestNewEndpointAuth:
    def test_parent_experience_endpoints_require_login(self, client, workspace):
        public_id = workspace['public_id']
        requests = [
            ('get', '/api/workspaces/policy-layers?household_id=1', {}),
            ('put', '/api/workspaces/policy-layers', {
                'household_id': 1, 'scope': 'household', 'settings': {},
            }),
            ('post', '/api/workspaces/policy-layers/preview', {
                'household_id': 1, 'scope': 'household', 'settings': {},
            }),
            ('delete', '/api/workspaces/policy-layers/1', {}),
            ('get', f'/api/workspaces/{public_id}/backups', {}),
            ('post', f'/api/workspaces/{public_id}/backups/actions', {'kind': 'backup'}),
            ('get', f'/api/workspaces/{public_id}/security-lab', {}),
            ('post', f'/api/workspaces/{public_id}/security-lab/provision', {
                'confirm_isolated_lab': True,
            }),
            ('get', f'/api/workspaces/{public_id}/display-sessions', {}),
            ('post', f'/api/workspaces/{public_id}/display-sessions', {}),
            ('post', f'/api/workspaces/{public_id}/display-sessions/dsp_x/revoke', {}),
        ]
        for method, url, body in requests:
            response = getattr(client, method)(url, json=body)
            assert response.status_code == 401, (method, url)
            data = response.get_json()
            assert data['success'] is False
            assert data['code'] == 'not_authenticated'

    def test_new_supervisor_endpoints_require_bearer(self, client, db_session):
        family = make_family(db_session, suffix='super-auth')
        created = create_workspace(db_session, family['child'])
        other = create_workspace(db_session, family['child'], name='Other Supervisor')
        public_id = created['workspace']['public_id']
        other_token = other['supervisor_token']
        requests = [
            ('post', f'/api/workspaces/supervisor/{public_id}/snapshots', _snapshot_payload()),
            ('post', f'/api/workspaces/supervisor/{public_id}/backup-actions/bak_x/complete', {
                'status': 'failed',
            }),
            ('post', f'/api/workspaces/supervisor/{public_id}/display-sessions/activate', {
                'token': 'gws_dsp_x',
            }),
        ]
        for method, url, body in requests:
            unauth = getattr(client, method)(url, json=body)
            assert unauth.status_code == 401, (method, url)
            assert unauth.get_json()['code'] == 'not_authenticated'
            wrong = getattr(client, method)(url, headers=auth_headers('gws_sup_wrong'), json=body)
            assert wrong.status_code == 401, (method, url)
            assert wrong.get_json()['code'] == 'not_authenticated'
            cross = getattr(client, method)(url, headers=auth_headers(other_token), json=body)
            assert cross.status_code == 401, (method, url)
            assert cross.get_json()['code'] == 'not_authenticated'
