"""Policy, catalogue, lifecycle and security helper tests for Guardian Workspaces."""

from __future__ import annotations

import pytest

from src.models.workspace import Workspace, WorkspacePolicyVersion
from src.workspaces import service
from src.workspaces.catalog import DEFAULT_PROFILE_KEY, get_profile, list_profiles
from src.workspaces.errors import (
    PolicyBoundaryError,
    WorkspaceError,
    WorkspaceConflict,
    WorkspaceForbidden,
    WorkspaceNotFound,
    WorkspaceValidationError,
)
from src.workspaces.policy import (
    BOUNDARY_INVARIANTS,
    DEFAULT_POLICY,
    default_policy,
    describe_effects,
    immutable_boundary,
    merge_policy_patch,
    normalize_policy,
    preview_policy,
    resolve_policy,
)
from src.workspaces.security import (
    GENESIS_HASH,
    generate_supervisor_token,
    hash_supervisor_token,
    normalize_ed25519_public_key,
    parse_iso_datetime,
    utc_now,
    verify_ed25519_signature,
    verify_supervisor_token,
)

from workspace_test_utils import create_workspace, generate_signing_key, make_family


class TestProfilesAndBoundary:
    def test_profiles_are_references_without_image_urls(self):
        profiles = list_profiles()
        assert [item['key'] for item in profiles] == ['starter', 'security-lab']
        assert DEFAULT_PROFILE_KEY == 'starter'
        for profile in profiles:
            assert profile['maturity'] == 'mvp-profile-reference'
            assert 'image_url' not in profile
            assert profile['isolation_summary']
        assert get_profile('starter')['requires_vm'] is False
        assert get_profile('security-lab')['requires_vm'] is True
        # Callers cannot mutate the catalogue.
        starter = get_profile('starter')
        starter['label'] = 'changed'
        assert get_profile('starter')['label'] == 'Starter workspace'

    def test_unknown_profile_is_rejected(self):
        with pytest.raises(WorkspaceValidationError) as exc:
            get_profile('windows-admin')
        assert exc.value.code == 'unknown_profile'

    def test_boundary_is_fixed_and_independent_copy(self):
        boundary = immutable_boundary()
        assert boundary == BOUNDARY_INVARIANTS
        assert boundary['host_home_mounted'] is False
        assert boundary['container_socket'] is False
        assert boundary['lan_access'] is False
        assert boundary['package_gate_required'] is True
        assert boundary['gpu_access'] is False
        assert boundary['usb_access'] is False
        boundary['host_device_access'] = True
        assert immutable_boundary()['host_device_access'] is False


class TestPolicyValidation:
    def test_default_policy_shape(self):
        policy = default_policy()
        assert policy['presentation_mode'] == 'automatic'
        assert policy['packages']['allow_unscanned'] is True
        assert policy['network'] == {'web_enabled': True, 'allow_project_grants': True}
        assert policy['review']['external_actions'] == {
            'export_file': 'review',
            'share': 'review',
            'publish': 'review',
            'project_network_grant': 'review',
            'hardware_access': 'blocked_in_normal_workspace',
        }
        assert policy['content']['age_profile'] == 'eight12'
        assert policy['content']['blocked_categories'] == [
            'graphic_violence', 'self_harm_encouragement', 'sexual_content'
        ]
        assert policy['audit']['retention_days'] == 90
        assert policy['quotas'] == {
            'cpu_cores': 2, 'memory_mb': 4096, 'disk_mb': 20480, 'session_minutes': 120
        }
        assert policy['updates']['channel'] == 'stable'
        assert default_policy() is not DEFAULT_POLICY

    @pytest.mark.parametrize('boundary_key', [
        'isolation', 'host_access', 'host_home', 'lan_access', 'metadata_access',
        'gpu_access', 'usb_access', 'container_socket', 'docker_socket',
        'nested_virtualization', 'raw_sockets', 'allow_lan',
    ])
    def test_boundary_keys_raise_boundary_error(self, boundary_key):
        with pytest.raises(PolicyBoundaryError) as exc:
            normalize_policy({boundary_key: True})
        assert exc.value.code == 'isolation_boundary_fixed'
        assert exc.value.details['boundary'] == BOUNDARY_INVARIANTS

    def test_nested_boundary_key_is_detected(self):
        with pytest.raises(PolicyBoundaryError):
            normalize_policy({'network': {'lan_access': True}})
        with pytest.raises(PolicyBoundaryError):
            normalize_policy({'content': {'rule': {'gpu_access': True}}})

    def test_hardware_access_cannot_be_widened_by_policy(self):
        with pytest.raises(PolicyBoundaryError):
            normalize_policy({'review': {'external_actions': {'hardware_access': 'review'}}})
        with pytest.raises(PolicyBoundaryError):
            normalize_policy({'review': {'external_actions': {'hardware_access': 'allowed'}}})

    @pytest.mark.parametrize('action', ['export_file', 'share', 'publish', 'project_network_grant'])
    @pytest.mark.parametrize('value', ['allowed', 'auto', 'skip', True, None])
    def test_external_actions_cannot_skip_review(self, action, value):
        with pytest.raises(WorkspaceValidationError) as exc:
            normalize_policy({'review': {'external_actions': {action: value}}})
        assert exc.value.code in {'gate_bypass_not_allowed', 'invalid_policy'}

    def test_blocked_external_action_is_allowed(self):
        policy = normalize_policy({'review': {'external_actions': {'share': 'blocked'}}})
        assert policy['review']['external_actions']['share'] == 'blocked'
        assert policy['review']['external_actions']['publish'] == 'review'

    @pytest.mark.parametrize('mode', ['automatic', 'guided', 'technical'])
    def test_presentation_modes(self, mode):
        assert normalize_policy({'presentation_mode': mode})['presentation_mode'] == mode

    @pytest.mark.parametrize('bad_mode', ['expert', 'parent', '', None, 1])
    def test_invalid_presentation_mode(self, bad_mode):
        with pytest.raises(WorkspaceValidationError):
            normalize_policy({'presentation_mode': bad_mode})

    @pytest.mark.parametrize('age', ['under8', 'eight12', 'teen'])
    def test_age_profiles(self, age):
        assert normalize_policy({'content': {'age_profile': age}})['content']['age_profile'] == age

    def test_invalid_age_profile(self):
        with pytest.raises(WorkspaceValidationError):
            normalize_policy({'content': {'age_profile': 'adult'}})

    def test_unknown_settings_rejected(self):
        with pytest.raises(WorkspaceValidationError) as exc:
            normalize_policy({'extra': 1})
        assert exc.value.code == 'unknown_policy_setting'
        with pytest.raises(WorkspaceValidationError) as exc:
            normalize_policy({'packages': {'unknown': True}})
        assert exc.value.code == 'unknown_policy_setting'
        with pytest.raises(WorkspaceValidationError) as exc:
            normalize_policy({'review': {'external_actions': {'teleport': 'review'}}})
        assert exc.value.code == 'unknown_policy_setting'

    def test_blocked_categories_are_sorted_deduped(self):
        policy = normalize_policy({'content': {'blocked_categories': ['teen' if False else 'substance_promotion', 'sexual_content', 'substance_promotion']}})
        assert policy['content']['blocked_categories'] == ['sexual_content', 'substance_promotion']

    def test_unknown_content_category_rejected(self):
        with pytest.raises(WorkspaceValidationError):
            normalize_policy({'content': {'blocked_categories': ['not_a_category']}})

    @pytest.mark.parametrize('path,value', [
        ('audit.retention_days', 6),
        ('audit.retention_days', 366),
        ('quotas.cpu_cores', 0),
        ('quotas.cpu_cores', 5),
        ('quotas.memory_mb', 511),
        ('quotas.memory_mb', 8193),
        ('quotas.disk_mb', 511),
        ('quotas.disk_mb', 51201),
        ('quotas.session_minutes', 14),
        ('quotas.session_minutes', 481),
    ])
    def test_numeric_bounds_rejected(self, path, value):
        section, key = path.split('.')
        with pytest.raises(WorkspaceValidationError) as exc:
            normalize_policy({section: {key: value}})
        assert exc.value.code == 'invalid_policy'

    @pytest.mark.parametrize('path,value', [
        ('packages.allow_unscanned', 1),
        ('network.web_enabled', 'yes'),
        ('audit.retention_days', True),
        ('quotas.cpu_cores', '2'),
    ])
    def test_wrong_types_rejected(self, path, value):
        if '.' in path:
            section, key = path.split('.')
            settings = {section: {key: value}}
        else:
            settings = {path: value}
        with pytest.raises(WorkspaceValidationError):
            normalize_policy(settings)

    def test_only_stable_update_channel(self):
        assert normalize_policy({'updates': {'channel': 'stable'}})['updates']['channel'] == 'stable'
        with pytest.raises(WorkspaceValidationError):
            normalize_policy({'updates': {'channel': 'nightly'}})

    def test_patch_merge_and_layers(self):
        merged = merge_policy_patch(default_policy(), {'network': {'web_enabled': False}, 'presentation_mode': 'guided'})
        assert merged['network'] == {'web_enabled': False, 'allow_project_grants': True}
        assert merged['presentation_mode'] == 'guided'
        layered = resolve_policy([
            {'presentation_mode': 'guided', 'content': {'age_profile': 'teen'}},
            {'network': {'web_enabled': False}},
            {'presentation_mode': 'automatic'},
            None,
        ])
        assert layered['presentation_mode'] == 'automatic'
        assert layered['content']['age_profile'] == 'teen'
        assert layered['network']['web_enabled'] is False
        assert layered['network']['allow_project_grants'] is True

    def test_layer_validation(self):
        with pytest.raises(WorkspaceValidationError):
            resolve_policy(['not-an-object'])
        with pytest.raises(PolicyBoundaryError):
            resolve_policy([{'host_access': True}])

    def test_preview_reports_plain_language_changes(self):
        preview = preview_policy(default_policy(), {
            'presentation_mode': 'technical',
            'packages': {'allow_unscanned': False},
            'network': {'web_enabled': False, 'allow_project_grants': False},
            'review': {'external_actions': {'share': 'blocked', 'publish': 'blocked'}},
            'content': {'age_profile': 'teen', 'blocked_categories': ['substance_promotion']},
            'audit': {'retention_days': 30},
            'quotas': {'cpu_cores': 4, 'memory_mb': 2048, 'disk_mb': 1024, 'session_minutes': 60},
        })
        assert preview['changed'] is True
        paths = {change['path']: change for change in preview['changes']}
        assert 'presentation_mode' in paths
        assert 'packages.allow_unscanned' in paths
        assert 'network.web_enabled' in paths
        assert 'review.external_actions.share' in paths
        assert 'content.blocked_categories' in paths
        assert 'content.age_profile' in paths
        assert 'quotas.cpu_cores' in paths
        assert all(change['effect'] for change in preview['changes'])
        assert preview['boundary'] == BOUNDARY_INVARIANTS
        assert preview['mode'] == 'technical'
        assert len(describe_effects(preview)) == len(preview['changes'])

    def test_no_change_preview(self):
        preview = preview_policy(default_policy(), {})
        assert preview['changed'] is False
        assert preview['changes'] == []
        assert describe_effects(preview) == []


class TestSecurityHelpers:
    def test_supervisor_tokens_are_prefixed_hashed_and_not_stored_plain(self):
        token = generate_supervisor_token()
        assert token.startswith('gws_sup_')
        assert len(token) > 32
        digest = hash_supervisor_token(token)
        assert len(digest) == 64
        assert token not in digest
        assert verify_supervisor_token(digest, token) is True
        assert verify_supervisor_token(digest, token + 'x') is False
        assert verify_supervisor_token(digest, 'not-a-supervisor-token') is False
        assert generate_supervisor_token() != token

    def test_parse_iso_datetime_requires_timezone(self):
        assert parse_iso_datetime('2026-01-01T00:00:00Z').tzinfo is not None
        assert parse_iso_datetime('2026-01-01T05:00:00+05:00').hour == 0
        for value in ['', '2026-01-01T00:00:00', 'not-a-date', None]:
            with pytest.raises((ValueError, TypeError)):
                parse_iso_datetime(value)

    def test_ed25519_key_normalization_and_signature(self):
        private_key, public_b64 = generate_signing_key()
        canonical, raw = normalize_ed25519_public_key('  ' + public_b64 + '\n')
        assert canonical == public_b64
        assert len(raw) == 32
        payload = b'guardian-workspace-test'
        signature = private_key.sign(payload)
        import base64

        sig_b64 = base64.b64encode(signature).decode('ascii')
        assert verify_ed25519_signature(public_b64, payload, sig_b64) is True
        assert verify_ed25519_signature(public_b64, payload + b'x', sig_b64) is False
        assert verify_ed25519_signature(public_b64, payload, 'not-base64') is False
        with pytest.raises(ValueError):
            normalize_ed25519_public_key('short')


class TestWorkspaceServiceLifecycle:
    def test_create_workspace_returns_token_once_and_initial_version(self, db_session):
        family = make_family(db_session)
        result = create_workspace(db_session, family['child'], policy={'presentation_mode': 'guided'})
        workspace = result['workspace']
        assert workspace['public_id'].startswith('ws_')
        assert result['supervisor_token'].startswith('gws_sup_')
        assert workspace['state'] == 'requested'
        assert workspace['desired_state'] == 'running'
        assert workspace['desired_revision'] == 1
        assert workspace['pending_action'] == 'launch'
        assert workspace['policy_version'] == 1
        assert workspace['policy']['settings']['presentation_mode'] == 'guided'
        assert workspace['policy']['source'] == 'initial'
        assert workspace['managed_user']['id'] == family['child'].id
        assert workspace['profile']['key'] == 'starter'
        assert workspace['supervisor']['has_signing_key'] is False
        assert workspace['audit']['last_sequence'] == 0

        row = Workspace.query.filter_by(public_id=workspace['public_id']).first()
        assert row is not None
        assert row.supervisor_token_hash != result['supervisor_token']
        assert verify_supervisor_token(row.supervisor_token_hash, result['supervisor_token'])
        assert WorkspacePolicyVersion.query.filter_by(workspace_id=row.id).count() == 1

    def test_create_workspace_validation_and_not_found(self, db_session):
        family = make_family(db_session)
        with pytest.raises(WorkspaceNotFound):
            service.create_workspace({'managed_user_id': 99999, 'name': 'x'})
        with pytest.raises(WorkspaceValidationError):
            service.create_workspace({'managed_user_id': family['child'].id, 'name': ''})
        with pytest.raises(WorkspaceValidationError):
            service.create_workspace({'managed_user_id': family['child'].id, 'name': 'x', 'extra': 1})
        with pytest.raises(WorkspaceValidationError):
            service.create_workspace({'managed_user_id': family['child'].id, 'name': 'x', 'profile_key': 'nope'})
        with pytest.raises(PolicyBoundaryError):
            service.create_workspace({
                'managed_user_id': family['child'].id, 'name': 'x', 'policy': {'lan_access': True},
            })
        assert Workspace.query.count() == 0

    def test_workspace_isolation_helper_and_deleted_lookup(self, db_session):
        family = make_family(db_session)
        other = make_family(db_session, suffix='b')
        created = create_workspace(db_session, family['child'])
        public_id = created['workspace']['public_id']
        assert service.get_workspace(public_id).id is not None
        assert service.get_workspace(str(service.get_workspace(public_id).id)).public_id == public_id
        assert service.get_workspace_for_supervisor(public_id).public_id == public_id
        with pytest.raises(WorkspaceNotFound):
            service.get_workspace('ws_doesnotexist0000')
        assert service.list_workspaces(managed_user_ids=[family['child'].id])[0]['public_id'] == public_id
        assert service.list_workspaces(managed_user_ids=[other['child'].id]) == []

        service.apply_lifecycle_action(service.get_workspace(public_id), 'delete')
        db_session.commit()
        with pytest.raises(WorkspaceNotFound):
            service.get_workspace(public_id)
        assert service.get_workspace(public_id, include_deleted=True).deleted_at is not None
        assert service.list_workspaces(managed_user_ids=[family['child'].id]) == []
        assert len(service.list_workspaces(managed_user_ids=[family['child'].id], include_deleted=True)) == 1

    def test_policy_apply_versioning_preview_conflict_and_rollback(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])

        preview = service.preview_workspace_policy(workspace, {'presentation_mode': 'technical'})
        assert preview['changed'] is True
        assert preview['current_version'] == 1
        assert preview['effects']

        unchanged = service.apply_workspace_policy(workspace, {'presentation_mode': 'automatic'})
        assert unchanged['changed'] is False
        assert unchanged['policy']['version'] == 1

        applied = service.apply_workspace_policy(
            workspace,
            {'presentation_mode': 'guided', 'network': {'web_enabled': False}},
            note='test change',
            expected_version=1,
        )
        db_session.commit()
        assert applied['changed'] is True
        assert applied['policy']['version'] == 2
        assert applied['policy']['note'] == 'test change'
        assert applied['policy']['settings']['presentation_mode'] == 'guided'
        assert applied['policy']['settings']['network']['web_enabled'] is False

        with pytest.raises(WorkspaceConflict) as exc:
            service.apply_workspace_policy(workspace, {'presentation_mode': 'automatic'}, expected_version=1)
        assert exc.value.code == 'policy_version_conflict'

        rolled = service.rollback_workspace_policy(workspace, 1, note='go back')
        db_session.commit()
        assert rolled['changed'] is True
        assert rolled['policy']['version'] == 3
        assert rolled['policy']['source'] == 'rollback'
        assert rolled['policy']['rolled_back_from_version'] == 1
        assert rolled['policy']['settings']['presentation_mode'] == 'automatic'
        assert rolled['policy']['settings']['network']['web_enabled'] is True
        assert [v['version'] for v in service.list_policy_versions(workspace)] == [3, 2, 1]

        no_op = service.rollback_workspace_policy(workspace, 3)
        assert no_op['changed'] is False
        with pytest.raises(WorkspaceNotFound):
            service.rollback_workspace_policy(workspace, 99)

    def test_policy_apply_on_deleted_workspace_conflicts(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        service.apply_lifecycle_action(workspace, 'delete')
        db_session.flush()
        with pytest.raises(WorkspaceConflict):
            service.apply_workspace_policy(workspace, {'presentation_mode': 'guided'})
        with pytest.raises(WorkspaceConflict):
            service.rollback_workspace_policy(workspace, 1)

    def test_lifecycle_actions_update_desired_state_and_revision(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        expectations = {
            'launch': ('running', 'launch'),
            'pause': ('paused', 'pause'),
            'stop': ('stopped', 'stop'),
            'reset_tools': ('stopped', 'reset_tools'),
            'reset_clean': ('stopped', 'reset_clean'),
        }
        revision = workspace.desired_revision
        for action, (desired_state, pending_action) in expectations.items():
            result = service.apply_lifecycle_action(workspace, action, note='test')
            db_session.flush()
            revision += 1
            assert result['action'] == action
            assert workspace.desired_state == desired_state
            assert workspace.pending_action == pending_action
            assert workspace.desired_revision == revision
        with pytest.raises(WorkspaceValidationError):
            service.apply_lifecycle_action(workspace, 'explode')

    def test_delete_soft_deletes_and_revokes_grants(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        # Simulate a supervisor submitting a reviewed network grant.
        from src.workspaces.review import evaluate_review_request

        evaluate_review_request(workspace, {
            'request_id': 'req-grant-1',
            'action_type': 'project_network_grant',
            'project_name': 'Weather project',
            'destinations': ['api.example.com'],
            'protocols': ['https'],
            'expires_in_minutes': 60,
            'files': [{'path': 'app.py', 'content': 'print("hello")'}],
        })
        db_session.flush()
        result = service.apply_lifecycle_action(workspace, 'delete', note='done')
        db_session.flush()
        assert len(result['revoked_grants']) == 1
        assert result['revoked_grants'][0]['status'] == 'revoked'
        assert workspace.deleted_at is not None
        assert workspace.desired_state == 'deleted'

    def test_supervisor_authentication_and_key_registration(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        token = created['supervisor_token']
        ref = created['workspace']['public_id']
        workspace = service.get_workspace(ref)
        assert service.authenticate_supervisor(ref, token).id == workspace.id
        for bad_token in [None, '', 'gws_sup_wrong', token + 'x', 'Bearer ' + token]:
            with pytest.raises(WorkspaceError) as exc:
                service.authenticate_supervisor(ref, bad_token)
            assert exc.value.code == 'not_authenticated'

        private_key, public_b64 = generate_signing_key()
        result = service.register_supervisor_key(workspace, {'key_id': 'key-1', 'public_key': public_b64})
        db_session.flush()
        assert result['key_id'] == 'key-1'
        assert result['duplicate'] is False
        assert workspace.supervisor_public_key == public_b64
        # Idempotent re-registration with same key.
        again = service.register_supervisor_key(workspace, {'key_id': 'key-1', 'public_key': public_b64})
        assert again['duplicate'] is True
        # Different key or key id conflicts.
        _, other_public = generate_signing_key()
        with pytest.raises(WorkspaceConflict):
            service.register_supervisor_key(workspace, {'key_id': 'key-1', 'public_key': other_public})
        with pytest.raises(WorkspaceConflict):
            service.register_supervisor_key(workspace, {'key_id': 'key-2', 'public_key': public_b64})
        with pytest.raises(WorkspaceValidationError):
            service.register_supervisor_key(workspace, {'key_id': 'bad key!', 'public_key': public_b64})

    def test_supervisor_state_report_acknowledges_revision_and_records_audit(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        bootstrap = service.supervisor_bootstrap(workspace)
        assert bootstrap['desired_revision'] == 1
        assert bootstrap['pending_action'] == 'launch'
        assert bootstrap['policy']['presentation_mode'] == 'automatic'
        assert bootstrap['boundary'] == BOUNDARY_INVARIANTS
        assert bootstrap['workspace']['supervisor']['has_signing_key'] is False

        before = utc_now()
        reported = service.report_supervisor_state(workspace, {
            'state': 'running',
            'state_detail': 'ready',
            'desired_revision': 1,
            'supervisor_id': 'sup-local-1',
            'resources': {'cpu_cores': 2, 'memory_mb': 1024},
        })
        db_session.commit()
        assert reported['state'] == 'running'
        assert workspace.pending_action is None
        assert workspace.supervisor_revision_ack == 1
        assert workspace.supervisor_id == 'sup-local-1'
        from src.workspaces.security import ensure_utc
        assert ensure_utc(workspace.supervisor_last_seen_at) >= before
        assert workspace.supervisor_resources_json == {'cpu_cores': 2, 'memory_mb': 1024}
        events = __import__('src.workspaces.audit', fromlist=['list_audit_events']).list_audit_events(workspace)
        assert any(event['event_type'] == 'supervisor_state' and event['outcome'] == 'running' for event in events)

        with pytest.raises(WorkspaceValidationError):
            service.report_supervisor_state(workspace, {'state': 'exploded'})
        with pytest.raises(WorkspaceValidationError):
            service.report_supervisor_state(workspace, {'state': 'running', 'extra': True})
        with pytest.raises(WorkspaceValidationError):
            service.report_supervisor_state(workspace, {'state': 'running', 'desired_revision': -1})
