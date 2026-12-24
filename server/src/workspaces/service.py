"""Workspace lifecycle, policy versions and supervisor access for Guardian Workspaces."""

from __future__ import annotations

import secrets

from src.models.core import db
from src.models.user import ManagedUser
from src.models.workspace import (
    Workspace,
    WorkspaceBackupAction,
    WorkspaceDisplaySession,
    WorkspaceNetworkGrant,
    WorkspacePolicyLayer,
    WorkspacePolicyVersion,
    WorkspaceSecurityLab,
    WorkspaceSnapshot,
)
from src.workspaces import backups, display, layers, security_lab, control_signing
from src.workspaces.audit import append_platform_event, summarize_workspace
from src.workspaces.catalog import DEFAULT_PROFILE_KEY, get_profile
from src.workspaces.errors import (
    WorkspaceAuthError,
    WorkspaceConflict,
    WorkspaceNotFound,
    WorkspaceValidationError,
)
from src.workspaces.policy import (
    AGE_PROFILE_LABELS,
    ACTION_LABELS,
    CONTENT_CATEGORY_LABELS,
    PRESENTATION_MODES,
    default_policy,
    describe_effects,
    extract_policy_patch,
    immutable_boundary,
    merge_policy_patch,
    normalize_policy,
    preview_policy,
    prune_policy_patch,
    resolve_policy,
)
from src.workspaces.security import (
    KEY_ID_PATTERN,
    PUBLIC_ID_PATTERN,
    canonical_json,
    ensure_utc,
    generate_supervisor_token,
    generate_workspace_public_id,
    hash_supervisor_token,
    isoformat_z,
    normalize_ed25519_public_key,
    utc_now,
    verify_supervisor_token,
)

LIFECYCLE_ACTIONS = ('launch', 'pause', 'stop', 'reset_tools', 'reset_clean', 'delete')
OBSERVED_STATES = (
    'requested',
    'starting',
    'running',
    'paused',
    'stopped',
    'resetting',
    'error',
    'deleting',
    'deleted',
)


def _text(value, field, *, max_length, required=True):
    if value is None:
        if required:
            raise WorkspaceValidationError(f'{field} is required.', code='invalid_workspace')
        return None
    if not isinstance(value, str):
        raise WorkspaceValidationError(f'{field} must be text.', code='invalid_workspace')
    value = value.strip()
    if required and not value:
        raise WorkspaceValidationError(f'{field} is required.', code='invalid_workspace')
    if len(value) > max_length:
        raise WorkspaceValidationError(
            f'{field} must be at most {max_length} characters.',
            code='invalid_workspace',
        )
    return value or None


def _serialize_policy_version(version, *, include_settings=True, workspace=None):
    if version is None:
        settings = default_policy()
        payload = {
            'version': None,
            'note': None,
            'source': 'default',
            'rolled_back_from_version': None,
            'created_by': None,
            'created_at': None,
        }
    else:
        settings = version.settings_json if isinstance(version.settings_json, dict) else default_policy()
        if workspace is not None:
            settings = layers.effective_settings_for(workspace, version=version)
        payload = {
            'version': version.version,
            'note': version.note,
            'source': version.source,
            'rolled_back_from_version': version.rolled_back_from_version,
            'created_by': version.created_by,
            'created_at': isoformat_z(version.created_at),
        }
    if include_settings:
        payload['settings'] = settings
    payload['boundary'] = immutable_boundary()
    return payload


def current_policy_version(workspace):
    return (
        WorkspacePolicyVersion.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspacePolicyVersion.version.desc())
        .first()
    )


def current_policy_settings(workspace):
    version = current_policy_version(workspace)
    if version is None:
        return default_policy()
    return layers.effective_settings_for(workspace, version=version)


def list_policy_versions(workspace):
    rows = (
        WorkspacePolicyVersion.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspacePolicyVersion.version.desc())
        .all()
    )
    return [_serialize_policy_version(row, workspace=workspace) for row in rows]


def serialize_workspace(workspace, *, include_current_policy=True):
    profile = None
    try:
        profile = get_profile(workspace.profile_key)
    except WorkspaceValidationError:
        profile = None
    current = current_policy_version(workspace)
    payload = {
        'id': workspace.id,
        'public_id': workspace.public_id,
        'name': workspace.name,
        'household_id': workspace.household_id,
        'managed_user': {
            'id': workspace.managed_user_id,
            'username': workspace.managed_user.username if workspace.managed_user else None,
        },
        'profile_key': workspace.profile_key,
        'profile_version': workspace.profile_version,
        'profile': profile,
        'state': workspace.state,
        'state_detail': workspace.state_detail,
        'desired_state': workspace.desired_state,
        'desired_revision': workspace.desired_revision,
        'pending_action': workspace.pending_action,
        'supervisor': {
            'id': workspace.supervisor_id,
            'key_id': workspace.supervisor_key_id,
            'has_signing_key': bool(workspace.supervisor_public_key),
            'last_seen_at': isoformat_z(workspace.supervisor_last_seen_at) if workspace.supervisor_last_seen_at else None,
            'revision_ack': workspace.supervisor_revision_ack,
            'resources': workspace.supervisor_resources_json,
        },
        'policy_version': current.version if current else None,
        'audit': {
            'last_sequence': workspace.last_audit_sequence,
            'last_batch_hash': workspace.last_batch_hash,
        },
        'created_at': isoformat_z(workspace.created_at),
        'updated_at': isoformat_z(workspace.updated_at),
        'deleted_at': isoformat_z(workspace.deleted_at) if workspace.deleted_at else None,
    }
    if include_current_policy:
        payload['policy'] = _serialize_policy_version(current, workspace=workspace)
    if workspace.profile_key == security_lab.SECURITY_LAB_PROFILE:
        payload['security_lab'] = security_lab.serialize_lab(workspace)
    return payload


def _new_public_id():
    for _ in range(10):
        candidate = generate_workspace_public_id()
        if PUBLIC_ID_PATTERN.match(candidate) and Workspace.query.filter_by(public_id=candidate).first() is None:
            return candidate
    raise WorkspaceConflict('Could not allocate a workspace id; try again.', code='workspace_id_exhausted')


def create_workspace(payload, *, actor='parent'):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Workspace request must be an object.', code='invalid_workspace')
    allowed = {'managed_user_id', 'name', 'profile_key', 'policy', 'note', 'security_lab_confirmation'}
    extra = set(payload) - allowed
    if extra:
        raise WorkspaceValidationError(
            f'Workspace request contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_workspace',
        )
    managed_user_id = payload.get('managed_user_id')
    if isinstance(managed_user_id, bool) or not isinstance(managed_user_id, int):
        raise WorkspaceValidationError('managed_user_id is required and must be a whole number.', code='invalid_workspace')
    child = db.session.get(ManagedUser, managed_user_id)
    if child is None:
        raise WorkspaceNotFound('Child profile not found.')
    name = _text(payload.get('name'), 'name', max_length=80)
    profile_key = _text(payload.get('profile_key') or DEFAULT_PROFILE_KEY, 'profile_key', max_length=32)
    profile = get_profile(profile_key)
    note = _text(payload.get('note'), 'note', max_length=240, required=False)
    confirmation = payload.get('security_lab_confirmation')
    if confirmation is not None and not isinstance(confirmation, bool):
        raise WorkspaceValidationError(
            'security_lab_confirmation must be true or false.',
            code='invalid_workspace',
        )
    if profile['key'] == security_lab.SECURITY_LAB_PROFILE:
        if confirmation is not True:
            raise WorkspaceValidationError(
                'Confirm the separate isolated security-lab profile with synthetic targets and no real internet.',
                code='security_lab_confirmation_required',
            )
    elif confirmation:
        raise WorkspaceValidationError(
            'security_lab_confirmation is only valid for the security-lab profile.',
            code='invalid_workspace',
        )
    overrides = extract_policy_patch(payload.get('policy') or {})
    token = generate_supervisor_token()
    now = utc_now()
    workspace = Workspace(
        public_id=_new_public_id(),
        household_id=child.household_id,
        managed_user_id=child.id,
        name=name,
        profile_key=profile['key'],
        profile_version=profile['profile_version'],
        state='requested',
        state_detail='Waiting for the workspace supervisor to launch this profile.',
        desired_state='running',
        desired_revision=1,
        pending_action='launch',
        supervisor_token_hash=hash_supervisor_token(token),
        last_audit_sequence=0,
        created_at=now,
        updated_at=now,
    )
    db.session.add(workspace)
    db.session.flush()
    effective = layers.effective_settings_for(workspace, overrides=overrides)
    policy_version = WorkspacePolicyVersion(
        workspace_id=workspace.id,
        workspace=workspace,
        version=1,
        settings_json=effective,
        overrides_json=overrides,
        note=note or 'Initial workspace policy.',
        source='initial',
        created_by=actor,
        created_at=now,
    )
    db.session.add(policy_version)
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='workspace_created',
        origin='guardian',
        action='workspace.create',
        actor=actor,
        target=workspace.public_id,
        outcome='created',
        policy_version=1,
        data={
            'workspace_id': workspace.id,
            'public_id': workspace.public_id,
            'name': workspace.name,
            'profile_key': workspace.profile_key,
            'profile_version': workspace.profile_version,
            'managed_user_id': workspace.managed_user_id,
            'presentation_mode': effective.get('presentation_mode'),
            'workspace_overrides': sorted(overrides.keys()),
            'boundary': immutable_boundary(),
            'note': note,
        },
        occurred_at=now,
    )
    append_platform_event(
        workspace,
        event_type='policy',
        origin='guardian',
        action='policy.initial',
        actor=actor,
        target=workspace.public_id,
        outcome='applied',
        policy_version=1,
        data={'version': 1, 'source': 'initial', 'note': note or 'Initial workspace policy.'},
        occurred_at=now,
    )
    if workspace.profile_key == security_lab.SECURITY_LAB_PROFILE:
        security_lab.create_lab_record(workspace, actor=actor, note=note)
    db.session.flush()
    return {
        'workspace': serialize_workspace(workspace),
        'supervisor_token': token,
    }


def list_workspaces(*, managed_user_ids=None, include_deleted=False):
    query = Workspace.query
    if managed_user_ids is not None:
        ids = list(managed_user_ids)
        if not ids:
            return []
        query = query.filter(Workspace.managed_user_id.in_(ids))
    if not include_deleted:
        query = query.filter(Workspace.deleted_at.is_(None))
    rows = query.order_by(Workspace.created_at.desc(), Workspace.id.desc()).all()
    return [serialize_workspace(row) for row in rows]


def get_workspace(ref, *, include_deleted=False):
    workspace = None
    if isinstance(ref, int) or (isinstance(ref, str) and ref.isdigit()):
        workspace = db.session.get(Workspace, int(ref))
    if workspace is None and isinstance(ref, str):
        workspace = Workspace.query.filter_by(public_id=ref).first()
    if workspace is None or (workspace.deleted_at is not None and not include_deleted):
        raise WorkspaceNotFound('Workspace not found.')
    return workspace


def get_workspace_for_supervisor(ref):
    workspace = None
    if isinstance(ref, str) and PUBLIC_ID_PATTERN.match(ref):
        workspace = Workspace.query.filter_by(public_id=ref).first()
    if workspace is None and (isinstance(ref, int) or (isinstance(ref, str) and ref.isdigit())):
        workspace = db.session.get(Workspace, int(ref))
    if workspace is None:
        raise WorkspaceNotFound('Workspace not found.')
    return workspace


def rotate_supervisor_token(workspace, *, actor='parent'):
    """Replace the workspace supervisor token, invalidating the previous one."""
    token = generate_supervisor_token()
    workspace.supervisor_token_hash = hash_supervisor_token(token)
    append_platform_event(
        workspace,
        event_type='supervisor_token_rotated',
        origin='guardian',
        action='supervisor.token_rotate',
        actor=actor,
        target=workspace.public_id,
        outcome='rotated',
        policy_version=getattr(current_policy_version(workspace), 'version', None),
        data={'previous_token_invalidated': True},
    )
    return {'workspace': serialize_workspace(workspace), 'supervisor_token': token}


def authenticate_supervisor(ref, token):
    generic = 'Supervisor credentials are missing or invalid.'
    if not isinstance(token, str) or not token.strip():
        raise WorkspaceAuthError(generic)
    workspace = get_workspace_for_supervisor(ref)
    if not verify_supervisor_token(workspace.supervisor_token_hash, token.strip()):
        raise WorkspaceAuthError(generic)
    return workspace


def workspace_detail(workspace):
    payload = serialize_workspace(workspace)
    payload['policy_versions'] = list_policy_versions(workspace)
    payload['boundary'] = immutable_boundary()
    payload['content_categories'] = [
        {'key': key, 'label': CONTENT_CATEGORY_LABELS.get(key, key)}
        for key in sorted(CONTENT_CATEGORY_LABELS)
    ]
    payload['age_profiles'] = [
        {'key': key, 'label': AGE_PROFILE_LABELS.get(key, key)}
        for key in sorted(AGE_PROFILE_LABELS)
    ]
    payload['presentation_modes'] = list(PRESENTATION_MODES)
    payload['external_action_labels'] = dict(ACTION_LABELS)
    payload['policy_layers'] = layers.policy_layers_for_workspace(workspace)
    payload['security_lab'] = security_lab.lab_view(workspace)
    settings = current_policy_settings(workspace)
    payload['backups'] = {
        'schedule': settings.get('backups') if isinstance(settings, dict) else None,
        'snapshots': backups.list_snapshots(workspace),
        'actions': backups.list_actions(workspace),
    }
    payload['summary'] = summarize_workspace(workspace, presentation_mode=settings.get('presentation_mode'))
    return payload


def preview_workspace_policy(workspace, proposed):
    current = current_policy_settings(workspace)
    preview = preview_policy(current, proposed)
    preview['effects'] = describe_effects(preview)
    preview['current_version'] = getattr(current_policy_version(workspace), 'version', None)
    return preview


def apply_workspace_policy(workspace, proposed, *, note=None, actor='parent', expected_version=None):
    if workspace.deleted_at is not None:
        raise WorkspaceConflict('Deleted workspaces cannot change policy.', code='workspace_deleted')
    if isinstance(expected_version, bool) or (expected_version is not None and not isinstance(expected_version, int)):
        raise WorkspaceValidationError('expected_version must be a whole number.', code='invalid_policy')
    current_version = current_policy_version(workspace)
    current_number = current_version.version if current_version else None
    if expected_version is not None and current_number is not None and expected_version != current_number:
        raise WorkspaceConflict(
            f'Policy version is now {current_number}; reload before applying changes.',
            code='policy_version_conflict',
            details={'current_version': current_number},
        )
    note_text = _text(note, 'note', max_length=240, required=False)
    preview = preview_policy(current_policy_settings(workspace), proposed if proposed is not None else {})
    if not preview['changed']:
        return {
            'changed': False,
            'policy': _serialize_policy_version(current_version, workspace=workspace),
            'preview': preview,
        }
    next_version = (current_version.version if current_version else 0) + 1
    now = utc_now()
    old_overrides = layers.version_overrides(current_version) if current_version else {}
    new_overrides = layers.apply_changes_to_overrides(
        workspace, old_overrides, preview['changes'], preview['settings'],
    )
    effective = layers.effective_settings_for(workspace, overrides=new_overrides)
    version = WorkspacePolicyVersion(
        workspace_id=workspace.id,
        workspace=workspace,
        version=next_version,
        settings_json=effective,
        overrides_json=new_overrides,
        note=note_text,
        source='parent',
        created_by=actor,
        created_at=now,
    )
    db.session.add(version)
    workspace.updated_at = now
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='policy',
        origin='guardian',
        action='policy.update',
        actor=actor,
        target=workspace.public_id,
        outcome='applied',
        policy_version=next_version,
        rule_id='presentation_mode' if any(change['path'] == 'presentation_mode' for change in preview['changes']) else None,
        data={
            'version': next_version,
            'previous_version': current_number,
            'note': note_text,
            'changes': preview['changes'],
            'effects': describe_effects(preview),
        },
        occurred_at=now,
    )
    db.session.flush()
    return {
        'changed': True,
        'policy': _serialize_policy_version(version, workspace=workspace),
        'preview': preview,
    }


def rollback_workspace_policy(workspace, target_version, *, note=None, actor='parent'):
    if workspace.deleted_at is not None:
        raise WorkspaceConflict('Deleted workspaces cannot change policy.', code='workspace_deleted')
    if isinstance(target_version, bool) or not isinstance(target_version, int):
        raise WorkspaceValidationError('target_version must be a whole number.', code='invalid_policy')
    target = WorkspacePolicyVersion.query.filter_by(workspace_id=workspace.id, version=target_version).first()
    if target is None:
        raise WorkspaceNotFound('Policy version not found.')
    current = current_policy_version(workspace)
    if current is not None and current.version == target_version:
        return {
            'changed': False,
            'policy': _serialize_policy_version(current, workspace=workspace),
        }
    note_text = _text(note, 'note', max_length=240, required=False)
    target_overrides = layers.version_overrides(target)
    settings = layers.effective_settings_for(workspace, overrides=target_overrides)
    next_version = (current.version if current else 0) + 1
    now = utc_now()
    version = WorkspacePolicyVersion(
        workspace_id=workspace.id,
        workspace=workspace,
        version=next_version,
        settings_json=settings,
        overrides_json=target_overrides,
        note=note_text or f'Rolled back to policy version {target_version}.',
        source='rollback',
        rolled_back_from_version=target_version,
        created_by=actor,
        created_at=now,
    )
    db.session.add(version)
    workspace.updated_at = now
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='policy',
        origin='guardian',
        action='policy.rollback',
        actor=actor,
        target=workspace.public_id,
        outcome='rolled_back',
        policy_version=next_version,
        rule_id='rollback',
        data={
            'version': next_version,
            'target_version': target_version,
            'note': version.note,
            'settings': settings,
        },
        occurred_at=now,
    )
    db.session.flush()
    return {'changed': True, 'policy': _serialize_policy_version(version, workspace=workspace)}


def _revoke_grants_for_cleanup(workspace, *, reason):
    from src.workspaces.review import serialize_grant

    now = utc_now()
    grants = WorkspaceNetworkGrant.query.filter_by(workspace_id=workspace.id, status='active').all()
    revoked = []
    for grant in grants:
        grant.status = 'revoked'
        grant.revoked_at = now
        grant.updated_at = now
        grant.note = reason[:240]
        revoked.append(serialize_grant(grant))
    return revoked


def apply_lifecycle_action(workspace, action, *, note=None, actor='parent'):
    if action not in LIFECYCLE_ACTIONS:
        raise WorkspaceValidationError(
            f'Lifecycle action must be one of: {", ".join(LIFECYCLE_ACTIONS)}.',
            code='invalid_lifecycle_action',
        )
    if workspace.deleted_at is not None:
        raise WorkspaceConflict('This workspace has been deleted.', code='workspace_deleted')
    note_text = _text(note, 'note', max_length=240, required=False)
    now = utc_now()
    desired_map = {
        'launch': 'running',
        'pause': 'paused',
        'stop': 'stopped',
        'delete': 'deleted',
    }
    previous_desired = workspace.desired_state
    workspace.desired_revision = (workspace.desired_revision or 0) + 1
    workspace.pending_action = action
    if action in desired_map:
        workspace.desired_state = desired_map[action]
    if action == 'launch':
        workspace.state_detail = 'Launch requested; waiting for the supervisor to report the new state.'
    elif action == 'pause':
        workspace.state_detail = 'Pause requested; waiting for the supervisor.'
    elif action == 'stop':
        workspace.state_detail = 'Stop requested; waiting for the supervisor.'
    elif action == 'reset_tools':
        workspace.state_detail = 'Toolchain reset requested; project files are intended to remain.'
    elif action == 'reset_clean':
        workspace.state_detail = 'Clean reset requested; project files and installed tools will be cleared by the supervisor.'
    elif action == 'delete':
        workspace.deleted_at = now
        workspace.state_detail = 'Delete requested; waiting for the supervisor to remove workspace resources.'
    workspace.updated_at = now
    revoked_grants = []
    if action in {'delete', 'reset_clean'}:
        reason = 'Workspace deleted.' if action == 'delete' else 'Workspace was clean-reset.'
        revoked_grants = _revoke_grants_for_cleanup(workspace, reason=reason)
        for grant in revoked_grants:
            append_platform_event(
                workspace,
                event_type='network_grant_revoked',
                origin='guardian',
                action='grant.revoke',
                actor=actor,
                target=grant['project_name'],
                outcome='revoked',
                rule_id='workspace_cleanup',
                policy_version=getattr(current_policy_version(workspace), 'version', None),
                data={'grant_id': grant['id'], 'review_id': grant['review_id'], 'reason': reason},
                occurred_at=now,
            )
    append_platform_event(
        workspace,
        event_type='lifecycle',
        origin='guardian',
        action=f'workspace.{action}',
        actor=actor,
        target=workspace.public_id,
        outcome='requested',
        rule_id=action,
        policy_version=getattr(current_policy_version(workspace), 'version', None),
        data={
            'action': action,
            'previous_desired_state': previous_desired,
            'desired_state': workspace.desired_state,
            'desired_revision': workspace.desired_revision,
            'pending_action': workspace.pending_action,
            'note': note_text,
            'revoked_grant_ids': [grant['id'] for grant in revoked_grants],
        },
        occurred_at=now,
    )
    db.session.flush()
    return {
        'workspace': serialize_workspace(workspace),
        'action': action,
        'revoked_grants': revoked_grants,
    }


def register_supervisor_key(workspace, payload):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Signing key request must be an object.', code='invalid_supervisor_key')
    extra = set(payload) - {'key_id', 'public_key'}
    if extra:
        raise WorkspaceValidationError(
            f'Signing key request contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_supervisor_key',
        )
    key_id = _text(payload.get('key_id'), 'key_id', max_length=64)
    if not KEY_ID_PATTERN.match(key_id):
        raise WorkspaceValidationError(
            'key_id may contain letters, numbers, dots, underscores and hyphens only.',
            code='invalid_supervisor_key',
        )
    try:
        public_key, _ = normalize_ed25519_public_key(payload.get('public_key'))
    except (ValueError, TypeError) as exc:
        raise WorkspaceValidationError(str(exc), code='invalid_supervisor_key') from exc
    if workspace.supervisor_public_key and workspace.supervisor_key_id:
        if workspace.supervisor_key_id == key_id and workspace.supervisor_public_key == public_key:
            return {
                'key_id': workspace.supervisor_key_id,
                'public_key': workspace.supervisor_public_key,
                'duplicate': True,
            }
        raise WorkspaceConflict(
            'A different signing key is already registered for this workspace.',
            code='supervisor_key_conflict',
        )
    workspace.supervisor_key_id = key_id
    workspace.supervisor_public_key = public_key
    workspace.updated_at = utc_now()
    append_platform_event(
        workspace,
        event_type='supervisor_state',
        origin='guardian',
        action='supervisor.key_register',
        actor='supervisor',
        target=workspace.public_id,
        outcome='registered',
        rule_id='ed25519',
        policy_version=getattr(current_policy_version(workspace), 'version', None),
        data={'key_id': key_id},
    )
    db.session.flush()
    return {'key_id': key_id, 'public_key': public_key, 'duplicate': False}


def supervisor_bootstrap(workspace):
    from src.workspaces.review import list_grants

    policy_version = current_policy_version(workspace)
    settings = current_policy_settings(workspace)
    grants = [
        grant for grant in list_grants(workspace)
        if grant.get('status') == 'active' and not grant.get('expired')
    ]
    return control_signing.sign_bootstrap({
        'workspace': serialize_workspace(workspace, include_current_policy=False),
        'desired_state': workspace.desired_state,
        'desired_revision': workspace.desired_revision,
        'pending_action': workspace.pending_action,
        'profile': serialize_workspace(workspace).get('profile'),
        'policy_version': policy_version.version if policy_version else None,
        'policy': settings,
        'boundary': immutable_boundary(),
        'supervisor': {
            'key_id': workspace.supervisor_key_id,
            'public_key': workspace.supervisor_public_key,
            'revision_ack': workspace.supervisor_revision_ack,
        },
        'network_grants': grants,
        'backup_actions': backups.pending_actions_payload(workspace),
        'backup_schedule': settings.get('backups') if isinstance(settings, dict) else None,
    })


def report_supervisor_state(workspace, payload):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('State report must be an object.', code='invalid_state_report')
    extra = set(payload) - {'state', 'state_detail', 'desired_revision', 'resources', 'supervisor_id'}
    if extra:
        raise WorkspaceValidationError(
            f'State report contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_state_report',
        )
    state = _text(payload.get('state'), 'state', max_length=20)
    if state not in OBSERVED_STATES:
        raise WorkspaceValidationError(
            f'state must be one of: {", ".join(OBSERVED_STATES)}.',
            code='invalid_state_report',
        )
    state_detail = _text(payload.get('state_detail'), 'state_detail', max_length=255, required=False)
    revision = payload.get('desired_revision')
    if revision is not None and (
        isinstance(revision, bool) or not isinstance(revision, int) or revision < 0
    ):
        raise WorkspaceValidationError(
            'desired_revision must be a non-negative whole number.',
            code='invalid_state_report',
        )
    supervisor_id = _text(payload.get('supervisor_id'), 'supervisor_id', max_length=80, required=False)
    resources = payload.get('resources')
    if resources is not None:
        if not isinstance(resources, dict):
            raise WorkspaceValidationError('resources must be an object.', code='invalid_state_report')
        if len(canonical_json(resources)) > 8192:
            raise WorkspaceValidationError('resources is too large.', code='invalid_state_report')
    now = utc_now()
    workspace.state = state
    workspace.state_detail = state_detail
    workspace.supervisor_last_seen_at = now
    workspace.updated_at = now
    if supervisor_id:
        workspace.supervisor_id = supervisor_id
    if resources is not None:
        workspace.supervisor_resources_json = resources
    if revision is not None:
        workspace.supervisor_revision_ack = revision
        if revision >= workspace.desired_revision:
            workspace.pending_action = None
    append_platform_event(
        workspace,
        event_type='supervisor_state',
        origin='guardian',
        action='supervisor.state_report',
        actor='supervisor',
        target=workspace.public_id,
        outcome=state,
        policy_version=getattr(current_policy_version(workspace), 'version', None),
        data={
            'state': state,
            'state_detail': state_detail,
            'reported_revision': revision,
            'desired_revision': workspace.desired_revision,
            'pending_action': workspace.pending_action,
            'supervisor_id': workspace.supervisor_id,
            'resources': resources,
        },
        occurred_at=now,
    )
    db.session.flush()
    return serialize_workspace(workspace, include_current_policy=False)
