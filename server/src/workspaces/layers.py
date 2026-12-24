"""Persisted household and child policy layers and effective policy resolution.

Layers are partial policy patches applied in order household -> child ->
workspace. The workspace part is stored per policy version as overrides; the
full effective settings remain visible through the existing API shape.
"""

from __future__ import annotations

from copy import deepcopy

from src.models.core import db
from src.models.workspace import Workspace, WorkspacePolicyLayer, WorkspacePolicyVersion
from src.workspaces.audit import append_platform_event
from src.workspaces.errors import WorkspaceConflict, WorkspaceNotFound, WorkspaceValidationError
from src.workspaces.policy import (
    default_policy,
    extract_policy_patch,
    normalize_policy,
    prune_policy_patch,
    resolve_policy,
)
from src.workspaces.security import isoformat_z, utc_now


def _deep_merge(base, patch):
    result = deepcopy(base) if isinstance(base, dict) else {}
    if not isinstance(patch, dict):
        return result
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = deepcopy(value)
    return result


def _get_path(data, path, fallback=None):
    current = data
    for key in str(path).split('.'):
        if not isinstance(current, dict) or key not in current:
            return fallback
        current = current[key]
    return current


def _set_path(data, path, value):
    parts = str(path).split('.')
    current = data
    for key in parts[:-1]:
        if not isinstance(current.get(key), dict):
            current[key] = {}
        current = current[key]
    current[parts[-1]] = deepcopy(value)


def _delete_path(data, path):
    parts = str(path).split('.')
    stack = []
    current = data
    for key in parts[:-1]:
        if not isinstance(current, dict) or key not in current:
            return
        stack.append((current, key))
        current = current[key]
    if isinstance(current, dict):
        current.pop(parts[-1], None)
    while stack:
        parent, key = stack.pop()
        if isinstance(parent.get(key), dict) and not parent[key]:
            parent.pop(key, None)


def find_layer(household_id, scope, target_id):
    if household_id is None:
        return None
    return WorkspacePolicyLayer.query.filter_by(
        household_id=household_id,
        scope=scope,
        target_id=target_id,
    ).first()


def serialize_layer(row, *, scope=None, target_id=None):
    if row is None:
        return {
            'id': None,
            'scope': scope,
            'target_id': target_id,
            'settings': {},
            'version': None,
            'note': None,
            'updated_by': None,
            'updated_at': None,
            'created_at': None,
        }
    return {
        'id': row.id,
        'scope': row.scope,
        'target_id': row.target_id,
        'household_id': row.household_id,
        'settings': deepcopy(row.settings_json) if isinstance(row.settings_json, dict) else {},
        'version': row.version,
        'note': row.note,
        'updated_by': row.updated_by,
        'updated_at': isoformat_z(row.updated_at),
        'created_at': isoformat_z(row.created_at),
    }


def layer_settings(workspace, scope):
    target_id = workspace.household_id if scope == 'household' else workspace.managed_user_id
    row = find_layer(workspace.household_id, scope, target_id)
    if row is None or not isinstance(row.settings_json, dict):
        return {}
    return deepcopy(row.settings_json)


def inherited_settings(workspace):
    return resolve_policy([
        layer_settings(workspace, 'household'),
        layer_settings(workspace, 'child'),
    ])


def effective_settings_for(workspace, *, overrides=None, version=None):
    household = layer_settings(workspace, 'household')
    child = layer_settings(workspace, 'child')
    if version is not None:
        if version.overrides_json is not None:
            workspace_layer = version.overrides_json
        elif isinstance(version.settings_json, dict):
            # Legacy rows created before layers store a full explicit policy.
            workspace_layer = version.settings_json
        else:
            workspace_layer = {}
    else:
        workspace_layer = overrides if isinstance(overrides, dict) else {}
    if not isinstance(workspace_layer, dict):
        workspace_layer = {}
    return resolve_policy([household, child, workspace_layer])


def policy_layers_for_workspace(workspace):
    household_row = find_layer(workspace.household_id, 'household', workspace.household_id)
    child_row = find_layer(workspace.household_id, 'child', workspace.managed_user_id)
    return {
        'household': serialize_layer(household_row, scope='household', target_id=workspace.household_id),
        'child': serialize_layer(child_row, scope='child', target_id=workspace.managed_user_id),
    }


def list_layers(household_id, child_id=None):
    query = WorkspacePolicyLayer.query.filter_by(household_id=household_id)
    rows = query.order_by(WorkspacePolicyLayer.scope.asc(), WorkspacePolicyLayer.target_id.asc()).all()
    result = []
    for row in rows:
        if row.scope == 'household' and row.target_id != household_id:
            continue
        if child_id is not None and row.scope == 'child' and row.target_id != child_id:
            continue
        result.append(serialize_layer(row))
    return result


def _sync_affected_audits(household_id, scope, target_id, actor, action, outcome, data):
    query = Workspace.query.filter_by(household_id=household_id)
    if scope == 'child':
        query = query.filter_by(managed_user_id=target_id)
    workspaces = query.filter(Workspace.deleted_at.is_(None)).all()
    for workspace in workspaces:
        version = (
            WorkspacePolicyVersion.query.filter_by(workspace_id=workspace.id)
            .order_by(WorkspacePolicyVersion.version.desc())
            .first()
        )
        append_platform_event(
            workspace,
            event_type='policy',
            origin='guardian',
            action=action,
            actor=actor,
            target=workspace.public_id,
            outcome=outcome,
            policy_version=version.version if version else None,
            rule_id=f'{scope}_policy_layer',
            data={
                **data,
                'workspace_desired_revision': workspace.desired_revision,
                'effective_preview': None,
            },
        )


def apply_layer(household_id, scope, target_id, proposed, *, note=None, actor='parent', expected_version=None):
    if scope not in {'household', 'child'}:
        raise WorkspaceValidationError('Policy layer scope must be household or child.', code='invalid_policy_layer')
    if household_id is None or isinstance(household_id, bool) or not isinstance(household_id, int):
        raise WorkspaceValidationError('household_id is required.', code='invalid_policy_layer')
    if isinstance(target_id, bool) or not isinstance(target_id, int):
        raise WorkspaceValidationError('target_id must be a whole number.', code='invalid_policy_layer')
    if scope == 'household' and target_id != household_id:
        raise WorkspaceValidationError('A household layer target must be its household.', code='invalid_policy_layer')
    if expected_version is not None and (
        isinstance(expected_version, bool) or not isinstance(expected_version, int)
    ):
        raise WorkspaceValidationError('expected_version must be a whole number.', code='invalid_policy_layer')
    patch = extract_policy_patch(proposed if proposed is not None else {})
    if note is not None and (not isinstance(note, str) or len(note.strip()) > 240):
        raise WorkspaceValidationError('note must be at most 240 characters.', code='invalid_policy_layer')
    note_text = (note or '').strip() or None
    row = find_layer(household_id, scope, target_id)
    if row is not None and expected_version is not None and row.version != expected_version:
        raise WorkspaceConflict(
            f'Policy layer version is now {row.version}; reload before applying changes.',
            code='policy_layer_version_conflict',
            details={'current_version': row.version},
        )
    existing_settings = deepcopy(row.settings_json) if row is not None and isinstance(row.settings_json, dict) else {}
    previous_version = row.version if row is not None else None
    merged = _deep_merge(existing_settings, patch)
    # Validate the merged layer as a policy regardless of partial shape.
    normalize_policy(merged)
    changed = merged != existing_settings or row is None
    now = utc_now()
    if row is None:
        row = WorkspacePolicyLayer(
            household_id=household_id,
            scope=scope,
            target_id=target_id,
            settings_json=merged,
            version=1,
            note=note_text,
            updated_by=actor,
            created_at=now,
            updated_at=now,
        )
        db.session.add(row)
    else:
        row.settings_json = merged
        row.version = row.version + 1
        row.note = note_text
        row.updated_by = actor
        row.updated_at = now
    db.session.flush()
    if changed:
        _sync_affected_audits(
            household_id, scope, target_id, actor,
            'policy_layer.update', 'applied',
            {
                'layer_scope': scope,
                'layer_target_id': target_id,
                'layer_version': row.version,
                'previous_version': previous_version,
                'settings': merged,
                'note': note_text,
            },
        )
        db.session.flush()
    return {'layer': serialize_layer(row), 'changed': changed}


def delete_layer_by_id(layer_id, actor='parent'):
    row = db.session.get(WorkspacePolicyLayer, layer_id)
    if row is None:
        raise WorkspaceNotFound('Policy layer not found.')
    household_id, scope, target_id = row.household_id, row.scope, row.target_id
    previous = serialize_layer(row)
    db.session.delete(row)
    db.session.flush()
    _sync_affected_audits(
        household_id, scope, target_id, actor,
        'policy_layer.delete', 'deleted',
        {
            'layer_scope': scope,
            'layer_target_id': target_id,
            'previous_version': previous['version'],
            'previous_settings': previous['settings'],
        },
    )
    db.session.flush()
    return previous


def apply_changes_to_overrides(workspace, old_overrides, changes, new_settings):
    """Update workspace overrides from preview changes relative to inherited base."""
    base = inherited_settings(workspace)
    overrides = deepcopy(old_overrides) if isinstance(old_overrides, dict) else {}
    for change in changes or []:
        path = change.get('path')
        if not path:
            continue
        value = _get_path(new_settings, path)
        inherited = _get_path(base, path)
        if value == inherited:
            _delete_path(overrides, path)
        else:
            _set_path(overrides, path, value)
    # Remove any stale values equal to inherited base, then validate/normalize keys.
    overrides = prune_policy_patch(overrides, base)
    return extract_policy_patch(overrides)


def version_overrides(version):
    if version is None:
        return {}
    if version.overrides_json is not None:
        return deepcopy(version.overrides_json) if isinstance(version.overrides_json, dict) else {}
    if isinstance(version.settings_json, dict):
        try:
            return extract_policy_patch(version.settings_json)
        except WorkspaceValidationError:
            return {}
    return {}


def effective_default_for_layers(household_id, managed_user_id, overrides=None):
    workspace = Workspace(household_id=household_id, managed_user_id=managed_user_id)
    return effective_settings_for(workspace, overrides=overrides or {})
