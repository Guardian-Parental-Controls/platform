"""Parent-facing API for Guardian Workspaces."""

from __future__ import annotations

from functools import wraps

from flask import Blueprint, current_app, jsonify, request, session

from src.common.helpers import parent_has_access_to_child, resolve_session_parent_id
from src.models import db
from src.models.workspace import WorkspaceAuditBatch
from src.workspaces.audit import list_audit_events, serialize_batch, summarize_workspace
from src.workspaces.catalog import DEFAULT_PROFILE_KEY, list_profiles
from src.workspaces.errors import (
    WorkspaceError,
    WorkspaceForbidden,
    WorkspaceValidationError,
)
from src.workspaces.packages import list_inventory, list_package_decisions
from src.workspaces.policy import BOUNDARY_INVARIANTS, immutable_boundary
from src.workspaces.review import (
    add_review_annotation,
    get_review,
    list_grants,
    list_reviews,
    resolve_review,
    revoke_grant,
    serialize_review,
)
from src.workspaces.security import parse_iso_datetime
from src.workspaces import service

api_workspaces_bp = Blueprint('api_workspaces', __name__)


def _error(exc: WorkspaceError):
    return jsonify(exc.as_dict()), exc.status_code


def _api_error(message, code, status):
    return jsonify({'success': False, 'code': code, 'message': message}), status


def _require_session():
    if not session.get('logged_in'):
        return _api_error('Not authenticated', 'not_authenticated', 401)
    return None


def _body():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('A JSON object request body is required.', code='invalid_request')
    return payload


def _check_child_read(child_id):
    parent_id = resolve_session_parent_id()
    if parent_id and not parent_has_access_to_child(parent_id, child_id):
        raise WorkspaceForbidden('You do not have access to this workspace.')


def _check_child_manage(child_id):
    parent_id = resolve_session_parent_id()
    if parent_id and not parent_has_access_to_child(parent_id, child_id, 'can_manage_policies'):
        raise WorkspaceForbidden('You do not have permission to manage workspaces for this child.')


def parent_api(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        denied = _require_session()
        if denied is not None:
            return denied
        try:
            return fn(*args, **kwargs)
        except WorkspaceError as exc:
            db.session.rollback()
            return _error(exc)
        except Exception:
            db.session.rollback()
            current_app.logger.exception('Guardian Workspaces parent API error')
            return _api_error('An unexpected error occurred.', 'internal_error', 500)

    return wrapper


def _load(ref, *, manage=False, include_deleted=False):
    workspace = service.get_workspace(ref, include_deleted=include_deleted)
    if manage:
        _check_child_manage(workspace.managed_user_id)
    else:
        _check_child_read(workspace.managed_user_id)
    return workspace


@api_workspaces_bp.route('/api/workspaces/profiles', methods=['GET'])
@parent_api
def list_workspace_profiles():
    return jsonify({
        'success': True,
        'profiles': list_profiles(),
        'default_profile_key': DEFAULT_PROFILE_KEY,
        'boundary': immutable_boundary(),
        'boundary_note': 'The isolation boundary is not a policy setting. Widening it requires a separately named VM/research profile.',
    })


@api_workspaces_bp.route('/api/workspaces', methods=['GET'])
@parent_api
def list_workspaces():
    parent_id = resolve_session_parent_id()
    child_id = request.args.get('managed_user_id')
    managed_ids = None
    if child_id is not None and str(child_id).strip():
        if not str(child_id).strip().isdigit():
            return _api_error('managed_user_id must be a whole number.', 'invalid_request', 400)
        parsed = int(child_id)
        _check_child_read(parsed)
        managed_ids = [parsed]
    elif parent_id:
        from src.common.helpers import get_accessible_child_ids

        managed_ids = sorted(get_accessible_child_ids(parent_id))
    include_deleted = request.args.get('include_deleted', '').lower() in {'1', 'true', 'yes'}
    if include_deleted and parent_id:
        # Soft-deleted rows are still limited to accessible children above.
        pass
    workspaces = service.list_workspaces(managed_user_ids=managed_ids, include_deleted=include_deleted)
    return jsonify({'success': True, 'workspaces': workspaces})


@api_workspaces_bp.route('/api/workspaces', methods=['POST'])
@parent_api
def create_workspace():
    payload = _body()
    managed_user_id = payload.get('managed_user_id')
    if isinstance(managed_user_id, bool) or not isinstance(managed_user_id, int):
        return _api_error('managed_user_id is required and must be a whole number.', 'invalid_workspace', 400)
    _check_child_manage(managed_user_id)
    result = service.create_workspace(payload, actor='parent')
    db.session.commit()
    return jsonify({
        'success': True,
        'workspace': result['workspace'],
        'supervisor_token': result['supervisor_token'],
        'notice': 'Store the supervisor token now. It is shown once and cannot be retrieved again.',
    }), 201


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>', methods=['GET'])
@parent_api
def get_workspace(workspace_ref):
    workspace = _load(workspace_ref)
    payload = service.workspace_detail(workspace)
    payload['success'] = True
    return jsonify(payload)


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>', methods=['PATCH'])
@parent_api
def update_workspace(workspace_ref):
    workspace = _load(workspace_ref, manage=True)
    payload = _body()
    extra = set(payload) - {'name'}
    if extra:
        return _api_error(f'Unsupported fields: {", ".join(sorted(extra))}.', 'invalid_request', 400)
    name = payload.get('name')
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        return _api_error('name must be 1 to 80 characters.', 'invalid_workspace', 400)
    workspace.name = name.strip()
    service.append_platform_event(
        workspace,
        event_type='workspace_updated',
        action='workspace.rename',
        actor='parent',
        target=workspace.public_id,
        outcome='updated',
        policy_version=getattr(service.current_policy_version(workspace), 'version', None),
        data={'name': workspace.name},
    )
    db.session.commit()
    return jsonify({'success': True, 'workspace': service.serialize_workspace(workspace)})


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/supervisor-token/rotate', methods=['POST'])
@parent_api
def rotate_supervisor_token(workspace_ref):
    workspace = _load(workspace_ref, manage=True)
    result = service.rotate_supervisor_token(workspace, actor='parent')
    db.session.commit()
    return jsonify({
        'success': True,
        'workspace': result['workspace'],
        'supervisor_token': result['supervisor_token'],
        'notice': 'Store the new supervisor token now. It is shown once; the previous token no longer works.',
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/policy/preview', methods=['POST'])
@parent_api
def preview_policy(workspace_ref):
    workspace = _load(workspace_ref)
    payload = _body()
    proposed = payload.get('settings', payload) if isinstance(payload, dict) else payload
    preview = service.preview_workspace_policy(workspace, proposed)
    return jsonify({'success': True, 'preview': preview})


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/policy', methods=['PUT', 'POST'])
@parent_api
def apply_policy(workspace_ref):
    workspace = _load(workspace_ref, manage=True)
    payload = _body()
    if 'settings' in payload:
        proposed = payload.get('settings')
        note = payload.get('note')
        expected_version = payload.get('expected_version')
        extra = set(payload) - {'settings', 'note', 'expected_version'}
        if extra:
            return _api_error(f'Unsupported fields: {", ".join(sorted(extra))}.', 'invalid_request', 400)
    else:
        proposed = payload
        note = None
        expected_version = None
    result = service.apply_workspace_policy(
        workspace,
        proposed,
        note=note,
        actor='parent',
        expected_version=expected_version,
    )
    db.session.commit()
    return jsonify({
        'success': True,
        'changed': result['changed'],
        'policy': result['policy'],
        'preview': result['preview'],
        'workspace': service.serialize_workspace(workspace),
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/policy/versions', methods=['GET'])
@parent_api
def policy_versions(workspace_ref):
    workspace = _load(workspace_ref)
    return jsonify({
        'success': True,
        'versions': service.list_policy_versions(workspace),
        'current_version': getattr(service.current_policy_version(workspace), 'version', None),
        'boundary': immutable_boundary(),
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/policy/rollback', methods=['POST'])
@parent_api
def rollback_policy(workspace_ref):
    workspace = _load(workspace_ref, manage=True)
    payload = _body()
    target_version = payload.get('target_version', payload.get('version'))
    if target_version is None:
        return _api_error('target_version is required.', 'invalid_policy', 400)
    result = service.rollback_workspace_policy(
        workspace,
        target_version,
        note=payload.get('note'),
        actor='parent',
    )
    db.session.commit()
    return jsonify({
        'success': True,
        'changed': result['changed'],
        'policy': result['policy'],
        'workspace': service.serialize_workspace(workspace),
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/lifecycle', methods=['POST'])
@parent_api
def lifecycle(workspace_ref):
    workspace = _load(workspace_ref, manage=True)
    payload = _body()
    action = payload.get('action')
    if not isinstance(action, str):
        return _api_error('action is required.', 'invalid_lifecycle_action', 400)
    result = service.apply_lifecycle_action(workspace, action, note=payload.get('note'), actor='parent')
    db.session.commit()
    return jsonify({'success': True, **result})


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/packages', methods=['GET'])
@parent_api
def package_activity(workspace_ref):
    workspace = _load(workspace_ref)
    policy = service.current_policy_settings(workspace)
    return jsonify({
        'success': True,
        'workspace_id': workspace.public_id,
        'decisions': list_package_decisions(workspace),
        'inventory': list_inventory(workspace),
        'policy_version': getattr(service.current_policy_version(workspace), 'version', None),
        'allow_unscanned': bool((policy.get('packages') or {}).get('allow_unscanned', True)),
        'parent_adjudication': False,
        'note': 'Package verdicts are deterministic policy outcomes. Parents are not asked to approve or override package findings. Scanning detects known issues only.',
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/reviews', methods=['GET'])
@parent_api
def reviews(workspace_ref):
    workspace = _load(workspace_ref)
    status = request.args.get('status') or None
    limit = request.args.get('limit', 200)
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        return _api_error('limit must be a whole number.', 'invalid_request', 400)
    return jsonify({
        'success': True,
        'reviews': list_reviews(workspace, status=status, limit=limit),
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/reviews/<review_ref>', methods=['GET'])
@parent_api
def review_detail(workspace_ref, review_ref):
    workspace = _load(workspace_ref)
    review = get_review(workspace, review_ref)
    return jsonify({'success': True, 'review': serialize_review(review)})


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/reviews/<review_ref>/resolve', methods=['POST'])
@parent_api
def resolve(workspace_ref, review_ref):
    workspace = _load(workspace_ref, manage=True)
    payload = _body()
    review = get_review(workspace, review_ref)
    result = resolve_review(
        workspace,
        review.id,
        decision=payload.get('decision'),
        note=payload.get('note'),
        actor='parent',
    )
    db.session.commit()
    return jsonify({'success': True, 'review': result})


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/reviews/<review_ref>/annotations', methods=['POST'])
@parent_api
def parent_annotation(workspace_ref, review_ref):
    workspace = _load(workspace_ref, manage=True)
    payload = _body()
    extra = set(payload) - {'body'}
    if extra:
        return _api_error(f'Unsupported fields: {", ".join(sorted(extra))}.', 'invalid_request', 400)
    review = get_review(workspace, review_ref)
    annotation = add_review_annotation(workspace, review.id, payload.get('body'), author='parent')
    db.session.commit()
    return jsonify({
        'success': True,
        'annotation': annotation,
        'review': serialize_review(get_review(workspace, review.id)),
    }), 201


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/network-grants', methods=['GET'])
@parent_api
def network_grants(workspace_ref):
    workspace = _load(workspace_ref)
    include_revoked = request.args.get('include_revoked', '').lower() in {'1', 'true', 'yes'}
    return jsonify({
        'success': True,
        'grants': list_grants(workspace, include_revoked=include_revoked),
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/network-grants/<int:workspace_grant_id>/revoke', methods=['POST'])
@parent_api
def revoke(workspace_ref, workspace_grant_id):
    workspace = _load(workspace_ref, manage=True)
    raw_body = (request.get_data(as_text=True) or '').strip()
    payload = request.get_json(silent=True) if raw_body else {}
    if not isinstance(payload, dict):
        return _api_error('A JSON object request body is required.', 'invalid_request', 400)
    grant = revoke_grant(workspace, workspace_grant_id, note=payload.get('note'), actor='parent')
    db.session.commit()
    return jsonify({'success': True, 'grant': grant})


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/audit', methods=['GET'])
@parent_api
def audit(workspace_ref):
    workspace = _load(workspace_ref)
    event_type = request.args.get('event_type') or None
    limit_raw = request.args.get('limit', 200)
    try:
        limit = int(limit_raw)
        since = parse_iso_datetime(request.args.get('since')) if request.args.get('since') else None
        until = parse_iso_datetime(request.args.get('until')) if request.args.get('until') else None
    except (TypeError, ValueError):
        return _api_error('since, until and limit must be valid.', 'invalid_request', 400)
    events = list_audit_events(workspace, event_type=event_type, since=since, until=until, limit=limit)
    batches = (
        WorkspaceAuditBatch.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspaceAuditBatch.start_sequence.asc())
        .all()
    )
    return jsonify({
        'success': True,
        'events': events,
        'batches': [serialize_batch(batch) for batch in batches],
        'last_sequence': workspace.last_audit_sequence,
        'last_batch_hash': workspace.last_batch_hash,
        'append_only': True,
    })


@api_workspaces_bp.route('/api/workspaces/<workspace_ref>/summary', methods=['GET'])
@parent_api
def summary(workspace_ref):
    workspace = _load(workspace_ref)
    mode = request.args.get('mode') or None
    if mode is not None and mode not in {'automatic', 'guided', 'technical'}:
        return _api_error('mode must be automatic, guided or technical.', 'invalid_request', 400)
    days_raw = request.args.get('days')
    days = None
    if days_raw is not None:
        if not str(days_raw).isdigit():
            return _api_error('days must be a positive whole number.', 'invalid_request', 400)
        days = int(days_raw)
    if request.args.get('narrative') in {'1', 'true', 'yes'}:
        from src.workspaces.ai_summary import generate_grounded_summary
        provider = current_app.extensions.get('guardian_workspace_summary_provider')
        result = generate_grounded_summary(workspace, presentation_mode=mode, days=days, provider=provider)
    else:
        result = summarize_workspace(workspace, presentation_mode=mode, days=days)
    return jsonify({'success': True, 'summary': result, 'workspace_id': workspace.public_id})
