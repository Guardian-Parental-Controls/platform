"""Workspace-supervisor API for Guardian Workspaces.

Authenticated with a workspace-scoped Bearer token that is returned only once
when the workspace is created. This API can report observed state, register an
Ed25519 signing key, submit signed audit batches, package reports, review
requests and child annotations. It cannot change policy, resolve parent
reviews, adjudicate packages or modify audit history.
"""

from __future__ import annotations

from functools import wraps

from flask import Blueprint, current_app, jsonify, request

from src.models import db
from src.workspaces.audit import ingest_audit_batch, list_audit_events
from src.workspaces.errors import WorkspaceError, WorkspaceValidationError
from src.workspaces.packages import evaluate_package_report
from src.workspaces.review import (
    add_review_annotation,
    attach_review_analysis,
    evaluate_review_request,
    get_review,
    list_grants,
    list_reviews,
    serialize_annotation,
    serialize_review,
)
from src.workspaces import service
from src.workspaces import backups, display

api_workspace_supervisor_bp = Blueprint('api_workspace_supervisor', __name__)


def _error(exc: WorkspaceError):
    return jsonify(exc.as_dict()), exc.status_code


def _api_error(message, code, status):
    return jsonify({'success': False, 'code': code, 'message': message}), status


def _body():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('A JSON object request body is required.', code='invalid_request')
    return payload


def _bearer_token():
    header = request.headers.get('Authorization', '')
    if not isinstance(header, str) or not header.startswith('Bearer '):
        return None
    token = header.split(' ', 1)[1].strip()
    return token or None


def supervisor_api(fn):
    @wraps(fn)
    def wrapper(workspace_ref, *args, **kwargs):
        try:
            try:
                workspace = service.authenticate_supervisor(workspace_ref, _bearer_token())
            except WorkspaceError:
                return _api_error('Supervisor credentials are missing or invalid.', 'not_authenticated', 401)
            return fn(workspace, *args, **kwargs)
        except WorkspaceError as exc:
            db.session.rollback()
            return _error(exc)
        except Exception:
            db.session.rollback()
            current_app.logger.exception('Guardian Workspaces supervisor API error')
            return _api_error('An unexpected error occurred.', 'internal_error', 500)

    return wrapper


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/state', methods=['GET'])
@supervisor_api
def get_state(workspace):
    return jsonify({'success': True, 'state': service.supervisor_bootstrap(workspace)})


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/state', methods=['POST'])
@supervisor_api
def report_state(workspace):
    payload = _body()
    result = service.report_supervisor_state(workspace, payload)
    db.session.commit()
    return jsonify({'success': True, 'workspace': result, 'state': service.supervisor_bootstrap(workspace)})


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/signing-key', methods=['GET'])
@supervisor_api
def get_signing_key(workspace):
    return jsonify({
        'success': True,
        'key': {
            'key_id': workspace.supervisor_key_id,
            'public_key': workspace.supervisor_public_key,
            'registered': bool(workspace.supervisor_public_key and workspace.supervisor_key_id),
        },
    })


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/signing-key', methods=['POST'])
@supervisor_api
def register_signing_key(workspace):
    payload = _body()
    result = service.register_supervisor_key(workspace, payload)
    db.session.commit()
    return jsonify({'success': True, 'key': {**result, 'registered': True}}), 200


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/audit-batches', methods=['POST'])
@supervisor_api
def submit_audit_batch(workspace):
    payload = _body()
    result = ingest_audit_batch(workspace, payload)
    db.session.commit()
    return jsonify({'success': True, **result}), 200 if result['duplicate'] else 201


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/audit', methods=['GET'])
@supervisor_api
def workspace_audit(workspace):
    event_type = request.args.get('event_type') or None
    try:
        limit = int(request.args.get('limit', 200))
    except (TypeError, ValueError):
        return _api_error('limit must be a whole number.', 'invalid_request', 400)
    events = list_audit_events(workspace, event_type=event_type, limit=limit)
    return jsonify({
        'success': True,
        'events': events,
        'last_sequence': workspace.last_audit_sequence,
        'last_batch_hash': workspace.last_batch_hash,
        'append_only': True,
        'note': 'This is the same append-only audit record a parent sees. Child annotations are stored as records, not edits.',
    })


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/package-reports', methods=['POST'])
@supervisor_api
def submit_package_report(workspace):
    payload = _body()
    result = evaluate_package_report(workspace, payload)
    db.session.commit()
    return jsonify({'success': True, **result}), 200 if result['duplicate'] else 201


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/reviews', methods=['GET'])
@supervisor_api
def supervisor_reviews(workspace):
    status = request.args.get('status') or None
    return jsonify({'success': True, 'reviews': list_reviews(workspace, status=status)})


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/reviews', methods=['POST'])
@supervisor_api
def submit_review(workspace):
    payload = _body()
    result = evaluate_review_request(workspace, payload)
    db.session.commit()
    return jsonify({'success': True, **result}), 200 if result['duplicate'] else 201


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/reviews/<review_ref>', methods=['GET'])
@supervisor_api
def supervisor_review_detail(workspace, review_ref):
    review = get_review(workspace, review_ref)
    return jsonify({'success': True, 'review': serialize_review(review)})


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/reviews/<review_ref>/annotations', methods=['POST'])
@supervisor_api
def submit_annotation(workspace, review_ref):
    payload = _body()
    extra = set(payload) - {'body'}
    if extra:
        return _api_error(f'Unsupported fields: {", ".join(sorted(extra))}.', 'invalid_request', 400)
    review = get_review(workspace, review_ref)
    annotation = add_review_annotation(workspace, review.id, payload.get('body'), author='child')
    db.session.commit()
    return jsonify({
        'success': True,
        'annotation': annotation,
        'review': serialize_review(get_review(workspace, review.id)),
    }), 201


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/reviews/<review_ref>/analysis', methods=['POST'])
@supervisor_api
def submit_review_analysis(workspace, review_ref):
    payload = _body()
    result = attach_review_analysis(workspace, review_ref, payload, actor='supervisor')
    db.session.commit()
    return jsonify({'success': True, 'review': result}), 201


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/network-grants', methods=['GET'])
@supervisor_api
def supervisor_grants(workspace):
    grants = [
        grant for grant in list_grants(workspace)
        if grant.get('status') == 'active' and not grant.get('expired')
    ]
    return jsonify({'success': True, 'grants': grants})


@api_workspace_supervisor_bp.route('/api/workspaces/supervisor/<workspace_ref>/snapshots', methods=['POST'])
@supervisor_api
def submit_snapshot(workspace):
    payload = _body()
    result = backups.record_snapshot(workspace, payload, actor='supervisor')
    db.session.commit()
    return jsonify({'success': True, **result}), 200 if result.get('duplicate') else 201


@api_workspace_supervisor_bp.route(
    '/api/workspaces/supervisor/<workspace_ref>/backup-actions/<request_id>/complete',
    methods=['POST'],
)
@supervisor_api
def complete_backup_action(workspace, request_id):
    payload = _body()
    result = backups.complete_action(workspace, request_id, payload, actor='supervisor')
    db.session.commit()
    return jsonify({'success': True, 'action': result})


@api_workspace_supervisor_bp.route(
    '/api/workspaces/supervisor/<workspace_ref>/display-sessions/activate',
    methods=['POST'],
)
@supervisor_api
def activate_display_session(workspace):
    payload = _body()
    result = display.activate_display_session(workspace, payload, actor='supervisor')
    db.session.commit()
    return jsonify({'success': True, 'session': result})
