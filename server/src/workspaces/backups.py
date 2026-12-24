"""Workspace snapshot records and parent-requested backup/restore actions."""

from __future__ import annotations

import re
import secrets
from datetime import datetime

from src.models.core import db
from src.models.workspace import (
    Workspace,
    WorkspaceBackupAction,
    WorkspaceSnapshot,
)
from src.workspaces.audit import append_platform_event
from src.workspaces.errors import (
    WorkspaceConflict,
    WorkspaceNotFound,
    WorkspaceValidationError,
)
from src.workspaces.security import (
    ensure_utc,
    isoformat_z,
    parse_iso_datetime,
    utc_now,
)

SNAPSHOT_FILE_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$')
SHA256_PATTERN = re.compile(r'^[0-9a-f]{64}$')
MAX_PENDING_ACTIONS = 5


def _text(value, field, max_length, required=True):
    if value is None:
        if required:
            raise WorkspaceValidationError(f'{field} is required.', code='invalid_backup')
        return None
    if not isinstance(value, str):
        raise WorkspaceValidationError(f'{field} must be text.', code='invalid_backup')
    value = value.strip()
    if required and not value:
        raise WorkspaceValidationError(f'{field} is required.', code='invalid_backup')
    if len(value) > max_length:
        raise WorkspaceValidationError(f'{field} is too long.', code='invalid_backup')
    return value or None


def _integer(value, field):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise WorkspaceValidationError(f'{field} must be a non-negative whole number.', code='invalid_backup')
    return value


def _snapshot_file(value):
    name = _text(value, 'snapshot.file', 255)
    if not SNAPSHOT_FILE_PATTERN.match(name) or '..' in name or '/' in name or '\\' in name:
        raise WorkspaceValidationError('snapshot.file must be a plain file name.', code='invalid_backup')
    return name


def serialize_snapshot(row):
    if row is None:
        return None
    return {
        'id': row.id,
        'workspace_id': row.workspace_id,
        'request_id': row.request_id,
        'reason': row.reason,
        'file_name': row.file_name,
        'sha256': row.sha256,
        'bytes': row.bytes,
        'source_bytes': row.source_bytes,
        'files': row.files,
        'created_by': row.created_by,
        'created_at': isoformat_z(row.created_at),
    }


def serialize_action(row):
    if row is None:
        return None
    snapshot = row.snapshot
    return {
        'id': row.id,
        'request_id': row.request_id,
        'kind': row.kind,
        'status': row.status,
        'detail': row.detail,
        'note': row.note,
        'requested_by': row.requested_by,
        'snapshot_id': row.snapshot_id,
        'snapshot_file': snapshot.file_name if snapshot is not None else None,
        'snapshot': serialize_snapshot(snapshot),
        'result': row.result_json,
        'created_at': isoformat_z(row.created_at),
        'completed_at': isoformat_z(row.completed_at) if row.completed_at else None,
    }


def list_snapshots(workspace, limit=100):
    limit = max(1, min(int(limit), 200))
    rows = (
        WorkspaceSnapshot.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspaceSnapshot.created_at.desc(), WorkspaceSnapshot.id.desc())
        .limit(limit)
        .all()
    )
    return [serialize_snapshot(row) for row in rows]


def list_actions(workspace, limit=50):
    limit = max(1, min(int(limit), 100))
    rows = (
        WorkspaceBackupAction.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspaceBackupAction.created_at.desc(), WorkspaceBackupAction.id.desc())
        .limit(limit)
        .all()
    )
    return [serialize_action(row) for row in rows]


def get_snapshot(workspace, *, snapshot_id=None, file_name=None):
    if snapshot_id is not None:
        if isinstance(snapshot_id, bool) or not isinstance(snapshot_id, int):
            raise WorkspaceValidationError('snapshot_id must be a whole number.', code='invalid_backup')
        row = WorkspaceSnapshot.query.filter_by(workspace_id=workspace.id, id=snapshot_id).first()
    else:
        name = _snapshot_file(file_name)
        row = WorkspaceSnapshot.query.filter_by(workspace_id=workspace.id, file_name=name).first()
    if row is None:
        raise WorkspaceNotFound('Snapshot not found.')
    return row


def _parse_snapshot_payload(payload):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('snapshot must be an object.', code='invalid_backup')
    allowed = {'file', 'sha256', 'bytes', 'source_bytes', 'files', 'created_at'}
    extra = set(payload) - allowed
    if extra:
        raise WorkspaceValidationError(
            f'snapshot contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_backup',
        )
    file_name = _snapshot_file(payload.get('file'))
    sha256 = _text(payload.get('sha256'), 'snapshot.sha256', 64)
    if not SHA256_PATTERN.match(sha256):
        raise WorkspaceValidationError('snapshot.sha256 must be 64 lowercase hex characters.', code='invalid_backup')
    size = _integer(payload.get('bytes'), 'snapshot.bytes')
    source_bytes = _integer(payload.get('source_bytes'), 'snapshot.source_bytes')
    files = _integer(payload.get('files'), 'snapshot.files')
    created_at = utc_now()
    if payload.get('created_at') is not None:
        try:
            created_at = ensure_utc(parse_iso_datetime(payload.get('created_at')))
        except (TypeError, ValueError) as exc:
            raise WorkspaceValidationError('snapshot.created_at must be an ISO timestamp with timezone.', code='invalid_backup') from exc
    return {
        'file_name': file_name,
        'sha256': sha256,
        'bytes': size,
        'source_bytes': source_bytes,
        'files': files,
        'created_at': created_at,
    }


def record_snapshot(
    workspace,
    payload,
    *,
    actor='supervisor',
    reason=None,
    request_id=None,
    audit_action='backup.snapshot',
):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Snapshot report must be an object.', code='invalid_backup')
    allowed = {'reason', 'snapshot', 'request_id'}
    extra = set(payload) - allowed
    if extra:
        raise WorkspaceValidationError(
            f'Snapshot report contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_backup',
        )
    reason_text = _text(reason if reason is not None else payload.get('reason') or 'manual', 'reason', 32)
    if not re.match(r'^[a-z0-9_]+$', reason_text):
        raise WorkspaceValidationError('reason may contain lowercase letters, numbers and underscores only.', code='invalid_backup')
    request_text = _text(request_id if request_id is not None else payload.get('request_id'), 'request_id', 80, required=False)
    snapshot_data = _parse_snapshot_payload(payload.get('snapshot'))
    existing = WorkspaceSnapshot.query.filter_by(
        workspace_id=workspace.id,
        file_name=snapshot_data['file_name'],
    ).first()
    if existing is not None:
        if existing.sha256 != snapshot_data['sha256']:
            raise WorkspaceConflict('A different snapshot already uses that file name.', code='snapshot_file_conflict')
        return {'duplicate': True, 'snapshot': serialize_snapshot(existing)}
    row = WorkspaceSnapshot(
        workspace_id=workspace.id,
        request_id=request_text,
        reason=reason_text,
        file_name=snapshot_data['file_name'],
        sha256=snapshot_data['sha256'],
        bytes=snapshot_data['bytes'],
        source_bytes=snapshot_data['source_bytes'],
        files=snapshot_data['files'],
        created_by=actor,
        created_at=snapshot_data['created_at'],
    )
    db.session.add(row)
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='backup',
        origin='guardian',
        action=audit_action,
        actor=actor,
        target=row.file_name,
        outcome='recorded',
        rule_id=reason_text,
        data={
            'snapshot_id': row.id,
            'file_name': row.file_name,
            'sha256': row.sha256,
            'bytes': row.bytes,
            'source_bytes': row.source_bytes,
            'files': row.files,
            'reason': row.reason,
            'request_id': request_text,
        },
    )
    db.session.flush()
    return {'duplicate': False, 'snapshot': serialize_snapshot(row)}


def request_action(workspace, payload, *, actor='parent'):
    if workspace.deleted_at is not None:
        raise WorkspaceConflict('Deleted workspaces cannot create backup actions.', code='workspace_deleted')
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Backup action request must be an object.', code='invalid_backup')
    allowed = {'kind', 'snapshot_id', 'snapshot_file', 'note'}
    extra = set(payload) - allowed
    if extra:
        raise WorkspaceValidationError(
            f'Backup action contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_backup',
        )
    kind = _text(payload.get('kind'), 'kind', 16)
    if kind not in {'backup', 'restore'}:
        raise WorkspaceValidationError('kind must be backup or restore.', code='invalid_backup')
    note = _text(payload.get('note'), 'note', 240, required=False)
    snapshot = None
    if kind == 'restore':
        if payload.get('snapshot_id') is None and not payload.get('snapshot_file'):
            raise WorkspaceValidationError('Choose a snapshot to restore.', code='invalid_backup')
        snapshot = get_snapshot(
            workspace,
            snapshot_id=payload.get('snapshot_id'),
            file_name=payload.get('snapshot_file'),
        )
    else:
        if payload.get('snapshot_id') is not None or payload.get('snapshot_file'):
            raise WorkspaceValidationError('A backup action does not take a snapshot target.', code='invalid_backup')
    pending_count = WorkspaceBackupAction.query.filter_by(workspace_id=workspace.id, status='pending').count()
    if pending_count >= MAX_PENDING_ACTIONS:
        raise WorkspaceConflict(
            'There are already several backup actions waiting for the supervisor.',
            code='backup_action_queue_full',
        )
    action = WorkspaceBackupAction(
        workspace_id=workspace.id,
        request_id=f'bak_{secrets.token_urlsafe(12)}',
        kind=kind,
        snapshot_id=snapshot.id if snapshot is not None else None,
        requested_by=actor,
        note=note,
        status='pending',
        created_at=utc_now(),
    )
    db.session.add(action)
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='backup',
        origin='guardian',
        action=f'{kind}.request',
        actor=actor,
        target=snapshot.file_name if snapshot is not None else workspace.public_id,
        outcome='requested',
        data={
            'request_id': action.request_id,
            'kind': kind,
            'snapshot_file': snapshot.file_name if snapshot is not None else None,
            'note': note,
        },
    )
    db.session.flush()
    return serialize_action(action)


def pending_actions_payload(workspace):
    rows = (
        WorkspaceBackupAction.query.filter_by(workspace_id=workspace.id, status='pending')
        .order_by(WorkspaceBackupAction.id.asc())
        .all()
    )
    return [
        {
            'id': row.id,
            'request_id': row.request_id,
            'kind': row.kind,
            'snapshot_file': row.snapshot.file_name if row.snapshot is not None else None,
            'note': row.note,
        }
        for row in rows
    ]


def complete_action(workspace, request_id, payload, *, actor='supervisor'):
    if not isinstance(request_id, str) or not request_id or len(request_id) > 80:
        raise WorkspaceNotFound('Backup action not found.')
    action = WorkspaceBackupAction.query.filter_by(
        workspace_id=workspace.id,
        request_id=request_id,
    ).first()
    if action is None:
        raise WorkspaceNotFound('Backup action not found.')
    if action.status != 'pending':
        raise WorkspaceConflict('This backup action has already been completed.', code='backup_action_already_completed')
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Backup action completion must be an object.', code='invalid_backup')
    allowed = {'status', 'detail', 'snapshot'}
    extra = set(payload) - allowed
    if extra:
        raise WorkspaceValidationError(
            f'Completion contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_backup',
        )
    status = _text(payload.get('status'), 'status', 16)
    if status not in {'applied', 'failed'}:
        raise WorkspaceValidationError('status must be applied or failed.', code='invalid_backup')
    detail = _text(payload.get('detail'), 'detail', 255, required=False)
    now = utc_now()
    snapshot_row = None
    if status == 'applied' and action.kind == 'backup':
        snapshot_payload = payload.get('snapshot')
        if snapshot_payload is None:
            raise WorkspaceValidationError('An applied backup needs its snapshot description.', code='invalid_backup')
        recorded = record_snapshot(
            workspace,
            {'reason': 'manual', 'snapshot': snapshot_payload, 'request_id': action.request_id},
            actor=actor,
            audit_action='backup.complete',
        )
        snapshot_row = WorkspaceSnapshot.query.filter_by(
            workspace_id=workspace.id,
            file_name=recorded['snapshot']['file_name'],
        ).first()
    action.status = status
    action.detail = detail or ('Backup completed.' if status == 'applied' else 'Backup action failed.')
    action.completed_at = now
    if snapshot_row is not None:
        action.snapshot_id = snapshot_row.id
        action.snapshot = snapshot_row
        action.result_json = serialize_snapshot(snapshot_row)
    elif isinstance(payload.get('snapshot'), dict):
        action.result_json = payload.get('snapshot')
    if status != 'applied' or action.kind != 'backup':
        append_platform_event(
            workspace,
            event_type='backup' if action.kind == 'backup' else 'restore',
            origin='guardian',
            action=f'{action.kind}.complete',
            actor=actor,
            target=(action.snapshot.file_name if action.snapshot is not None else workspace.public_id),
            outcome=status,
            data={
                'request_id': action.request_id,
                'kind': action.kind,
                'detail': action.detail,
                'snapshot_file': action.snapshot.file_name if action.snapshot is not None else None,
            },
            occurred_at=now,
        )
    db.session.flush()
    return serialize_action(action)
