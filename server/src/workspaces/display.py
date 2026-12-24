"""One-time display session tokens for the local workspace viewer transport."""

from __future__ import annotations

import secrets
from datetime import timedelta

from src.models.core import db
from src.models.workspace import WorkspaceDisplaySession
from src.workspaces.audit import append_platform_event
from src.workspaces.errors import (
    WorkspaceAuthError,
    WorkspaceConflict,
    WorkspaceNotFound,
    WorkspaceValidationError,
)
from src.workspaces.security import ensure_utc, isoformat_z, sha256_hex, utc_now

DISPLAY_TOKEN_PREFIX = 'gws_dsp_'
DEFAULT_TTL_MINUTES = 15
MAX_TTL_MINUTES = 60
DISPLAY_PROTOCOL = 'rfb'
DISPLAY_TRANSPORT = 'rfb-websocket'


def _hash_token(token):
    return sha256_hex(token.encode('utf-8'))


def _effective_status(row, now=None):
    if row.status == 'pending' and row.expires_at is not None:
        if ensure_utc(row.expires_at) <= (now or utc_now()):
            return 'expired'
    return row.status


def serialize_session(row):
    status = _effective_status(row)
    return {
        'session_id': row.session_id,
        'workspace_id': row.workspace.public_id if row.workspace is not None else None,
        'status': status,
        'issued_by': row.issued_by,
        'expires_at': isoformat_z(row.expires_at),
        'activated_at': isoformat_z(row.activated_at) if row.activated_at else None,
        'used_at': isoformat_z(row.used_at) if row.used_at else None,
        'revoked_at': isoformat_z(row.revoked_at) if row.revoked_at else None,
        'created_at': isoformat_z(row.created_at),
        'display_protocol': DISPLAY_PROTOCOL,
        'transport': DISPLAY_TRANSPORT,
        'notice': 'Display tokens are single-use. The viewer exchanges a token for a local WebSocket RFB transport; it does not grant file or clipboard access.',
    }


def list_display_sessions(workspace, limit=50):
    rows = (
        WorkspaceDisplaySession.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspaceDisplaySession.created_at.desc(), WorkspaceDisplaySession.id.desc())
        .limit(limit)
        .all()
    )
    return [serialize_session(row) for row in rows]


def create_display_session(workspace, *, actor='parent', ttl_minutes=DEFAULT_TTL_MINUTES):
    if workspace.deleted_at is not None:
        raise WorkspaceConflict('Deleted workspaces cannot start a display session.', code='workspace_deleted')
    if isinstance(ttl_minutes, bool) or not isinstance(ttl_minutes, int) or not 1 <= ttl_minutes <= MAX_TTL_MINUTES:
        raise WorkspaceValidationError(
            f'ttl_minutes must be between 1 and {MAX_TTL_MINUTES}.',
            code='invalid_display_session',
        )
    if workspace.state != 'running':
        raise WorkspaceConflict(
            'The workspace must be running before a display session can be issued.',
            code='workspace_not_running',
        )
    now = utc_now()
    pending = WorkspaceDisplaySession.query.filter_by(workspace_id=workspace.id, status='pending').all()
    for row in pending:
        row.status = 'expired'
    token = DISPLAY_TOKEN_PREFIX + secrets.token_urlsafe(24)
    session = WorkspaceDisplaySession(
        workspace_id=workspace.id,
        workspace=workspace,
        session_id='dsp_' + secrets.token_urlsafe(9).replace('-', 'x').replace('_', 'y'),
        token_hash=_hash_token(token),
        status='pending',
        issued_by=actor,
        expires_at=now + timedelta(minutes=ttl_minutes),
        created_at=now,
    )
    db.session.add(session)
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='display',
        origin='guardian',
        action='display.session_create',
        actor=actor,
        target=session.session_id,
        outcome='issued',
        data={
            'session_id': session.session_id,
            'expires_at': isoformat_z(session.expires_at),
            'ttl_minutes': ttl_minutes,
            'transport': DISPLAY_TRANSPORT,
            'display_protocol': DISPLAY_PROTOCOL,
        },
        occurred_at=now,
    )
    return {
        'session': serialize_session(session),
        'token': token,
        'notice': 'Store the display token now. It is shown once and can be activated once by the local viewer.',
    }


def _find_by_token(workspace, token):
    if not isinstance(token, str) or not token.startswith(DISPLAY_TOKEN_PREFIX) or len(token) > 128:
        return None
    token_hash = _hash_token(token.strip())
    row = WorkspaceDisplaySession.query.filter_by(token_hash=token_hash).first()
    if row is None or row.workspace_id != workspace.id:
        return None
    return row


def activate_display_session(workspace, payload, *, actor='supervisor'):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Display session request must be an object.', code='invalid_display_session')
    extra = set(payload) - {'token'}
    if extra:
        raise WorkspaceValidationError(
            f'Display session request contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_display_session',
        )
    row = _find_by_token(workspace, payload.get('token'))
    if row is None:
        raise WorkspaceAuthError(
            'This display token is not valid for this workspace.',
            code='display_token_invalid',
        )
    now = utc_now()
    status = _effective_status(row, now)
    if status == 'expired':
        if row.status == 'pending':
            row.status = 'expired'
            db.session.flush()
        raise WorkspaceConflict('This display session has expired. Ask for a new one.', code='display_session_expired')
    if row.status in {'revoked', 'used', 'active'}:
        code = 'display_session_revoked' if row.status == 'revoked' else 'display_token_used'
        raise WorkspaceConflict('This display token has already been used or revoked.', code=code)
    row.status = 'active'
    row.activated_at = now
    row.used_at = now
    append_platform_event(
        workspace,
        event_type='display',
        origin='guardian',
        action='display.session_activate',
        actor=actor,
        target=row.session_id,
        outcome='activated',
        data={
            'session_id': row.session_id,
            'transport': DISPLAY_TRANSPORT,
            'display_protocol': DISPLAY_PROTOCOL,
        },
        occurred_at=now,
    )
    db.session.flush()
    return serialize_session(row)


def revoke_display_session(workspace, session_id, *, actor='parent'):
    row = WorkspaceDisplaySession.query.filter_by(
        workspace_id=workspace.id, session_id=str(session_id),
    ).first()
    if row is None:
        raise WorkspaceNotFound('Display session not found.')
    if row.status == 'revoked':
        return serialize_session(row)
    now = utc_now()
    row.status = 'revoked'
    row.revoked_at = now
    append_platform_event(
        workspace,
        event_type='display',
        origin='guardian',
        action='display.session_revoke',
        actor=actor,
        target=row.session_id,
        outcome='revoked',
        data={'session_id': row.session_id},
        occurred_at=now,
    )
    db.session.flush()
    return serialize_session(row)
