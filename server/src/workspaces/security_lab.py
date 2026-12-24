"""Security lab provisioning records for the isolated practice profile."""

from __future__ import annotations

import secrets
from copy import deepcopy

from src.models.core import db
from src.models.workspace import WorkspaceSecurityLab
from src.workspaces.audit import append_platform_event
from src.workspaces.errors import WorkspaceValidationError
from src.workspaces.security import isoformat_z, utc_now

SECURITY_LAB_PROFILE = 'security-lab'

# Synthetic, non-routable practice targets. No real host, product or network
# endpoint is described here; a VM runtime must supply the isolated targets.
SECURITY_LAB_TARGETS = (
    {
        'key': 'practice-web',
        'name': 'Practice web app (synthetic)',
        'host': 'practice-web.lab.invalid',
        'purpose': 'Try common web mistakes against fake data with no real internet.',
    },
    {
        'key': 'practice-forum',
        'name': 'Practice forum (synthetic)',
        'host': 'practice-forum.lab.invalid',
        'purpose': 'Explore input handling and account flows using fake accounts.',
    },
    {
        'key': 'practice-api',
        'name': 'Practice API (synthetic)',
        'host': 'practice-api.lab.invalid',
        'purpose': 'Test authorisation and rate-limit ideas against a local sinkhole target.',
    },
)


def lab_targets():
    return deepcopy(list(SECURITY_LAB_TARGETS))


def _new_lab_id():
    for _ in range(8):
        candidate = 'lab_' + secrets.token_urlsafe(9).replace('-', 'x').replace('_', 'y')
        if WorkspaceSecurityLab.query.filter_by(lab_id=candidate).first() is None:
            return candidate
    raise RuntimeError('Could not allocate a lab id.')


def serialize_lab(workspace):
    lab = workspace.security_lab
    if lab is None:
        return None
    return {
        'lab_id': lab.lab_id,
        'status': lab.status,
        'provisioned': True,
        'profile_key': SECURITY_LAB_PROFILE,
        'runtime': 'kvm-vm',
        'requires_vm': True,
        'no_real_internet': True,
        'synthetic_targets_only': True,
        'targets': deepcopy(lab.targets_json or []),
        'confirmation': deepcopy(lab.confirmation_json or {}),
        'created_by': lab.created_by,
        'created_at': isoformat_z(lab.created_at),
        'updated_at': isoformat_z(lab.updated_at),
        'notice': 'The lab record and synthetic practice targets are provisioned here. Running the isolated VM runtime requires a separate VM supervisor; this control-plane record does not launch it.',
    }


def lab_view(workspace):
    """Summary for a workspace detail page, including the unprovisioned case."""
    serialized = serialize_lab(workspace)
    if serialized is not None:
        return serialized
    return {
        'lab_id': None,
        'status': 'not_provisioned',
        'provisioned': False,
        'profile_key': SECURITY_LAB_PROFILE,
        'runtime': 'kvm-vm',
        'requires_vm': True,
        'no_real_internet': True,
        'synthetic_targets_only': True,
        'targets': lab_targets(),
        'confirmation': {},
        'created_at': None,
        'updated_at': None,
        'notice': 'A security lab is a separate workspace profile with isolated synthetic targets and no real internet. It requires an isolated VM runtime.',
    }


def create_lab_record(workspace, *, actor='parent', note=None):
    if workspace.profile_key != SECURITY_LAB_PROFILE:
        raise WorkspaceValidationError(
            'Security lab provisioning is only available for the security-lab profile.',
            code='not_security_lab_workspace',
        )
    if workspace.security_lab is not None:
        return workspace.security_lab, False
    now = utc_now()
    lab = WorkspaceSecurityLab(
        workspace_id=workspace.id,
        workspace=workspace,
        lab_id=_new_lab_id(),
        status='pending_runtime',
        targets_json=lab_targets(),
        confirmation_json={
            'confirmed_isolated_lab': True,
            'no_real_internet': True,
            'synthetic_targets_only': True,
            'profile_key': SECURITY_LAB_PROFILE,
        },
        created_by=actor,
        created_at=now,
        updated_at=now,
    )
    db.session.add(lab)
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='security_lab',
        origin='guardian',
        action='security_lab.provision',
        actor=actor,
        target=lab.lab_id,
        outcome='provisioned',
        rule_id='security-lab-profile',
        policy_version=getattr(workspace, 'current_policy_version_number', None),
        data={
            'lab_id': lab.lab_id,
            'profile_key': workspace.profile_key,
            'runtime': 'kvm-vm',
            'no_real_internet': True,
            'synthetic_targets_only': True,
            'status': lab.status,
            'targets': [item['key'] for item in lab.targets_json],
            'note': note,
        },
    )
    return lab, True


def provision_lab(workspace, payload, *, actor='parent'):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Security lab request must be an object.', code='invalid_security_lab')
    extra = set(payload) - {'confirm_isolated_lab', 'note'}
    if extra:
        raise WorkspaceValidationError(
            f'Security lab request contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_security_lab',
        )
    if payload.get('confirm_isolated_lab') is not True:
        raise WorkspaceValidationError(
            'Confirm that this is a separate isolated lab profile with synthetic targets and no real internet.',
            code='security_lab_confirmation_required',
        )
    note = payload.get('note')
    if note is not None and (not isinstance(note, str) or len(note.strip()) > 240):
        raise WorkspaceValidationError('note must be at most 240 characters.', code='invalid_security_lab')
    row, created = create_lab_record(workspace, actor=actor, note=(note or '').strip() or None)
    return {'lab': serialize_lab(workspace), 'created': created, 'targets': deepcopy(row.targets_json or [])}
