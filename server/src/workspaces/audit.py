"""Append-only audit trail for Guardian Workspaces.

Platform events are written by the control plane. Workspace events are signed
by the workspace supervisor with Ed25519 and submitted in batches. Ingestion
verifies signatures, event hashes, sequence continuity and batch uniqueness
before writing any row. There is deliberately no update or delete function for
audit events.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from src.models.core import db
from src.models.workspace import (
    WorkspaceAuditBatch,
    WorkspaceAuditEvent,
    WorkspacePolicyVersion,
)
from src.workspaces.errors import WorkspaceConflict, WorkspaceValidationError
from src.workspaces.policy import default_policy
from src.workspaces.security import (
    GENESIS_HASH,
    canonical_json,
    ensure_utc,
    generate_event_id,
    isoformat_z,
    parse_iso_datetime,
    sha256_hex,
    utc_now,
    verify_ed25519_signature,
)

MAX_EVENTS_PER_BATCH = 500
CLOCK_SKEW_WARNING_SECONDS = 15 * 60

_EVENT_FIELDS = (
    'event_id',
    'sequence',
    'occurred_at',
    'event_type',
    'actor',
    'action',
    'target',
    'outcome',
    'policy_version',
    'rule_id',
    'data',
    'prev_hash',
    'hash',
)
_EVENT_HASH_FIELDS = _EVENT_FIELDS[:-1]


def _validate_text(value, path, *, max_length, required=True, pattern=None):
    if value is None:
        if required:
            raise WorkspaceValidationError(f'{path} is required.', code='invalid_audit_batch')
        return None
    if not isinstance(value, str):
        raise WorkspaceValidationError(f'{path} must be text.', code='invalid_audit_batch')
    value = value.strip()
    if required and not value:
        raise WorkspaceValidationError(f'{path} is required.', code='invalid_audit_batch')
    if len(value) > max_length:
        raise WorkspaceValidationError(
            f'{path} must be at most {max_length} characters.',
            code='invalid_audit_batch',
        )
    if pattern is not None and value and not pattern.match(value):
        raise WorkspaceValidationError(f'{path} has an invalid format.', code='invalid_audit_batch')
    return value


def append_platform_event(
    workspace,
    *,
    event_type,
    action,
    actor='guardian',
    outcome='recorded',
    target=None,
    rule_id=None,
    data=None,
    policy_version=None,
    origin='guardian',
    occurred_at=None,
):
    """Append a control-plane event. Only adds rows; never updates them."""
    event = WorkspaceAuditEvent(
        workspace_id=workspace.id,
        workspace=workspace,
        event_id=generate_event_id('gw'),
        origin=origin,
        sequence=None,
        batch_id=None,
        event_type=event_type,
        actor=actor,
        action=action,
        target=target,
        outcome=outcome,
        policy_version=policy_version,
        rule_id=rule_id,
        data_json=data or {},
        occurred_at=ensure_utc(occurred_at) or utc_now(),
        prev_hash=None,
        hash=None,
    )
    db.session.add(event)
    return event


def _normalize_event(raw, index):
    if not isinstance(raw, dict):
        raise WorkspaceValidationError(
            f'events[{index}] must be an object.',
            code='invalid_audit_batch',
        )
    extra = set(raw) - set(_EVENT_FIELDS)
    if extra:
        raise WorkspaceValidationError(
            f'events[{index}] contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_audit_batch',
        )
    sequence = raw.get('sequence')
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise WorkspaceValidationError(
            f'events[{index}].sequence must be a positive whole number.',
            code='invalid_audit_batch',
        )
    try:
        occurred_at = parse_iso_datetime(raw.get('occurred_at'))
    except (ValueError, TypeError) as exc:
        raise WorkspaceValidationError(
            f'events[{index}].occurred_at must be an ISO-8601 timestamp with a timezone.',
            code='invalid_audit_batch',
        ) from exc
    data = raw.get('data', {})
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise WorkspaceValidationError(
            f'events[{index}].data must be an object.',
            code='invalid_audit_batch',
        )
    try:
        data_size = len(canonical_json(data))
    except (TypeError, ValueError) as exc:
        raise WorkspaceValidationError(
            f'events[{index}].data must be JSON-serializable.',
            code='invalid_audit_batch',
        ) from exc
    if data_size > 32768:
        raise WorkspaceValidationError(
            f'events[{index}].data is too large.',
            code='invalid_audit_batch',
        )
    policy_version = raw.get('policy_version')
    if policy_version is not None and (
        isinstance(policy_version, bool) or not isinstance(policy_version, int) or policy_version < 1
    ):
        raise WorkspaceValidationError(
            f'events[{index}].policy_version must be a positive whole number or null.',
            code='invalid_audit_batch',
        )
    prev_hash = _validate_text(
        raw.get('prev_hash'),
        f'events[{index}].prev_hash',
        max_length=64,
        pattern=__import__('re').compile(r'^[0-9a-f]{64}$'),
    )
    event_hash = _validate_text(
        raw.get('hash'),
        f'events[{index}].hash',
        max_length=64,
        pattern=__import__('re').compile(r'^[0-9a-f]{64}$'),
    )
    return {
        'event_id': _validate_text(raw.get('event_id'), f'events[{index}].event_id', max_length=80),
        'sequence': sequence,
        'occurred_at': occurred_at,
        'event_type': _validate_text(raw.get('event_type'), f'events[{index}].event_type', max_length=48),
        'actor': _validate_text(raw.get('actor'), f'events[{index}].actor', max_length=40),
        'action': _validate_text(raw.get('action'), f'events[{index}].action', max_length=80),
        'target': _validate_text(
            raw.get('target'),
            f'events[{index}].target',
            max_length=255,
            required=False,
        ) or None,
        'outcome': _validate_text(raw.get('outcome'), f'events[{index}].outcome', max_length=40),
        'policy_version': policy_version,
        'rule_id': _validate_text(
            raw.get('rule_id'),
            f'events[{index}].rule_id',
            max_length=80,
            required=False,
        ) or None,
        'data': data,
        'prev_hash': prev_hash,
        'hash': event_hash,
    }


def event_hash_payload(event: dict) -> dict:
    payload = {
        'event_id': event['event_id'],
        'sequence': event['sequence'],
        'occurred_at': isoformat_z(event['occurred_at']),
        'event_type': event['event_type'],
        'actor': event['actor'],
        'action': event['action'],
        'target': event['target'],
        'outcome': event['outcome'],
        'policy_version': event['policy_version'],
        'rule_id': event['rule_id'],
        'data': event['data'],
        'prev_hash': event['prev_hash'],
    }
    return payload


def compute_event_hash(event: dict) -> str:
    return sha256_hex(canonical_json(event_hash_payload(event)))


def _signed_event_entry(event: dict) -> dict:
    payload = event_hash_payload(event)
    payload['hash'] = event['hash']
    return payload


def batch_signature_payload(workspace_public_id, batch_id, key_id, prev_hash, events) -> bytes:
    payload = {
        'workspace_public_id': workspace_public_id,
        'batch_id': batch_id,
        'key_id': key_id,
        'prev_hash': prev_hash,
        'events': [_signed_event_entry(event) for event in events],
    }
    return canonical_json(payload).encode('utf-8')


def _compute_batch_hash(workspace_public_id, batch_id, key_id, prev_hash, events) -> str:
    payload = {
        'workspace_public_id': workspace_public_id,
        'batch_id': batch_id,
        'key_id': key_id,
        'prev_hash': prev_hash,
        'events': [
            {
                'event_id': event['event_id'],
                'sequence': event['sequence'],
                'hash': event['hash'],
            }
            for event in events
        ],
    }
    return sha256_hex(canonical_json(payload))


def serialize_event(event):
    return {
        'id': event.id,
        'event_id': event.event_id,
        'origin': event.origin,
        'sequence': event.sequence,
        'batch_id': event.batch_id,
        'event_type': event.event_type,
        'actor': event.actor,
        'action': event.action,
        'target': event.target,
        'outcome': event.outcome,
        'policy_version': event.policy_version,
        'rule_id': event.rule_id,
        'data': event.data_json or {},
        'occurred_at': isoformat_z(event.occurred_at),
        'recorded_at': isoformat_z(event.recorded_at),
        'prev_hash': event.prev_hash,
        'hash': event.hash,
        'clock_skew_seconds': event.clock_skew_seconds,
    }


def serialize_batch(batch):
    return {
        'batch_id': batch.batch_id,
        'key_id': batch.key_id,
        'start_sequence': batch.start_sequence,
        'end_sequence': batch.end_sequence,
        'prev_hash': batch.prev_hash,
        'hash': batch.hash,
        'signature': batch.signature,
        'event_count': batch.event_count,
        'received_at': isoformat_z(batch.received_at),
    }


def ingest_audit_batch(workspace, payload):
    """Verify and append a signed supervisor batch to a workspace's audit trail."""
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Audit batch must be an object.', code='invalid_audit_batch')
    extra = set(payload) - {'batch_id', 'key_id', 'events', 'signature'}
    if extra:
        raise WorkspaceValidationError(
            f'Audit batch contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_audit_batch',
        )
    batch_id = _validate_text(payload.get('batch_id'), 'batch_id', max_length=80)
    key_id = _validate_text(payload.get('key_id'), 'key_id', max_length=64)
    raw_events = payload.get('events')
    if not isinstance(raw_events, list) or not raw_events:
        raise WorkspaceValidationError('Audit batch must contain at least one event.', code='invalid_audit_batch')
    if len(raw_events) > MAX_EVENTS_PER_BATCH:
        raise WorkspaceValidationError(
            f'Audit batch may contain at most {MAX_EVENTS_PER_BATCH} events.',
            code='invalid_audit_batch',
        )
    signature = _validate_text(payload.get('signature'), 'signature', max_length=512)

    if not workspace.supervisor_public_key or not workspace.supervisor_key_id:
        raise WorkspaceConflict(
            'Register a supervisor signing key before submitting audit batches.',
            code='supervisor_key_not_registered',
        )
    if workspace.supervisor_key_id != key_id:
        raise WorkspaceValidationError(
            'This batch was signed with an unexpected supervisor key.',
            code='supervisor_key_mismatch',
        )

    existing = WorkspaceAuditBatch.query.filter_by(workspace_id=workspace.id, batch_id=batch_id).first()
    events = [_normalize_event(raw, index) for index, raw in enumerate(raw_events)]

    sequences = [event['sequence'] for event in events]
    for previous, current in zip(sequences, sequences[1:]):
        if current != previous + 1:
            raise WorkspaceValidationError(
                'Audit event sequences must be consecutive within a batch.',
                code='invalid_audit_sequence',
            )

    if existing is not None:
        expected_batch_hash = _compute_batch_hash(
            workspace.public_id,
            batch_id,
            key_id,
            existing.prev_hash,
            events,
        )
        if existing.hash == expected_batch_hash and existing.signature == signature and existing.key_id == key_id:
            return {'duplicate': True, 'batch': serialize_batch(existing), 'events': []}
        raise WorkspaceConflict(
            'A different audit batch already uses this batch_id.',
            code='audit_batch_conflict',
        )

    previous_batch_hash = workspace.last_batch_hash or GENESIS_HASH
    first_expected_sequence = (workspace.last_audit_sequence or 0) + 1
    if sequences[0] != first_expected_sequence:
        raise WorkspaceConflict(
            f'Expected audit sequence {first_expected_sequence}, received {sequences[0]}.',
            code='audit_sequence_gap',
            details={
                'expected_sequence': first_expected_sequence,
                'received_sequence': sequences[0],
            },
        )

    last_event_hash = None
    if workspace.last_audit_sequence:
        latest = WorkspaceAuditEvent.query.filter_by(
            workspace_id=workspace.id,
            sequence=workspace.last_audit_sequence,
        ).first()
        if latest is not None:
            last_event_hash = latest.hash
    expected_prev = last_event_hash or GENESIS_HASH

    for index, event in enumerate(events):
        if event['prev_hash'] != expected_prev:
            raise WorkspaceConflict(
                f'events[{index}] does not chain to the previous audit event.',
                code='audit_chain_mismatch',
            )
        computed = compute_event_hash(event)
        if computed != event['hash']:
            raise WorkspaceValidationError(
                f'events[{index}].hash does not match its content.',
                code='audit_event_hash_mismatch',
            )
        expected_prev = event['hash']

    signature_payload = batch_signature_payload(
        workspace.public_id,
        batch_id,
        key_id,
        previous_batch_hash,
        events,
    )
    if not verify_ed25519_signature(workspace.supervisor_public_key, signature_payload, signature):
        raise WorkspaceValidationError(
            'Audit batch signature is not valid for this workspace and batch.',
            code='invalid_audit_signature',
        )

    existing_event_ids = {
        row[0]
        for row in db.session.query(WorkspaceAuditEvent.event_id)
        .filter(WorkspaceAuditEvent.event_id.in_([event['event_id'] for event in events]))
        .all()
    }
    if existing_event_ids:
        duplicate_free = [event['event_id'] for event in events if event['event_id'] in existing_event_ids]
        conflicts = []
        for event in events:
            if event['event_id'] in existing_event_ids:
                row = WorkspaceAuditEvent.query.filter_by(event_id=event['event_id']).first()
                if row is None or row.workspace_id != workspace.id or row.hash != event['hash']:
                    conflicts.append(event['event_id'])
        if conflicts:
            raise WorkspaceConflict(
                'An audit event id collides with an existing event.',
                code='audit_event_conflict',
                details={'event_ids': conflicts},
            )
        raise WorkspaceConflict(
            'These audit events were already recorded under another batch.',
            code='audit_event_duplicate',
            details={'event_ids': duplicate_free},
        )

    batch_hash = _compute_batch_hash(
        workspace.public_id,
        batch_id,
        key_id,
        previous_batch_hash,
        events,
    )
    received_at = utc_now()
    batch = WorkspaceAuditBatch(
        workspace_id=workspace.id,
        batch_id=batch_id,
        key_id=key_id,
        start_sequence=sequences[0],
        end_sequence=sequences[-1],
        prev_hash=previous_batch_hash,
        hash=batch_hash,
        signature=signature,
        event_count=len(events),
        received_at=received_at,
    )
    db.session.add(batch)
    created = []
    for event in events:
        delta = int((ensure_utc(event['occurred_at']) - received_at).total_seconds())
        skew = delta if abs(delta) > CLOCK_SKEW_WARNING_SECONDS else None
        row = WorkspaceAuditEvent(
            workspace_id=workspace.id,
            event_id=event['event_id'],
            origin='supervisor',
            sequence=event['sequence'],
            batch_id=batch_id,
            event_type=event['event_type'],
            actor=event['actor'],
            action=event['action'],
            target=event['target'],
            outcome=event['outcome'],
            policy_version=event['policy_version'],
            rule_id=event['rule_id'],
            data_json=event['data'],
            occurred_at=event['occurred_at'],
            recorded_at=received_at,
            prev_hash=event['prev_hash'],
            hash=event['hash'],
            clock_skew_seconds=skew,
        )
        db.session.add(row)
        created.append(row)
    workspace.last_audit_sequence = sequences[-1]
    workspace.last_batch_hash = batch_hash
    workspace.supervisor_last_seen_at = received_at
    db.session.flush()
    return {
        'duplicate': False,
        'batch': serialize_batch(batch),
        'events': [serialize_event(row) for row in created],
    }


def list_audit_events(workspace, *, event_type=None, since=None, until=None, limit=200):
    query = WorkspaceAuditEvent.query.filter_by(workspace_id=workspace.id)
    if event_type:
        query = query.filter(WorkspaceAuditEvent.event_type == event_type)
    if since is not None:
        query = query.filter(WorkspaceAuditEvent.occurred_at >= ensure_utc(since))
    if until is not None:
        query = query.filter(WorkspaceAuditEvent.occurred_at <= ensure_utc(until))
    rows = (
        query.order_by(
            WorkspaceAuditEvent.occurred_at.desc(),
            WorkspaceAuditEvent.id.desc(),
        )
        .limit(max(1, min(int(limit), 1000)))
        .all()
    )
    return [serialize_event(row) for row in reversed(rows)]


def _current_policy(workspace):
    version = (
        WorkspacePolicyVersion.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspacePolicyVersion.version.desc())
        .first()
    )
    if version is None or not isinstance(version.settings_json, dict):
        return default_policy()
    return version.settings_json


def summarize_workspace(workspace, *, presentation_mode=None, days=None):
    """Build a grounded, template-only activity summary.

    This is deterministic and never uses an AI model. Every statement cites
    event ids that are present in the audit trail.
    """
    policy = _current_policy(workspace)
    mode = presentation_mode or policy.get('presentation_mode') or 'automatic'
    if mode not in {'automatic', 'guided', 'technical'}:
        mode = 'automatic'
    retention_days = int((policy.get('audit') or {}).get('retention_days') or 90)
    period_days = retention_days if days is None else max(1, min(int(days), 365))

    now = utc_now()
    since = now - timedelta(days=period_days)
    rows = (
        WorkspaceAuditEvent.query.filter(
            WorkspaceAuditEvent.workspace_id == workspace.id,
            WorkspaceAuditEvent.occurred_at >= since,
        )
        .order_by(WorkspaceAuditEvent.occurred_at.asc(), WorkspaceAuditEvent.id.asc())
        .all()
    )
    events = [serialize_event(row) for row in rows]
    outcomes = Counter(event['outcome'] for event in events)
    types = Counter(event['event_type'] for event in events)
    evidence_chain = {
        'last_sequence': workspace.last_audit_sequence,
        'last_batch_hash': workspace.last_batch_hash,
        'supervisor_key_id': workspace.supervisor_key_id,
        'batches_received': len(workspace.audit_batches or []),
        'signed_events': sum(1 for event in events if event['origin'] == 'supervisor'),
        'platform_events': sum(1 for event in events if event['origin'] != 'supervisor'),
    }

    def ids(predicate, limit=12):
        return [event['event_id'] for event in events if predicate(event)][:limit]

    lines = []

    def add(kind, text, evidence):
        if not evidence:
            return
        lines.append({
            'kind': kind,
            'text': text,
            'evidence': evidence,
        })

    blocked_packages = [
        event for event in events
        if event['event_type'] == 'package' and event['outcome'] == 'blocked'
    ]
    if blocked_packages:
        evidence = [event['event_id'] for event in blocked_packages[:12]]
        count = len(blocked_packages)
        if mode == 'automatic':
            add('packages_blocked', f'{count} package download(s) were stopped and did not enter the workspace.', evidence)
        elif mode == 'guided':
            add(
                'packages_blocked',
                f'{count} package download(s) were blocked by the package gate. Reasons included known-malicious packages, incomplete scans or a policy that blocks unscanned downloads. '
                f'Review the package decisions for the exact reason on each item.',
                evidence,
            )
        else:
            reasons = Counter(event['rule_id'] or 'unspecified' for event in blocked_packages)
            reason_text = ', '.join(f'{key}={value}' for key, value in sorted(reasons.items()))
            add('packages_blocked', f'Package verdict=blocked count={count}; reason codes: {reason_text}.', evidence)

    package_warnings = [
        event for event in events
        if event['event_type'] == 'package' and event['outcome'] in {'allowed_with_warning', 'unscanned'}
    ]
    if package_warnings:
        evidence = [event['event_id'] for event in package_warnings[:12]]
        count = len(package_warnings)
        if mode == 'automatic':
            add('packages_warnings', f'{count} package download(s) carried a warning, such as a known vulnerability or no completed scan.', evidence)
        else:
            add(
                'packages_warnings',
                f'{count} package download(s) were allowed inside the workspace with a warning. Scanning finds known issues only and does not prove an item is free of problems.',
                evidence,
            )

    blocked_reviews = [
        event for event in events
        if event['event_type'] == 'review' and event['outcome'] in {'blocked', 'needs_parent_review'}
    ]
    if blocked_reviews:
        evidence = [event['event_id'] for event in blocked_reviews[:12]]
        count = len(blocked_reviews)
        if mode == 'automatic':
            add('reviews_waiting', f'{count} outward action(s) or project review(s) are waiting or were paused.', evidence)
        else:
            add(
                'reviews_waiting',
                f'{count} review event(s) involved an outward action or a static check. A parent can resolve paused items; nothing was shared, published or exported automatically.',
                evidence,
            )

    allowed_reviews = [
        event for event in events
        if event['event_type'] == 'review' and event['outcome'] == 'allowed'
    ]
    if allowed_reviews:
        evidence = [event['event_id'] for event in allowed_reviews[:12]]
        count = len(allowed_reviews)
        if mode == 'automatic':
            add('reviews_allowed', f'{count} reviewed outward action(s) passed the static checks.', evidence)
        else:
            add(
                'reviews_allowed',
                f'{count} outward action(s) passed the deterministic static checks and policy gates. Static checks can miss issues; they are not a guarantee.',
                evidence,
            )

    grants = [
        event for event in events
        if event['event_type'] in {'network_grant', 'network_grant_request', 'network_grant_revoked'}
    ]
    if grants:
        evidence = [event['event_id'] for event in grants[:12]]
        count = len(grants)
        add(
            'network_grants',
            f'{count} project network grant event(s) were recorded.' if mode == 'automatic'
            else f'{count} project network grant event(s) were recorded, including requests, activation and revocation. General web browsing and project network access use separate pathways.',
            evidence,
        )

    safety_concerns = [
        event for event in events
        if event['event_type'] == 'safety_concern'
    ]
    if safety_concerns:
        evidence = [event['event_id'] for event in safety_concerns[:12]]
        count = len(safety_concerns)
        add(
            'safety_concerns',
            f'{count} content observation(s) need a parent decision.' if mode == 'automatic'
            else f'{count} content observation(s) were flagged by high-confidence checks and need a parent decision. Flagged content stays paused; annotations from the child are context, not an override.',
            evidence,
        )

    learnings = [
        event for event in events
        if event['event_type'] == 'learning_exercise'
    ]
    if learnings:
        evidence = [event['event_id'] for event in learnings[:12]]
        add(
            'learning_exercises',
            f'{len(learnings)} learning exercise(s) were redirected to the separate Security Lab profile.',
            evidence,
        )

    lifecycle = [
        event for event in events
        if event['event_type'] in {'workspace_created', 'lifecycle', 'policy', 'supervisor_state'}
    ]
    if lifecycle:
        evidence = [event['event_id'] for event in lifecycle[:12]]
        count = len(lifecycle)
        add(
            'lifecycle',
            f'{count} workspace lifecycle, policy or supervisor state event(s) were recorded.'
            if mode == 'automatic'
            else f'{count} workspace lifecycle, policy or supervisor state event(s) were recorded by the control plane. Desired state changes take effect when the supervisor reports them.',
            evidence,
        )

    if not lines:
        text = (
            'No activity has been recorded in this period.'
            if mode == 'automatic'
            else 'No audit events fall within this period. An empty summary means no events were recorded, not that the workspace has been proven safe.'
        )
    else:
        text = (
            f'{len(events)} activity event(s) were recorded in the last {period_days} day(s).'
        )

    if mode == 'technical':
        technical_facts = {
            'total_events': len(events),
            'outcomes': dict(sorted(outcomes.items())),
            'event_types': dict(sorted(types.items())),
            'period_days': period_days,
            'evidence_chain': evidence_chain,
            'sequence_start': events[0]['sequence'] if events else None,
            'sequence_end': events[-1]['sequence'] if events and events[-1]['sequence'] is not None else None,
        }
    elif mode == 'guided':
        technical_facts = {
            'period_days': period_days,
            'checked_batches': evidence_chain['batches_received'],
            'signed_events': evidence_chain['signed_events'],
            'platform_events': evidence_chain['platform_events'],
            'explanation': 'Signed workspace events are checked for signatures and sequence continuity before they are stored. Platform events come from Guardian itself. The activity summary uses fixed wording, not an AI model.',
        }
    else:
        technical_facts = {
            'period_days': period_days,
            'events': len(events),
            'note': 'This summary uses fixed wording from recorded events. Scanning finds known issues only and does not prove software or content is safe.',
        }

    return {
        'mode': mode,
        'period_days': period_days,
        'total_events': len(events),
        'counts_by_outcome': dict(sorted(outcomes.items())),
        'counts_by_type': dict(sorted(types.items())),
        'summary': text,
        'lines': lines,
        'facts': technical_facts,
        'all_evidence_ids': [event['event_id'] for event in events],
        'guarantees': [
            'AI is not used to generate this summary and never acts on the workspace.',
            'Scanning detects known issues only; containment comes from the isolation boundary.',
            'Platform and signed supervisor events are append-only and retained outside the child workspace.',
        ],
    }
