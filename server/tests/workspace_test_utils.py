"""Helpers shared by Guardian Workspaces tests."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.models import Household, HouseholdParentMembership, ManagedUser, ParentAccount, db
from src.workspaces import service
from src.workspaces.audit import batch_signature_payload, compute_event_hash
from src.workspaces.security import (
    GENESIS_HASH,
    canonical_json,
    isoformat_z,
    parse_iso_datetime,
    sha256_hex,
    utc_now,
)


def make_family(db_session, suffix='a', permissions=None):
    """Create a household, parent membership and one child profile."""
    household = Household(name=f'Household {suffix}', enrollment_token=f'ws-token-{suffix}')
    parent = ParentAccount(email=f'ws-parent-{suffix}@example.com', name=f'Parent {suffix}')
    db_session.add_all([household, parent])
    db_session.flush()
    db_session.add(HouseholdParentMembership(
        household_id=household.id,
        parent_account_id=parent.id,
        permissions_json=permissions if permissions is not None else {'is_owner': True},
    ))
    child = ManagedUser(
        username=f'ws-child-{suffix}',
        system_ip='Unassigned',
        is_valid=True,
        household_id=household.id,
    )
    db_session.add(child)
    db_session.commit()
    return {'household': household, 'parent': parent, 'child': child}


def create_workspace(db_session, child, **overrides):
    payload = {'managed_user_id': child.id, 'name': f'Workspace for {child.username}'}
    payload.update(overrides)
    result = service.create_workspace(payload)
    db_session.commit()
    return result


def login_parent(client, parent):
    with client.session_transaction() as sess:
        sess['logged_in'] = True
        sess['parent_account_id'] = parent.id


def auth_headers(token):
    return {'Authorization': f'Bearer {token}'}


def generate_signing_key():
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_key, base64.b64encode(public_bytes).decode('ascii')


def signed_batch(private_key, key_id, workspace_public_id, prev_batch_hash, events, batch_id='batch-1', previous_event_hash=GENESIS_HASH):
    """Build a valid signed audit batch payload from simplified event dicts."""
    chain_prev = previous_event_hash
    full_events = []
    for event in events:
        item = {
            'event_id': event['event_id'],
            'sequence': event['sequence'],
            'occurred_at': parse_iso_datetime(event['occurred_at']) if event.get('occurred_at') else utc_now(),
            'event_type': event.get('event_type', 'test'),
            'actor': event.get('actor', 'supervisor'),
            'action': event.get('action', 'test.action'),
            'target': event.get('target', 'target'),
            'outcome': event.get('outcome', 'recorded'),
            'policy_version': event.get('policy_version'),
            'rule_id': event.get('rule_id'),
            'data': event.get('data') or {},
            'prev_hash': chain_prev,
        }
        item['hash'] = compute_event_hash(item)
        chain_prev = item['hash']
        full_events.append(item)
    signature = private_key.sign(batch_signature_payload(
        workspace_public_id,
        batch_id,
        key_id,
        prev_batch_hash,
        full_events,
    ))
    wire_events = []
    for item in full_events:
        wire = dict(item)
        wire['occurred_at'] = isoformat_z(item['occurred_at'])
        wire_events.append(wire)
    return {
        'batch_id': batch_id,
        'key_id': key_id,
        'events': wire_events,
        'signature': base64.b64encode(signature).decode('ascii'),
    }
