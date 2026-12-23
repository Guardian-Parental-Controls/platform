"""Audit trail, signed batch ingestion and deterministic summary tests."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from src.models import db
from src.models.workspace import WorkspaceAuditBatch, WorkspaceAuditEvent
from src.workspaces import service
from src.workspaces.audit import (
    CLOCK_SKEW_WARNING_SECONDS,
    MAX_EVENTS_PER_BATCH,
    append_platform_event,
    compute_event_hash,
    ingest_audit_batch,
    list_audit_events,
    summarize_workspace,
)
from src.workspaces.errors import WorkspaceConflict, WorkspaceValidationError
from src.workspaces.security import GENESIS_HASH, isoformat_z, utc_now

from workspace_test_utils import (
    create_workspace,
    generate_signing_key,
    make_family,
    signed_batch,
)


@pytest.fixture
def signed_workspace(db_session):
    family = make_family(db_session)
    created = create_workspace(db_session, family['child'])
    workspace = service.get_workspace(created['workspace']['public_id'])
    private_key, public_key = generate_signing_key()
    service.register_supervisor_key(workspace, {'key_id': 'sup-key-1', 'public_key': public_key})
    db_session.commit()
    return {
        'workspace': workspace,
        'private_key': private_key,
        'key_id': 'sup-key-1',
        'public_key': public_key,
        'family': family,
    }


def make_events(count, start_sequence=1, **overrides):
    events = []
    for offset in range(count):
        event = {
            'event_id': f'evt-{start_sequence + offset}-{overrides.get("tag", "x")}',
            'sequence': start_sequence + offset,
            'occurred_at': isoformat_z(utc_now() - timedelta(minutes=1, seconds=offset)),
            'event_type': 'package',
            'actor': 'gate',
            'action': 'package.download',
            'target': f'pkg-{offset}',
            'outcome': 'blocked',
            'rule_id': 'malicious_package',
            'data': {'name': f'pkg-{offset}'},
        }
        event.update({k: v for k, v in overrides.items() if k != 'tag'})
        events.append(event)
    return events


class TestPlatformEvents:
    def test_append_platform_event_is_unsequenced_and_serialized(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        event = append_platform_event(
            workspace,
            event_type='lifecycle',
            action='test.action',
            actor='parent',
            target=workspace.public_id,
            outcome='requested',
            rule_id='manual',
            data={'hello': 'world'},
            policy_version=1,
        )
        db_session.commit()
        assert event.id is not None
        assert event.origin == 'guardian'
        assert event.sequence is None
        assert event.hash is None
        assert event.batch_id is None
        assert event.recorded_at is not None
        events = list_audit_events(workspace)
        assert len(events) == 3
        assert events[-1]['event_id'] == event.event_id
        assert events[-1]['data'] == {'hello': 'world'}
        assert events[-1]['sequence'] is None
        assert events[-1]['occurred_at'].endswith('Z')
        # The record is append-only by API: no update/delete helpers exist.
        assert not hasattr(__import__('src.workspaces.audit', fromlist=['x']), 'update_audit_event')
        assert not hasattr(__import__('src.workspaces.audit', fromlist=['x']), 'delete_audit_event')

    def test_list_filters_type_time_and_limit(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        base = utc_now() - timedelta(hours=3)
        for index, (event_type, offset_hours) in enumerate([
            ('package', 0), ('review', 1), ('package', 2),
        ]):
            append_platform_event(
                workspace,
                event_type=event_type,
                action=f'action.{index}',
                occurred_at=base + timedelta(hours=offset_hours),
            )
        db_session.commit()
        packages = list_audit_events(workspace, event_type='package')
        assert len(packages) == 2
        assert all(item['event_type'] == 'package' for item in packages)
        assert [item['occurred_at'] for item in packages] == sorted(item['occurred_at'] for item in packages)
        since = list_audit_events(workspace, event_type='package', since=base + timedelta(minutes=30))
        assert len(since) == 1
        assert since[0]['data'] == {}
        until = list_audit_events(workspace, event_type='package', until=base + timedelta(hours=1, minutes=30))
        assert len(until) == 1
        limited = list_audit_events(workspace, event_type='package', limit=1)
        assert len(limited) == 1
        assert limited[0]['id'] == packages[-1]['id']


class TestSignedBatchIngest:
    def test_batch_requires_registered_signing_key(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        private_key, _public = generate_signing_key()
        payload = signed_batch(
            private_key, 'sup-key-1', workspace.public_id, GENESIS_HASH,
            make_events(1),
        )
        with pytest.raises(WorkspaceConflict) as exc:
            ingest_audit_batch(workspace, payload)
        assert exc.value.code == 'supervisor_key_not_registered'

    def test_valid_batch_is_stored_chained_and_idempotent(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        private_key = signed_workspace['private_key']
        previous_batch_hash = workspace.last_batch_hash or GENESIS_HASH
        payload = signed_batch(
            private_key, signed_workspace['key_id'], workspace.public_id,
            previous_batch_hash, make_events(3),
            batch_id='batch-1',
        )
        before_seen = utc_now()
        result = ingest_audit_batch(workspace, payload)
        db_session.commit()
        assert result['duplicate'] is False
        assert result['batch']['batch_id'] == 'batch-1'
        assert result['batch']['start_sequence'] == 1
        assert result['batch']['end_sequence'] == 3
        assert result['batch']['event_count'] == 3
        assert result['batch']['prev_hash'] == GENESIS_HASH
        assert len(result['batch']['hash']) == 64
        assert workspace.last_audit_sequence == 3
        assert workspace.last_batch_hash == result['batch']['hash']
        assert workspace.supervisor_last_seen_at is not None

        events = result['events']
        assert [event['sequence'] for event in events] == [1, 2, 3]
        assert [event['origin'] for event in events] == ['supervisor'] * 3
        assert events[0]['prev_hash'] == GENESIS_HASH
        assert events[1]['prev_hash'] == events[0]['hash']
        assert events[2]['prev_hash'] == events[1]['hash']
        assert all(event['batch_id'] == 'batch-1' for event in events)
        assert events[0]['clock_skew_seconds'] is None

        # Exact replay is idempotent and adds nothing.
        duplicate = ingest_audit_batch(workspace, payload)
        assert duplicate['duplicate'] is True
        assert duplicate['events'] == []
        assert duplicate['batch']['hash'] == result['batch']['hash']
        assert WorkspaceAuditEvent.query.filter_by(workspace_id=workspace.id, origin='supervisor').count() == 3

    def test_multiple_batches_chain_across_batch_boundaries(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        private_key = signed_workspace['private_key']
        key_id = signed_workspace['key_id']
        first_payload = signed_batch(
            private_key, key_id, workspace.public_id, GENESIS_HASH,
            make_events(2), batch_id='batch-1',
        )
        first = ingest_audit_batch(workspace, first_payload)
        db_session.commit()
        first_last_event_hash = first['events'][-1]['hash']
        second_payload = signed_batch(
            private_key, key_id, workspace.public_id, first['batch']['hash'],
            make_events(2, start_sequence=3, tag='second'),
            batch_id='batch-2',
            previous_event_hash=first_last_event_hash,
        )
        second = ingest_audit_batch(workspace, second_payload)
        db_session.commit()
        assert second['batch']['prev_hash'] == first['batch']['hash']
        assert second['batch']['start_sequence'] == 3
        assert second['events'][0]['prev_hash'] == first_last_event_hash
        assert workspace.last_audit_sequence == 4
        assert workspace.last_batch_hash == second['batch']['hash']
        batches = WorkspaceAuditBatch.query.filter_by(workspace_id=workspace.id).order_by(
            WorkspaceAuditBatch.start_sequence
        ).all()
        assert [batch.batch_id for batch in batches] == ['batch-1', 'batch-2']

    def test_conflicting_duplicate_batch_id_is_rejected(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        private_key = signed_workspace['private_key']
        payload = signed_batch(
            private_key, signed_workspace['key_id'], workspace.public_id,
            GENESIS_HASH, make_events(1), batch_id='batch-1',
        )
        ingest_audit_batch(workspace, payload)
        db_session.commit()
        different = signed_batch(
            private_key, signed_workspace['key_id'], workspace.public_id,
            GENESIS_HASH, make_events(1, tag='different'), batch_id='batch-1',
        )
        with pytest.raises(WorkspaceConflict) as exc:
            ingest_audit_batch(workspace, different)
        assert exc.value.code == 'audit_batch_conflict'

    def test_sequence_gap_is_rejected(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        payload = signed_batch(
            signed_workspace['private_key'], signed_workspace['key_id'],
            workspace.public_id, GENESIS_HASH, make_events(1, start_sequence=2),
        )
        with pytest.raises(WorkspaceConflict) as exc:
            ingest_audit_batch(workspace, payload)
        assert exc.value.code == 'audit_sequence_gap'
        assert exc.value.details == {'expected_sequence': 1, 'received_sequence': 2}

    def test_sequences_must_be_consecutive_within_batch(self, signed_workspace):
        workspace = signed_workspace['workspace']
        events = make_events(2)
        events[1]['sequence'] = 3
        payload = signed_batch(
            signed_workspace['private_key'], signed_workspace['key_id'],
            workspace.public_id, GENESIS_HASH, events,
        )
        with pytest.raises(WorkspaceValidationError) as exc:
            ingest_audit_batch(workspace, payload)
        assert exc.value.code == 'invalid_audit_sequence'

    def test_duplicate_sequence_start_is_rejected_after_prior_batch(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        private_key = signed_workspace['private_key']
        key_id = signed_workspace['key_id']
        first = ingest_audit_batch(workspace, signed_batch(
            private_key, key_id, workspace.public_id, GENESIS_HASH,
            make_events(1), batch_id='batch-1',
        ))
        db_session.commit()
        # Replaying the same event under a new batch id and sequence 1 conflicts.
        replay = signed_batch(
            private_key, key_id, workspace.public_id, first['batch']['hash'],
            make_events(1), batch_id='batch-2',
            previous_event_hash=first['events'][0]['hash'],
        )
        with pytest.raises(WorkspaceConflict) as exc:
            ingest_audit_batch(workspace, replay)
        assert exc.value.code == 'audit_sequence_gap'

    def test_event_ids_cannot_be_reused_under_another_batch(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        private_key = signed_workspace['private_key']
        key_id = signed_workspace['key_id']
        first = ingest_audit_batch(workspace, signed_batch(
            private_key, key_id, workspace.public_id, GENESIS_HASH,
            make_events(1), batch_id='batch-1',
        ))
        db_session.commit()
        reused = make_events(1, start_sequence=2)
        reused[0]['event_id'] = first['events'][0]['event_id']
        payload = signed_batch(
            private_key, key_id, workspace.public_id, first['batch']['hash'],
            reused, batch_id='batch-2', previous_event_hash=first['events'][0]['hash'],
        )
        with pytest.raises(WorkspaceConflict) as exc:
            ingest_audit_batch(workspace, payload)
        assert exc.value.code == 'audit_event_conflict'

    def test_event_id_collision_across_workspaces_rejected(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        private_key = signed_workspace['private_key']
        key_id = signed_workspace['key_id']
        first = ingest_audit_batch(workspace, signed_batch(
            private_key, key_id, workspace.public_id, GENESIS_HASH,
            make_events(1), batch_id='batch-1',
        ))
        db_session.commit()
        # A second workspace signs an event reusing the global event_id.
        family_b = signed_workspace['family']
        # Use a second child in the same family to avoid duplicate unique names.
        family2 = make_family(db_session, suffix='b')
        created2 = create_workspace(db_session, family2['child'])
        other = service.get_workspace(created2['workspace']['public_id'])
        key2, public2 = generate_signing_key()
        service.register_supervisor_key(other, {'key_id': 'sup-key-b', 'public_key': public2})
        db_session.flush()
        events = make_events(1)
        events[0]['event_id'] = first['events'][0]['event_id']
        payload = signed_batch(key2, 'sup-key-b', other.public_id, GENESIS_HASH, events)
        with pytest.raises(WorkspaceConflict) as exc:
            ingest_audit_batch(other, payload)
        assert exc.value.code == 'audit_event_conflict'

    def test_tampering_is_detected(self, signed_workspace):
        workspace = signed_workspace['workspace']
        private_key = signed_workspace['private_key']
        key_id = signed_workspace['key_id']

        def fresh():
            return signed_batch(
                private_key, key_id, workspace.public_id, GENESIS_HASH,
                make_events(2), batch_id='batch-1',
            )

        bad_hash = fresh()
        bad_hash['events'][0]['data']['injected'] = True
        with pytest.raises(WorkspaceValidationError) as exc:
            ingest_audit_batch(workspace, bad_hash)
        assert exc.value.code == 'audit_event_hash_mismatch'

        bad_chain = fresh()
        bad_chain['events'][1]['prev_hash'] = GENESIS_HASH
        with pytest.raises(WorkspaceConflict) as exc:
            ingest_audit_batch(workspace, bad_chain)
        assert exc.value.code == 'audit_chain_mismatch'

        bad_sig = fresh()
        bad_sig['signature'] = base64.b64encode(b'0' * 64).decode('ascii')
        with pytest.raises(WorkspaceValidationError) as exc:
            ingest_audit_batch(workspace, bad_sig)
        assert exc.value.code == 'invalid_audit_signature'

        wrong_key = fresh()
        wrong_key['key_id'] = 'another-key'
        with pytest.raises(WorkspaceValidationError) as exc:
            ingest_audit_batch(workspace, wrong_key)
        assert exc.value.code == 'supervisor_key_mismatch'

        # A batch signed for another workspace does not verify here.
        other_sig = signed_batch(
            private_key, key_id, 'ws_some_other_workspace', GENESIS_HASH,
            make_events(2), batch_id='batch-1',
        )
        with pytest.raises(WorkspaceValidationError) as exc:
            ingest_audit_batch(workspace, other_sig)
        assert exc.value.code == 'invalid_audit_signature'

    def test_clock_skew_is_recorded_outside_tolerance(self, signed_workspace, db_session):
        workspace = signed_workspace['workspace']
        now = utc_now()
        events = make_events(2)
        events[0]['occurred_at'] = isoformat_z(now + timedelta(minutes=30))
        events[1]['occurred_at'] = isoformat_z(now - timedelta(minutes=30))
        payload = signed_batch(
            signed_workspace['private_key'], signed_workspace['key_id'],
            workspace.public_id, GENESIS_HASH, events,
        )
        result = ingest_audit_batch(workspace, payload)
        db_session.commit()
        skews = [event['clock_skew_seconds'] for event in result['events']]
        assert all(skew is not None for skew in skews)
        assert abs(skews[0]) > CLOCK_SKEW_WARNING_SECONDS
        assert abs(skews[1]) > CLOCK_SKEW_WARNING_SECONDS
        assert skews[0] > 0 and skews[1] < 0

    def test_batch_validation_errors(self, signed_workspace):
        workspace = signed_workspace['workspace']
        key_id = signed_workspace['key_id']
        private_key = signed_workspace['private_key']
        valid = signed_batch(
            private_key, key_id, workspace.public_id, GENESIS_HASH,
            make_events(1), batch_id='batch-1',
        )
        for bad_payload in [[], 'x', None]:
            with pytest.raises(WorkspaceValidationError):
                ingest_audit_batch(workspace, bad_payload)
        with pytest.raises(WorkspaceValidationError):
            ingest_audit_batch(workspace, {**valid, 'extra': 1})
        with pytest.raises(WorkspaceValidationError):
            ingest_audit_batch(workspace, {**valid, 'events': []})
        too_many = {**valid, 'events': valid['events'] * (MAX_EVENTS_PER_BATCH + 1)}
        with pytest.raises(WorkspaceValidationError):
            ingest_audit_batch(workspace, too_many)
        for field in ['batch_id', 'key_id', 'signature']:
            with pytest.raises(WorkspaceValidationError):
                ingest_audit_batch(workspace, {**valid, field: ''})
        event_with_extra = signed_batch(
            private_key, key_id, workspace.public_id, GENESIS_HASH,
            make_events(1), batch_id='batch-2',
        )
        event_with_extra['events'][0]['unexpected'] = True
        with pytest.raises(WorkspaceValidationError):
            ingest_audit_batch(workspace, event_with_extra)
        bad_time = signed_batch(
            private_key, key_id, workspace.public_id, GENESIS_HASH,
            make_events(1), batch_id='batch-3',
        )
        bad_time['events'][0]['occurred_at'] = '2026-01-01T00:00:00'
        with pytest.raises(WorkspaceValidationError):
            ingest_audit_batch(workspace, bad_time)


class TestDeterministicSummary:
    def test_empty_activity_summary_modes(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        # Remove initial platform events to test the empty period wording.
        WorkspaceAuditEvent.query.filter_by(workspace_id=workspace.id).delete()
        db_session.commit()
        automatic = summarize_workspace(workspace, presentation_mode='automatic')
        assert automatic['mode'] == 'automatic'
        assert automatic['total_events'] == 0
        assert automatic['lines'] == []
        assert automatic['summary'] == 'No activity has been recorded in this period.'
        guided = summarize_workspace(workspace, presentation_mode='guided')
        assert guided['mode'] == 'guided'
        assert 'not that the workspace has been proven safe' in guided['summary']
        technical = summarize_workspace(workspace, presentation_mode='technical')
        assert technical['mode'] == 'technical'
        assert technical['facts']['total_events'] == 0
        assert technical['facts']['evidence_chain']['last_sequence'] == 0

    def test_summary_uses_policy_mode_and_fixed_wording(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'], policy={'presentation_mode': 'technical'})
        workspace = service.get_workspace(created['workspace']['public_id'])
        result = summarize_workspace(workspace)
        assert result['mode'] == 'technical'
        assert result['guarantees'][0].startswith('AI is not used')
        assert len(result['guarantees']) == 3
        assert any('append-only' in item for item in result['guarantees'])
        assert result['lines']
        for line in result['lines']:
            assert line['evidence']
            assert all(event_id.startswith('gw_') for event_id in line['evidence'])
        # Every cited id exists in the audit trail.
        stored_ids = {event['event_id'] for event in list_audit_events(workspace)}
        cited = {event_id for line in result['lines'] for event_id in line['evidence']}
        assert cited <= stored_ids
        assert set(result['all_evidence_ids']) == stored_ids

    def test_summary_categories_and_mode_differences(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        now = utc_now()
        rows = [
            ('package', 'gate', 'blocked', 'malicious_package'),
            ('package', 'gate', 'allowed_with_warning', 'known_vulnerabilities'),
            ('package', 'gate', 'unscanned', 'unscanned'),
            ('review', 'guardian', 'blocked', 'static_check'),
            ('review', 'guardian', 'allowed', 'static_check_clear'),
            ('network_grant', 'guardian', 'active', 'public_hostname_grant'),
            ('safety_concern', 'guardian', 'needs_parent_review', 'content_check'),
            ('learning_exercise', 'guardian', 'redirected', 'localhost_practice_exercise'),
        ]
        for index, (event_type, actor, outcome, rule_id) in enumerate(rows):
            append_platform_event(
                workspace,
                event_type=event_type,
                action=f'test.{index}',
                actor=actor,
                outcome=outcome,
                rule_id=rule_id,
                occurred_at=now - timedelta(minutes=len(rows) - index),
            )
        db_session.commit()
        automatic = summarize_workspace(workspace, presentation_mode='automatic')
        kinds = {line['kind'] for line in automatic['lines']}
        assert {
            'packages_blocked', 'packages_warnings', 'reviews_waiting', 'reviews_allowed',
            'network_grants', 'safety_concerns', 'learning_exercises', 'lifecycle',
        } <= kinds
        assert 'Security Lab' in next(line['text'] for line in automatic['lines'] if line['kind'] == 'learning_exercises')
        assert 'waiting or were paused' in next(line['text'] for line in automatic['lines'] if line['kind'] == 'reviews_waiting')
        guided = summarize_workspace(workspace, presentation_mode='guided')
        assert 'not a guarantee' in next(line['text'] for line in guided['lines'] if line['kind'] == 'reviews_allowed')
        assert 'not an override' in next(line['text'] for line in guided['lines'] if line['kind'] == 'safety_concerns')
        technical = summarize_workspace(workspace, presentation_mode='technical')
        blocked_line = next(line for line in technical['lines'] if line['kind'] == 'packages_blocked')
        assert 'verdict=blocked' in blocked_line['text']
        assert 'reason codes' in blocked_line['text']
        assert technical['facts']['outcomes']['blocked'] >= 2
        assert technical['facts']['event_types']['package'] >= 2
        assert technical['facts']['evidence_chain']['platform_events'] == len(rows) + 2
        # Summary is deterministic for the same mode and data.
        again = summarize_workspace(workspace, presentation_mode='technical')
        assert again == technical

    def test_summary_day_window_filters_events(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        workspace = service.get_workspace(created['workspace']['public_id'])
        append_platform_event(
            workspace,
            event_type='package',
            action='old.event',
            outcome='blocked',
            occurred_at=utc_now() - timedelta(days=10),
        )
        append_platform_event(
            workspace,
            event_type='package',
            action='recent.event',
            outcome='blocked',
            occurred_at=utc_now() - timedelta(hours=1),
        )
        db_session.commit()
        recent = summarize_workspace(workspace, presentation_mode='automatic', days=1)
        longer = summarize_workspace(workspace, presentation_mode='automatic', days=30)
        assert recent['total_events'] < longer['total_events']
        assert recent['period_days'] == 1
        assert longer['period_days'] == 30
        # days is clamped to a sane range.
        assert summarize_workspace(workspace, days=0)['period_days'] == 1
        assert summarize_workspace(workspace, days=9999)['period_days'] == 365

    def test_invalid_mode_falls_back_to_automatic(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'], policy={'presentation_mode': 'guided'})
        workspace = service.get_workspace(created['workspace']['public_id'])
        assert summarize_workspace(workspace, presentation_mode='unknown')['mode'] == 'automatic'
        assert summarize_workspace(workspace)['mode'] == 'guided'
