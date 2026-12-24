"""Package gate policy, inventory and rescanning tests."""

from __future__ import annotations

import pytest

from src.models import db
from src.models.workspace import WorkspacePackageDecision, WorkspacePackageInventory
from src.workspaces import service
from src.workspaces.audit import list_audit_events
from src.workspaces.errors import WorkspaceValidationError
from src.workspaces.packages import (
    ECOSYSTEMS,
    evaluate_package_report,
    list_inventory,
    list_package_decisions,
)

from workspace_test_utils import create_workspace, make_family


def report(request_id='req-1', **overrides):
    payload = {
        'request_id': request_id,
        'ecosystem': 'npm',
        'name': 'left-pad',
        'version': '1.3.0',
        'source': 'registry.npmjs.org',
        'source_verified': True,
        'artifact_digest': 'sha256:' + 'a' * 64,
        'scan_status': 'completed',
        'cached': False,
        'signature_verified': True,
        'malicious_findings': [],
        'vulnerabilities': [],
        'is_rescan': False,
        'scan_engine': 'gate-scanner-1',
    }
    payload.update(overrides)
    return payload


@pytest.fixture
def workspace(db_session):
    family = make_family(db_session)
    created = create_workspace(db_session, family['child'])
    return service.get_workspace(created['workspace']['public_id'])


class TestVerdicts:
    def test_clean_package_allowed_without_guarantee_wording(self, workspace, db_session):
        result = evaluate_package_report(workspace, report())
        db_session.commit()
        decision = result['decision']
        assert result['duplicate'] is False
        assert decision['verdict'] == 'allowed'
        assert decision['reason_code'] == 'no_known_issues'
        assert 'not a guarantee' in decision['explanation'].lower()
        assert 'safe' not in decision['explanation'].lower()
        assert decision['remediation'] is None
        assert decision['policy_version'] == 1
        assert result['inventory']['status'] == 'checked'
        assert result['inventory']['version'] == '1.3.0'
        # Inventory was updated in place and recorded in audit.
        assert WorkspacePackageInventory.query.filter_by(workspace_id=workspace.id).count() == 1
        events = list_audit_events(workspace, event_type='package')
        assert len(events) == 1
        assert events[0]['origin'] == 'gate'
        assert events[0]['outcome'] == 'allowed'
        assert events[0]['rule_id'] == 'no_known_issues'
        assert events[0]['data']['name'] == 'left-pad'
        assert events[0]['data']['verdict'] == 'allowed'

    @pytest.mark.parametrize('ecosystem', ECOSYSTEMS)
    def test_supported_ecosystems(self, workspace, ecosystem):
        result = evaluate_package_report(workspace, report(ecosystem=ecosystem, name=f'pkg-{ecosystem}'))
        assert result['decision']['verdict'] == 'allowed'

    def test_malicious_package_hard_blocked_even_if_policy_allows_unscanned(self, workspace, db_session):
        service.apply_workspace_policy(workspace, {'packages': {'allow_unscanned': True}})
        service.apply_workspace_policy(workspace, {'presentation_mode': 'technical'})
        result = evaluate_package_report(workspace, report(
            malicious_findings=[{'id': 'MAL-1', 'summary': 'Known credential stealer'}],
        ))
        db_session.commit()
        decision = result['decision']
        assert decision['verdict'] == 'blocked'
        assert decision['reason_code'] == 'malicious_package'
        assert 'cannot override' in decision['explanation'] or 'not a policy choice' in decision['explanation']
        assert 'MAL-1' in decision['explanation']
        assert decision['findings']['malicious'][0]['id'] == 'MAL-1'
        assert result['inventory'] is None
        assert WorkspacePackageInventory.query.filter_by(workspace_id=workspace.id).count() == 0
        assert list_audit_events(workspace, event_type='package')[0]['outcome'] == 'blocked'

    def test_malicious_marks_existing_inventory_malicious_and_does_not_remove(self, workspace, db_session):
        allowed = evaluate_package_report(workspace, report())
        db_session.commit()
        assert allowed['inventory']['status'] == 'checked'
        rescan = evaluate_package_report(workspace, report(
            request_id='req-rescan-malicious',
            is_rescan=True,
            malicious_findings=[{'id': 'MAL-9', 'summary': 'Newly identified malware'}],
        ))
        db_session.commit()
        assert rescan['decision']['verdict'] == 'blocked'
        assert rescan['inventory']['status'] == 'malicious'
        assert rescan['inventory']['version'] == '1.3.0'
        inventory = list_inventory(workspace)
        assert len(inventory) == 1
        assert inventory[0]['status'] == 'malicious'
        events = list_audit_events(workspace, event_type='package')
        assert events[-1]['action'] == 'package.rescan'
        assert events[-1]['outcome'] == 'blocked'

    def test_unscanned_allowed_labels_and_inventory(self, workspace, db_session):
        result = evaluate_package_report(workspace, report(scan_status='not_scanned'))
        db_session.commit()
        assert result['decision']['verdict'] == 'unscanned'
        assert result['decision']['reason_code'] == 'unscanned_allowed'
        assert 'marked unscanned' in result['decision']['explanation']
        assert 'cannot' not in result['decision']['explanation'] or 'only inside' in result['decision']['explanation']
        assert result['inventory']['status'] == 'unscanned'

    def test_unscanned_blocked_by_policy(self, workspace, db_session):
        service.apply_workspace_policy(workspace, {'packages': {'allow_unscanned': False}})
        result = evaluate_package_report(workspace, report(scan_status='not_scanned'))
        db_session.commit()
        assert result['decision']['verdict'] == 'blocked'
        assert result['decision']['reason_code'] == 'unscanned_blocked'
        assert result['inventory'] is None
        assert list_inventory(workspace) == []

    def test_unverified_source_is_labelled_unscanned_or_blocked(self, workspace, db_session):
        allowed = evaluate_package_report(workspace, report(request_id='src-1', source_verified=False))
        db_session.commit()
        assert allowed['decision']['verdict'] == 'unscanned'
        assert allowed['decision']['reason_code'] == 'unverified_source'
        assert allowed['inventory']['status'] == 'unscanned'

        service.apply_workspace_policy(workspace, {'packages': {'allow_unscanned': False}})
        blocked = evaluate_package_report(workspace, report(
            request_id='src-2', name='other', source_verified=False,
        ))
        db_session.commit()
        assert blocked['decision']['verdict'] == 'blocked'
        assert blocked['decision']['reason_code'] == 'unverified_source_blocked'

    def test_missing_digest_is_held(self, workspace, db_session):
        result = evaluate_package_report(workspace, report(artifact_digest=None))
        db_session.commit()
        assert result['decision']['verdict'] == 'held'
        assert result['decision']['reason_code'] == 'missing_artifact_digest'
        assert result['inventory'] is None
        assert list_inventory(workspace) == []

    def test_unverified_signature_is_held(self, workspace, db_session):
        result = evaluate_package_report(workspace, report(signature_verified=False))
        db_session.commit()
        assert result['decision']['verdict'] == 'held'
        assert result['decision']['reason_code'] == 'signature_not_verified'
        assert result['inventory'] is None
        # Even malicious findings are evaluated before signature failure, but no install.
        assert list_inventory(workspace) == []

    @pytest.mark.parametrize('scan_status,reason', [
        ('failed', 'scan_failed'),
        ('pending', 'scan_pending'),
    ])
    def test_incomplete_scan_holds_new_artifacts(self, workspace, db_session, scan_status, reason):
        result = evaluate_package_report(workspace, report(scan_status=scan_status))
        db_session.commit()
        assert result['decision']['verdict'] == 'held'
        assert result['decision']['reason_code'] == reason
        assert 'Nothing was installed or substituted' in result['decision']['explanation']
        assert result['inventory'] is None
        assert list_inventory(workspace) == []

    def test_counterfeit_malware_still_blocked_during_scan_failure(self, workspace, db_session):
        result = evaluate_package_report(workspace, report(
            scan_status='failed',
            malicious_findings=[{'summary': 'Known malware'}],
        ))
        db_session.commit()
        assert result['decision']['verdict'] == 'blocked'
        assert result['decision']['reason_code'] == 'malicious_package'

    def test_vulnerabilities_allowed_with_warning_and_fixed_version_suggestion(self, workspace, db_session):
        result = evaluate_package_report(workspace, report(
            name='example-lib', version='1.0.0',
            vulnerabilities=[
                {'id': 'CVE-2026-0001', 'severity': 'high', 'summary': 'Remote code execution', 'fixed_versions': ['1.0.2', '1.0.1', '1.0.0']},
                {'id': 'CVE-2026-0002', 'severity': 'low', 'summary': 'Info leak', 'fixed_versions': ['1.0.3']},
            ],
        ))
        db_session.commit()
        decision = result['decision']
        assert decision['verdict'] == 'allowed_with_warning'
        assert decision['reason_code'] == 'known_vulnerabilities'
        assert 'CVE-2026-0001 (high)' in decision['explanation']
        assert 'not changed silently' in decision['explanation'].lower()
        remediation = decision['remediation']
        assert remediation['action'] == 'upgrade_available'
        assert remediation['automatic_substitution'] is False
        assert remediation['current_version'] == '1.0.0'
        assert remediation['suggested_versions'] == ['1.0.1', '1.0.2', '1.0.3']
        assert len(remediation['items']) == 2
        assert 'did not change' in remediation['message'] or 'not changed automatically' in remediation['message']
        # Requested version stays exactly what was asked for; no substitution.
        assert decision['version'] == '1.0.0'
        assert result['inventory']['version'] == '1.0.0'
        assert result['inventory']['status'] == 'vulnerable'
        assert 'safe' not in decision['explanation'].lower()

    def test_vulnerability_without_fixed_version(self, workspace, db_session):
        result = evaluate_package_report(workspace, report(
            name='no-fix-pkg',
            vulnerabilities=[{'id': 'CVE-2026-9999', 'summary': 'No patch yet'}],
        ))
        db_session.commit()
        decision = result['decision']
        assert decision['verdict'] == 'allowed_with_warning'
        remediation = decision['remediation']
        assert remediation['action'] == 'no_fix_reported'
        assert remediation['suggested_versions'] == []
        assert remediation['automatic_substitution'] is False
        assert 'No fixed version' in remediation['message']
        # A vulnerability fixed only in the currently installed version is not suggested.
        same = evaluate_package_report(workspace, report(
            request_id='req-same', name='same-ver', version='2.0.0',
            vulnerabilities=[{'id': 'CVE-1', 'summary': 'x', 'fixed_versions': ['2.0.0']}],
        ))
        assert same['decision']['remediation']['suggested_versions'] == []
        assert same['decision']['remediation']['action'] == 'no_fix_reported'


class TestCachedAndRescan:
    def test_cached_prior_allowed_artifact_usable_when_scan_fails(self, workspace, db_session):
        first = evaluate_package_report(workspace, report())
        db_session.commit()
        assert first['decision']['verdict'] == 'allowed'
        cached = evaluate_package_report(workspace, report(
            request_id='req-cached-1', cached=True, scan_status='failed', is_rescan=True,
        ))
        db_session.commit()
        assert cached['decision']['verdict'] == 'allowed'
        assert cached['decision']['reason_code'] == 'cached_prior_scan'
        assert cached['decision']['findings']['cached_prior_decision_id'] == first['decision']['id']
        assert 'Cached checked artifacts remain usable' in cached['decision']['explanation']
        assert cached['inventory']['status'] == 'checked'
        assert cached['inventory']['last_decision_id'] == cached['decision']['id']

    def test_cached_prior_vulnerable_keeps_warning_and_remediation(self, workspace, db_session):
        first = evaluate_package_report(workspace, report(
            vulnerabilities=[{'id': 'CVE-9', 'summary': 'bad', 'fixed_versions': ['2.0.0']}],
        ))
        db_session.commit()
        cached = evaluate_package_report(workspace, report(
            request_id='req-cached-2', cached=True, scan_status='pending',
        ))
        db_session.commit()
        assert cached['decision']['verdict'] == 'allowed_with_warning'
        assert cached['decision']['reason_code'] == 'cached_prior_scan'
        assert 'warnings still apply' in cached['decision']['explanation']
        assert cached['decision']['remediation']['suggested_versions'] == ['2.0.0']
        assert cached['inventory']['status'] == 'vulnerable'

    def test_cached_prior_unscanned_remains_labelled(self, workspace, db_session):
        evaluate_package_report(workspace, report(scan_status='not_scanned'))
        db_session.commit()
        cached = evaluate_package_report(workspace, report(
            request_id='req-cached-3', cached=True, scan_status='failed',
        ))
        db_session.commit()
        assert cached['decision']['verdict'] == 'unscanned'
        assert cached['decision']['reason_code'] == 'cached_prior_scan'
        assert 'remains labelled unscanned' in cached['decision']['explanation']
        assert cached['inventory']['status'] == 'unscanned'

    def test_cache_miss_cases_hold_or_redecide(self, workspace, db_session):
        evaluate_package_report(workspace, report())
        db_session.commit()
        # Wrong digest cannot reuse cached artifact.
        wrong_digest = evaluate_package_report(workspace, report(
            request_id='cache-digest', cached=True, scan_status='failed',
            artifact_digest='sha256:' + 'b' * 64,
        ))
        assert wrong_digest['decision']['verdict'] == 'held'
        assert wrong_digest['decision']['reason_code'] == 'scan_failed'
        # Wrong version cannot reuse.
        wrong_version = evaluate_package_report(workspace, report(
            request_id='cache-version', cached=True, scan_status='failed', version='2.0.0',
        ))
        assert wrong_version['decision']['verdict'] == 'held'
        # cached flag missing (False) cannot reuse.
        uncached = evaluate_package_report(workspace, report(
            request_id='cache-flag', cached=False, scan_status='failed',
        ))
        assert uncached['decision']['verdict'] == 'held'
        # Unknown package cannot reuse.
        unknown = evaluate_package_report(workspace, report(
            request_id='cache-unknown', cached=True, scan_status='failed', name='other-lib',
        ))
        assert unknown['decision']['verdict'] == 'held'
        # Cached unscanned download with policy now blocking unscanned does not become allowed or reuse.
        evaluate_package_report(workspace, report(request_id='unscanned-first', name='u-pkg', scan_status='not_scanned'))
        db_session.commit()
        service.apply_workspace_policy(workspace, {'packages': {'allow_unscanned': False}})
        # Note: prior inventory is unscanned; cache hit inherits unscanned even after policy change.
        cached_unscanned = evaluate_package_report(workspace, report(
            request_id='unscanned-cached', name='u-pkg', cached=True, scan_status='failed',
        ))
        db_session.commit()
        assert cached_unscanned['decision']['verdict'] == 'unscanned'
        assert cached_unscanned['decision']['reason_code'] == 'cached_prior_scan'

    def test_rescan_advisory_updates_inventory_without_removal(self, workspace, db_session):
        first = evaluate_package_report(workspace, report(name='rescan-pkg'))
        db_session.commit()
        assert first['inventory']['status'] == 'checked'
        advisory = evaluate_package_report(workspace, report(
            request_id='rescan-1', name='rescan-pkg', is_rescan=True,
            vulnerabilities=[{'id': 'GHSA-1', 'severity': 'moderate', 'summary': 'Issue found', 'fixed_versions': ['1.3.1']}],
        ))
        db_session.commit()
        assert advisory['decision']['verdict'] == 'allowed_with_warning'
        assert advisory['decision']['findings']['is_rescan'] is True
        assert advisory['decision']['remediation']['suggested_versions'] == ['1.3.1']
        assert advisory['inventory']['status'] == 'vulnerable'
        assert advisory['inventory']['version'] == '1.3.0'
        assert len(list_inventory(workspace)) == 1
        actions = [event['action'] for event in list_audit_events(workspace, event_type='package')]
        assert actions == ['package.download', 'package.rescan']

    def test_idempotent_request_id(self, workspace, db_session):
        first = evaluate_package_report(workspace, report(request_id='same'))
        second = evaluate_package_report(workspace, report(
            request_id='same', name='different', version='9.9.9',
            malicious_findings=[{'summary': 'changed payload'}],
        ))
        db_session.commit()
        assert first['duplicate'] is False
        assert second['duplicate'] is True
        assert second['decision']['id'] == first['decision']['id']
        assert second['decision']['name'] == 'left-pad'
        assert WorkspacePackageDecision.query.filter_by(workspace_id=workspace.id).count() == 1
        assert len(list_audit_events(workspace, event_type='package')) == 1

    def test_inventory_isolated_per_workspace_and_package(self, db_session):
        family = make_family(db_session)
        created = create_workspace(db_session, family['child'])
        ws_a = service.get_workspace(created['workspace']['public_id'])
        created_b = create_workspace(db_session, family['child'], name='Second workspace')
        ws_b = service.get_workspace(created_b['workspace']['public_id'])
        evaluate_package_report(ws_a, report(request_id='a-1', name='shared'))
        evaluate_package_report(ws_b, report(request_id='b-1', name='shared'))
        evaluate_package_report(ws_a, report(request_id='a-2', name='other'))
        db_session.commit()
        assert [item['name'] for item in list_inventory(ws_a)] == ['other', 'shared']
        assert [item['name'] for item in list_inventory(ws_b)] == ['shared']
        assert len(list_package_decisions(ws_a)) == 2
        assert len(list_package_decisions(ws_b)) == 1
        # A cache hit in ws_b cannot borrow ws_a's clean decision for the same artifact.
        cached = evaluate_package_report(ws_b, report(
            request_id='b-cache', name='shared', cached=True, scan_status='failed',
        ))
        db_session.commit()
        # ws_b has its own prior clean artifact, so it inherits its own decision.
        assert cached['decision']['verdict'] == 'allowed'
        assert cached['decision']['findings']['cached_prior_decision_id'] != list_package_decisions(ws_a)[0]['id']

    def test_policy_version_is_recorded_on_decisions(self, workspace, db_session):
        service.apply_workspace_policy(workspace, {'packages': {'allow_unscanned': False}})
        result = evaluate_package_report(workspace, report(scan_status='not_scanned'))
        db_session.commit()
        assert result['decision']['policy_version'] == 2
        assert result['decision']['verdict'] == 'blocked'


class TestPackageReportValidation:
    @pytest.mark.parametrize('overrides', [
        {'ecosystem': 'rubygems'},
        {'scan_status': 'unknown'},
        {'name': ''},
        {'version': ''},
        {'request_id': None},
        {'source_verified': 'yes'},
        {'cached': 1},
        {'signature_verified': 'no'},
        {'is_rescan': 'yes'},
        {'malicious_findings': 'bad'},
        {'malicious_findings': [{'summary': 'ok', 'extra': 1}]},
        {'malicious_findings': [{'summary': ''}]},
        {'vulnerabilities': [{'summary': 'x', 'fixed_versions': '1.0.0'}]},
        {'vulnerabilities': [{'summary': 'x', 'fixed_versions': [1]}]},
        {'vulnerabilities': [{'summary': 'x', 'severity': 1}]},
        {'unknown_field': True},
    ])
    def test_invalid_reports_rejected(self, workspace, overrides):
        with pytest.raises(WorkspaceValidationError) as exc:
            evaluate_package_report(workspace, report(**overrides))
        assert exc.value.code == 'invalid_package_report'

    def test_non_object_and_empty(self, workspace):
        for payload in [None, [], 'x']:
            with pytest.raises(WorkspaceValidationError):
                evaluate_package_report(workspace, payload)
        assert WorkspacePackageDecision.query.count() == 0

    def test_oversized_lists_and_text_rejected(self, workspace):
        with pytest.raises(WorkspaceValidationError):
            evaluate_package_report(workspace, report(vulnerabilities=[{'summary': 'x'}] * 101))
        with pytest.raises(WorkspaceValidationError):
            evaluate_package_report(workspace, report(name='x' * 161))
        with pytest.raises(WorkspaceValidationError):
            evaluate_package_report(workspace, report(request_id='r' * 81))

    def test_string_findings_are_normalized(self, workspace, db_session):
        result = evaluate_package_report(workspace, report(
            malicious_findings=['Known trojan'],
            vulnerabilities=[{'summary': 'Too many findings', 'fixed_versions': []}],
        ))
        db_session.commit()
        decision = result['decision']
        assert decision['verdict'] == 'blocked'
        assert decision['findings']['malicious'][0] == {'id': 'finding-1', 'summary': 'Known trojan'}
        assert decision['explanation']
