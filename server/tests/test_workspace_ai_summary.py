from src.workspaces.ai_summary import generate_grounded_summary
from src.workspaces.audit import append_platform_event, ingest_audit_batch
from src.workspaces.packages import evaluate_package_report
from workspace_test_utils import create_workspace, generate_signing_key, make_family, signed_batch


def _workspace_with_facts(db_session):
    family = make_family(db_session)
    created = create_workspace(db_session, family['child'])
    from src.workspaces import service
    row = service.get_workspace(created['workspace']['public_id'])
    evaluate_package_report(row, {
        'request_id': 'ai-pkg-1', 'ecosystem': 'pypi', 'name': 'evil', 'version': '1.0',
        'source': 'pypi.org', 'source_verified': True, 'artifact_digest': 'sha256:' + 'a' * 64,
        'scan_status': 'completed', 'signature_verified': True,
        'malicious_findings': [{'id': 'MAL-1', 'summary': 'Known malicious package'}],
        'vulnerabilities': [],
    })
    append_platform_event(row, event_type='policy', action='policy.update', outcome='recorded', data={'secret': 'do-not-leak'})
    db_session.commit()
    return row


class GoodProvider:
    name = 'local-test-provider'

    def __init__(self, evidence):
        self.evidence = evidence
        self.payloads = []

    def generate(self, facts):
        self.payloads.append(facts)
        return {'claims': [{
            'text': f"{facts['total_events']} events were recorded and 1 package download was blocked.",
            'evidence': self.evidence[:1],
        }]}


def test_no_provider_keeps_deterministic_summary_and_bounded_facts(db_session):
    workspace = _workspace_with_facts(db_session)
    result = generate_grounded_summary(workspace, presentation_mode='automatic')
    assert result['ai']['used'] is False
    assert result['ai']['fallback_reason'] == 'no_provider_configured'
    assert result['summary'] == '4 activity event(s) were recorded in the last 90 day(s).'
    assert result['lines'] and result['guarantees']
    facts = result['ai']['facts']
    assert set(facts) == {
        'schema', 'mode', 'period_days', 'total_events', 'counts_by_outcome',
        'counts_by_type', 'statements',
    }
    assert 'do-not-leak' not in str(facts)
    assert result['all_evidence_ids']


def test_grounded_provider_narrative_keeps_safety_lines_and_citations(db_session):
    workspace = _workspace_with_facts(db_session)
    deterministic = generate_grounded_summary(workspace, presentation_mode='guided')
    ids = deterministic['all_evidence_ids']
    provider = GoodProvider(ids)
    result = generate_grounded_summary(workspace, presentation_mode='guided', provider=provider)
    assert result['ai']['used'] is True
    assert result['ai']['provider'] == 'local-test-provider'
    assert result['summary'].startswith('4 events were recorded')
    assert result['ai']['claims'][0]['evidence'] == [ids[0]]
    assert result['lines'] == deterministic['lines']
    assert result['guarantees'] == deterministic['guarantees']
    assert result['facts_digest'] == deterministic['facts_digest']
    assert len(provider.payloads) == 1
    assert 'data' not in provider.payloads[0]
    # Same inputs regenerate the same facts/claims from the recorded event range.
    again = generate_grounded_summary(workspace, presentation_mode='guided', provider=GoodProvider(ids))
    assert again['summary'] == result['summary']
    assert again['facts_digest'] == result['facts_digest']


def _bad_provider(evidence, text='A claim.', key='claims'):
    return lambda facts: {key: [{'text': text, 'evidence': evidence}]}


def test_invalid_provider_outputs_fall_back_to_deterministic(db_session):
    workspace = _workspace_with_facts(db_session)
    deterministic = generate_grounded_summary(workspace, presentation_mode='automatic')
    ids = deterministic['all_evidence_ids']
    cases = [
        (_bad_provider(['not-an-event']), 'unknown_evidence'),
        (lambda facts: {'claims': []}, 'missing_claims'),
        (lambda facts: {'narrative': 'x', 'claims': [{'text': 'x', 'evidence': ids}]}, 'invalid_output_shape'),
        (_bad_provider(ids, 'The workspace is safe.'), 'unsupported_safety_claim'),
        (_bad_provider(ids, 'It is guaranteed to work.'), 'unsupported_safety_claim'),
        (_bad_provider(ids, '99 packages were blocked.'), 'unsupported_number'),
        (_bad_provider([], 'A claim.'), 'missing_claim_evidence'),
        (lambda facts: 1 / 0, 'provider_error'),
        (lambda facts: (_ for _ in ()).throw(RuntimeError('boom')), 'provider_error'),
    ]
    for provider, reason in cases:
        result = generate_grounded_summary(workspace, presentation_mode='automatic', provider=provider)
        assert result['ai']['used'] is False
        assert result['ai']['fallback_reason'] == reason
        assert result['summary'] == deterministic['summary']
        assert result['lines'] == deterministic['lines']
        assert result['guarantees'] == deterministic['guarantees']


def test_summary_api_optional_narrative_provider(app, client, db_session):
    from workspace_test_utils import login_parent

    family = make_family(db_session)
    created = create_workspace(db_session, family['child'])
    public_id = created['workspace']['public_id']
    login_parent(client, family['parent'])
    default = client.get(f'/api/workspaces/{public_id}/summary?mode=automatic')
    assert default.status_code == 200
    assert 'ai' not in default.get_json()['summary']

    no_provider = client.get(f'/api/workspaces/{public_id}/summary?mode=automatic&narrative=1').get_json()['summary']
    assert no_provider['ai']['used'] is False
    assert no_provider['summary'] == default.get_json()['summary']['summary']

    ids = no_provider['all_evidence_ids']
    app.extensions['guardian_workspace_summary_provider'] = GoodProvider(ids)
    try:
        response = client.get(f'/api/workspaces/{public_id}/summary?mode=automatic&narrative=1')
        assert response.status_code == 200
        summary = response.get_json()['summary']
        assert summary['ai']['used'] is True
        assert summary['ai']['claims'][0]['evidence'] == [ids[0]]
    finally:
        app.extensions.pop('guardian_workspace_summary_provider', None)
