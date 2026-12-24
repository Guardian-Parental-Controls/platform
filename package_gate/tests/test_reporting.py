import io
import json
import urllib.error

import pytest

from guardian_package_gate.reporting import (
    ReportingError, SupervisorPackageReporter, decision_to_report, sync_decisions,
)
from guardian_package_gate.storage import Storage


class FakeResp:
    def __init__(self, payload, status=201):
        self.status = status
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def open(self, request, timeout):
        self.calls.append(request)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_decision_to_report_maps_all_key_fields():
    decision = {
        'id': 7, 'ecosystem': 'pypi', 'name': 'requests', 'version': '2.0.0',
        'source': 'https://pypi.org/simple/requests/', 'source_verified': True,
        'artifact_digest': 'a' * 64, 'scan_status': 'completed', 'cached': False,
        'is_rescan': True,
        'findings': {
            'scan_engine': 'fixture-scanner',
            'malicious': [{'id': 'MAL-1', 'summary': 'Bad package'}],
            'vulnerabilities': [{'id': 'CVE-1', 'summary': 'Bad issue', 'severity': 'high', 'fixed_versions': ['2.0.1']}],
        },
    }
    report = decision_to_report(decision)
    assert report['request_id'] == 'gate-decision-7'
    assert report['ecosystem'] == 'pypi'
    assert report['artifact_digest'] == 'sha256:' + 'a' * 64
    assert report['source_verified'] is True and report['signature_verified'] is True
    assert report['malicious_findings'] == [{'id': 'MAL-1', 'summary': 'Bad package'}]
    assert report['vulnerabilities'][0]['fixed_versions'] == ['2.0.1']
    assert report['is_rescan'] is True and report['scan_engine'] == 'fixture-scanner'


def test_reporter_http_contract_and_errors():
    opener = FakeOpener(FakeResp({'success': True, 'decision': {'verdict': 'allowed'}}))
    reporter = SupervisorPackageReporter('http://127.0.0.1:5000', 'ws_abcdefgh', 'gws_sup_secret', opener=opener)
    result = reporter.submit({'request_id': 'gate-decision-1', 'ecosystem': 'pypi'})
    assert result['success'] is True
    request = opener.calls[0]
    assert request.full_url == 'http://127.0.0.1:5000/api/workspaces/supervisor/ws_abcdefgh/package-reports'
    assert request.get_header('Authorization') == 'Bearer gws_sup_secret'
    assert request.get_header('Content-type') == 'application/json'

    body = io.BytesIO(json.dumps({'success': False, 'message': 'bad', 'code': 'invalid_request'}).encode())
    err = urllib.error.HTTPError('http://x', 400, 'Bad', {}, body)
    with pytest.raises(ReportingError):
        SupervisorPackageReporter('http://127.0.0.1:5000', 'ws_abcdefgh', 'gws_sup_secret', opener=FakeOpener(err)).submit({})
    with pytest.raises(ReportingError):
        SupervisorPackageReporter('http://guardian.example', 'ws_abcdefgh', 'gws_sup_secret')
    with pytest.raises(ReportingError):
        SupervisorPackageReporter('http://127.0.0.1:5000', 'ws_abcdefgh', 'gws_sup_secret', opener=FakeOpener(urllib.error.URLError('down'))).submit({})


def test_sync_decisions_is_incremental_and_stops_on_failure(tmp_path):
    storage = Storage(tmp_path / 'gate.sqlite3')
    for i in (1, 2):
        storage.record_decision({
            'workspace_id': 'default', 'request_id': f'r{i}', 'ecosystem': 'pypi',
            'name': f'pkg{i}', 'version': '1.0', 'source': 'pypi', 'source_verified': True,
            'artifact_digest': 'b' * 64, 'filename': 'x.whl', 'upstream_identity': 'pypi',
            'scan_status': 'completed', 'cached': False, 'verdict': 'allowed',
            'reason_code': 'no_known_issues', 'explanation': 'ok',
            'findings': {}, 'remediation': None, 'policy_version': 1,
            'advisory_version': 'v1', 'is_rescan': False,
        })
    calls = []

    class Reporter:
        def submit(self, report):
            calls.append(report['request_id'])
            return {'success': True}

    first = sync_decisions(storage, Reporter())
    assert first == {'checked': 2, 'synced': 2, 'last_decision_id': 2}
    assert calls == ['gate-decision-1', 'gate-decision-2']
    assert sync_decisions(storage, Reporter()) == {'checked': 0, 'synced': 0, 'last_decision_id': 2}
    storage.close()
