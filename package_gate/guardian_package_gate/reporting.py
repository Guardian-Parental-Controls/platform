"""Sync package gate decisions to the Guardian control-plane audit/inventory."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .errors import GateError
from .storage import Storage


class ReportingError(GateError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def decision_to_report(decision: dict) -> dict:
    """Map a package gate decision row to the supervisor package-report schema."""
    findings = decision.get('findings') if isinstance(decision.get('findings'), dict) else {}
    malicious = []
    for item in findings.get('malicious') or []:
        if isinstance(item, dict) and item.get('id'):
            malicious.append({'id': str(item['id'])[:80], 'summary': str(item.get('summary') or 'Known malicious package')[:240]})
    vulnerabilities = []
    for item in findings.get('vulnerabilities') or []:
        if isinstance(item, dict) and item.get('id'):
            entry = {
                'id': str(item['id'])[:80],
                'summary': str(item.get('summary') or 'Known vulnerable package')[:240],
                'severity': str(item.get('severity') or 'unknown')[:40],
            }
            fixed = item.get('fixed_versions')
            if isinstance(fixed, (list, tuple)):
                entry['fixed_versions'] = [str(v)[:80] for v in fixed[:20]]
            vulnerabilities.append(entry)
    digest = decision.get('artifact_digest')
    if digest and not str(digest).startswith('sha256:'):
        digest = 'sha256:' + str(digest)
    scan_status = str(decision.get('scan_status') or 'not_scanned').lower()
    if scan_status not in {'completed', 'failed', 'pending', 'not_scanned'}:
        scan_status = 'not_scanned'
    source = decision.get('source') or decision.get('upstream_identity') or 'package-gate'
    report = {
        'request_id': f"gate-decision-{int(decision['id'])}"[:80],
        'ecosystem': str(decision.get('ecosystem') or '').lower(),
        'name': str(decision.get('name') or '')[:160],
        'version': str(decision.get('version') or '')[:80],
        'source': str(source)[:200],
        'source_verified': bool(decision.get('source_verified')),
        'artifact_digest': str(digest) if digest else None,
        'scan_status': scan_status,
        'cached': bool(decision.get('cached')),
        'signature_verified': bool(decision.get('source_verified')),
        'malicious_findings': malicious,
        'vulnerabilities': vulnerabilities,
        'is_rescan': bool(decision.get('is_rescan')),
    }
    engine = findings.get('scan_engine')
    if isinstance(engine, str) and engine:
        report['scan_engine'] = engine[:120]
    return report


class SupervisorPackageReporter:
    """Posts package-gate decisions to /api/workspaces/supervisor/<ws>/package-reports."""

    def __init__(self, supervisor_url: str, workspace_public_id: str, token: str, *, timeout: float = 15.0, opener=None):
        parsed = urllib.parse.urlsplit(supervisor_url)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
            raise ReportingError('Invalid supervisor URL.')
        if parsed.scheme == 'http' and parsed.hostname not in {'127.0.0.1', 'localhost', '::1'}:
            raise ReportingError('Plain http is only allowed for a loopback supervisor URL.')
        if not str(workspace_public_id).startswith('ws_'):
            raise ReportingError('Invalid workspace id.')
        if not str(token).startswith('gws_sup_'):
            raise ReportingError('A supervisor workspace token is required.')
        self.server_url = supervisor_url.rstrip('/')
        self.workspace_public_id = workspace_public_id
        self._token = token
        self.timeout = timeout
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def submit(self, report: dict) -> dict:
        ref = urllib.parse.quote(self.workspace_public_id, safe='')
        url = f'{self.server_url}/api/workspaces/supervisor/{ref}/package-reports'
        data = json.dumps(report, separators=(',', ':')).encode('utf-8')
        request = urllib.request.Request(url, data=data, method='POST', headers={
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {self._token}',
        })
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = response.read().decode('utf-8')
        except urllib.error.HTTPError as exc:
            try:
                parsed = json.loads(exc.read().decode('utf-8'))
                message = parsed.get('message') or f'Control plane returned HTTP {exc.code}.'
                code = parsed.get('code')
            except (ValueError, OSError):
                message = f'Control plane returned HTTP {exc.code}.'
                code = None
            raise ReportingError(f'{message} ({code or exc.code})') from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ReportingError('Control plane is not reachable.') from exc
        try:
            parsed = json.loads(body)
        except ValueError as exc:
            raise ReportingError('Control plane returned invalid JSON.') from exc
        if not isinstance(parsed, dict) or parsed.get('success') is not True:
            raise ReportingError('Control plane rejected the package report.')
        return parsed


def sync_decisions(storage: Storage, reporter, workspace_id: str = 'default', *, limit: int = 100) -> dict:
    """Report unsynced gate decisions in order; stops at first gate/network error."""
    key = f'control_plane_synced_decision_{workspace_id}'
    raw = storage.get_metadata(key)
    try:
        after_id = int(raw) if raw else 0
    except ValueError:
        after_id = 0
    decisions = storage.list_decisions_after(workspace_id, after_id, limit)
    synced = 0
    last_id = after_id
    for decision in decisions:
        report = decision_to_report(decision)
        response = reporter.submit(report)
        last_id = int(decision['id'])
        storage.set_metadata(key, str(last_id))
        synced += 1
    return {'checked': len(decisions), 'synced': synced, 'last_decision_id': last_id}


def _load_token(path):
    import os
    import stat

    p = Path(path)
    info = p.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise ReportingError('Token file must be a regular mode-600 file.')
    token = p.read_text(encoding='utf-8').strip()
    if not token.startswith('gws_sup_'):
        raise ReportingError('Token file does not contain a workspace token.')
    return token


def main(argv=None):
    parser = argparse.ArgumentParser(prog='guardian-package-gate-report', description='Sync package gate decisions to the Guardian control plane.')
    parser.add_argument('--data-dir', required=True)
    parser.add_argument('--workspace-id', default='default')
    parser.add_argument('--supervisor-url', required=True)
    parser.add_argument('--workspace', required=True)
    parser.add_argument('--token-file', required=True)
    parser.add_argument('--limit', type=int, default=100)
    args = parser.parse_args(argv)
    storage = Storage(Path(args.data_dir) / 'gate.sqlite3')
    try:
        reporter = SupervisorPackageReporter(args.supervisor_url, args.workspace, _load_token(args.token_file))
        result = sync_decisions(storage, reporter, args.workspace_id, limit=args.limit)
        print(json.dumps({'success': True, **result}, sort_keys=True))
        return 0
    except GateError as exc:
        print(json.dumps({'success': False, 'message': str(exc)}, sort_keys=True))
        return 2
    finally:
        storage.close()


if __name__ == '__main__':
    raise SystemExit(main())
