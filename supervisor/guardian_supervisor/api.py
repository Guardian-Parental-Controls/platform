"""Workspace-scoped HTTP client for the Guardian supervisor API."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .errors import ApiError


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        # Never forward a workspace-scoped token to another location.
        return None


class WorkspaceApiClient:
    def __init__(self, server_url, workspace_public_id, token, *, timeout=15, opener=None):
        self.server_url = server_url.rstrip('/')
        self.workspace_public_id = workspace_public_id
        self._token = token
        self.timeout = timeout
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )

    def _url(self, suffix):
        ref = urllib.parse.quote(self.workspace_public_id, safe='')
        return f'{self.server_url}/api/workspaces/supervisor/{ref}{suffix}'

    def _request(self, method, suffix, payload=None):
        data = None
        headers = {
            'Accept': 'application/json',
            'Authorization': f'Bearer {self._token}',
        }
        if payload is not None:
            data = json.dumps(payload, separators=(',', ':')).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(
            self._url(suffix),
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status = response.status
                body = response.read().decode('utf-8')
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                raw = exc.read().decode('utf-8')
                parsed = json.loads(raw)
                message = parsed.get('message') or f'Control plane returned HTTP {status}.'
                code = parsed.get('code')
                details = parsed.get('details')
            except (ValueError, OSError):
                message = f'Control plane returned HTTP {status}.'
                code = None
                details = None
            raise ApiError(message, status=status, code=code, details=details) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiError('Control plane is not reachable.') from exc
        try:
            parsed = json.loads(body)
        except ValueError as exc:
            raise ApiError('Control plane returned a non-JSON response.', status=status) from exc
        if status >= 400 or not isinstance(parsed, dict) or parsed.get('success') is False:
            raise ApiError(
                parsed.get('message') if isinstance(parsed, dict) else 'Control plane rejected the request.',
                status=status,
                code=parsed.get('code') if isinstance(parsed, dict) else None,
                details=parsed.get('details') if isinstance(parsed, dict) else None,
            )
        return parsed

    def get_state(self):
        return self._request('GET', '/state')['state']

    def report_state(self, *, state, state_detail='', desired_revision=None, supervisor_id=None, resources=None):
        payload = {
            'state': state,
            'state_detail': state_detail,
        }
        if desired_revision is not None:
            payload['desired_revision'] = desired_revision
        if supervisor_id:
            payload['supervisor_id'] = supervisor_id
        if resources is not None:
            payload['resources'] = resources
        return self._request('POST', '/state', payload)['workspace']

    def get_signing_key(self):
        return self._request('GET', '/signing-key')['key']

    def register_signing_key(self, key_id, public_key):
        return self._request('POST', '/signing-key', {
            'key_id': key_id,
            'public_key': public_key,
        })['key']

    def submit_audit_batch(self, batch):
        return self._request('POST', '/audit-batches', batch)

    def get_audit(self, limit=1, event_type=None):
        query = {'limit': int(limit)}
        if event_type:
            query['event_type'] = event_type
        return self._request('GET', '/audit?' + urllib.parse.urlencode(query))

    def submit_package_report(self, report):
        return self._request('POST', '/package-reports', report)

    def report_snapshot(self, payload):
        return self._request('POST', '/snapshots', payload)

    def complete_backup_action(self, request_id, payload):
        ref = urllib.parse.quote(str(request_id), safe='')
        return self._request('POST', f'/backup-actions/{ref}/complete', payload)

    def get_network_grants(self):
        return self._request('GET', '/network-grants')['grants']

    def list_reviews(self, status=None):
        suffix = '/reviews'
        if status:
            suffix += '?' + urllib.parse.urlencode({'status': status})
        return self._request('GET', suffix)['reviews']

    def get_review(self, review_ref):
        ref = urllib.parse.quote(str(review_ref), safe='')
        return self._request('GET', f'/reviews/{ref}')['review']

    def submit_review_request(self, review_request):
        return self._request('POST', '/reviews', review_request)

    def add_review_annotation(self, review_ref, body):
        ref = urllib.parse.quote(str(review_ref), safe='')
        return self._request('POST', f'/reviews/{ref}/annotations', {'body': body})
