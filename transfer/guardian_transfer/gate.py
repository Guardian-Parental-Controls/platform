"""Client for submitting outward actions to the Guardian control-plane review gate."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .errors import TransferGateError


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SupervisorReviewGate:
    """Submits export review requests and re-checks existing review status."""

    def __init__(self, supervisor_url, workspace_public_id, token, *, timeout=15.0, opener=None):
        parsed = urllib.parse.urlsplit(supervisor_url)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
            raise TransferGateError('Invalid supervisor URL.', code='transfer_config_error', status_code=400)
        if parsed.scheme == 'http' and parsed.hostname not in {'127.0.0.1', 'localhost', '::1'}:
            raise TransferGateError('Plain http is only allowed for a loopback supervisor URL.', code='transfer_config_error', status_code=400)
        if not isinstance(workspace_public_id, str) or not workspace_public_id.startswith('ws_'):
            raise TransferGateError('Invalid workspace id.', code='transfer_config_error', status_code=400)
        if not isinstance(token, str) or not token.startswith('gws_sup_'):
            raise TransferGateError('A workspace supervisor token is required.', code='transfer_config_error', status_code=400)
        self.server_url = supervisor_url.rstrip('/')
        self.workspace_public_id = workspace_public_id
        self._token = token
        self.timeout = timeout
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )

    def _request(self, method, suffix, payload=None):
        ref = urllib.parse.quote(self.workspace_public_id, safe='')
        url = f'{self.server_url}/api/workspaces/supervisor/{ref}{suffix}'
        data = None
        headers = {'Accept': 'application/json', 'Authorization': f'Bearer {self._token}'}
        if payload is not None:
            data = json.dumps(payload, separators=(',', ':')).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = response.read().decode('utf-8')
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                parsed = json.loads(exc.read().decode('utf-8'))
                message = parsed.get('message') or f'Review gate returned HTTP {status}.'
                code = parsed.get('code') or 'review_gate_error'
            except (ValueError, OSError):
                message = f'Review gate returned HTTP {status}.'
                code = 'review_gate_error'
            raise TransferGateError(message, code=code, status_code=status if 400 <= status < 500 else 502) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TransferGateError('Review gate is not reachable. Export was not completed.') from exc
        try:
            parsed = json.loads(body)
        except ValueError as exc:
            raise TransferGateError('Review gate returned an invalid response.') from exc
        if not isinstance(parsed, dict) or parsed.get('success') is False:
            raise TransferGateError('Review gate rejected the export request.')
        return parsed

    def submit_export_review(self, payload):
        result = self._request('POST', '/reviews', payload)
        review = result.get('review')
        if not isinstance(review, dict):
            raise TransferGateError('Review gate did not return a review.')
        return result

    def get_review(self, review_ref):
        result = self._request('GET', f'/reviews/{urllib.parse.quote(str(review_ref), safe="")}')
        review = result.get('review')
        if not isinstance(review, dict):
            raise TransferGateError('Review gate did not return a review.')
        return review
