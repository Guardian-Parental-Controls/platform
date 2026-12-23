"""Narrow read/annotate client for the workspace-scoped supervisor API."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .config import WORKSPACE_PATTERN
from .errors import ViewerApiError, ViewerConfigError


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward the workspace supervisor token to another location.
        return None


class SupervisorClient:
    """Only the supervisor API operations a child viewer needs."""

    def __init__(self, supervisor_url, workspace_public_id, token, *, timeout=15.0, opener=None):
        parsed = urllib.parse.urlsplit(supervisor_url)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
            raise ViewerConfigError('Invalid supervisor URL.')
        if not WORKSPACE_PATTERN.match(str(workspace_public_id)):
            raise ViewerConfigError('Invalid workspace id.')
        self.server_url = supervisor_url.rstrip('/')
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
                message = parsed.get('message') or f'Workspace service returned HTTP {status}.'
                code = parsed.get('code')
            except (ValueError, OSError):
                message = f'Workspace service returned HTTP {status}.'
                code = None
            # Never leak upstream auth details through the child viewer.
            if status in {401, 403}:
                raise ViewerApiError(
                    'The workspace viewer could not reach its local workspace service.',
                    status=502,
                    code='viewer_upstream_unavailable',
                ) from exc
            raise ViewerApiError(message, status=status, code=code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ViewerApiError('The local workspace service is not reachable.') from exc
        try:
            parsed = json.loads(body)
        except ValueError as exc:
            raise ViewerApiError('The local workspace service returned an invalid response.', status=status) from exc
        if status >= 400 or not isinstance(parsed, dict) or parsed.get('success') is False:
            message = parsed.get('message') if isinstance(parsed, dict) else 'The workspace service rejected the request.'
            code = parsed.get('code') if isinstance(parsed, dict) else None
            raise ViewerApiError(str(message), status=status, code=code)
        return parsed

    def list_reviews(self, status=None):
        suffix = '/reviews'
        if status:
            suffix += '?' + urllib.parse.urlencode({'status': status})
        return self._request('GET', suffix).get('reviews', [])

    def get_review(self, review_ref):
        ref = urllib.parse.quote(str(review_ref), safe='')
        return self._request('GET', f'/reviews/{ref}').get('review')

    def add_annotation(self, review_ref, body):
        ref = urllib.parse.quote(str(review_ref), safe='')
        return self._request('POST', f'/reviews/{ref}/annotations', {'body': body})

    def get_audit(self, limit=50):
        return self._request('GET', f'/audit?limit={int(limit)}')
