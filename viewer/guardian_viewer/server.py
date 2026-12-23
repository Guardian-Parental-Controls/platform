"""Loopback-only HTTP server for the Guardian child workspace viewer."""

from __future__ import annotations

import hmac
import json
import socket
import socketserver
import threading
import urllib.parse
import secrets
from http import cookies
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from .client import SupervisorClient
from .config import ViewerConfig
from .errors import ViewerApiError

STATIC_DIR = Path(__file__).resolve().parent / 'static'
COOKIE_NAME = 'guardian_viewer_session'
CSRF_HEADER = 'X-Guardian-Viewer'
MAX_BODY_BYTES = 4096
MAX_NOTE_CHARS = 1000
MAX_AUDIT_LIMIT = 100
SAFE_REVIEW_FIELDS = (
    'id', 'action_type', 'action_label', 'project_name', 'target', 'description', 'status',
    'outcome', 'summary', 'requested_by', 'created_at', 'resolved_at', 'resolution_note',
)
SAFE_FINDING_FIELDS = ('category', 'title', 'explanation', 'source', 'evidence')
SAFE_ANNOTATION_FIELDS = ('id', 'author', 'body', 'created_at')


def project_review(review):
    if not isinstance(review, dict):
        return None
    projected = {key: review[key] for key in SAFE_REVIEW_FIELDS if key in review}
    projected['findings'] = [
        {key: finding[key] for key in SAFE_FINDING_FIELDS if key in finding}
        for finding in (review.get('findings') or [])
        if isinstance(finding, dict)
    ]
    projected['annotations'] = [
        project_annotation(annotation)
        for annotation in (review.get('annotations') or [])
        if isinstance(annotation, dict)
    ]
    return projected


def project_annotation(annotation):
    if not isinstance(annotation, dict):
        return None
    return {key: annotation[key] for key in SAFE_ANNOTATION_FIELDS if key in annotation}


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, family=socket.AF_INET):
        self.address_family = family
        super().__init__(address, handler)


class ViewerHandler(BaseHTTPRequestHandler):
    server_version = 'GuardianViewer/0.1'
    sys_version = ''
    protocol_version = 'HTTP/1.1'

    @property
    def viewer(self):
        return self.server.viewer

    def log_message(self, fmt, *args):
        # Keep the local console quiet; the CLI logs lifecycle only.
        return

    def _security_headers(self):
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')

    def _send_bytes(self, status, body, content_type, extra_headers=None):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.close_connection = True
        self.send_response(status)
        self.send_header('Connection', 'close')
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self._security_headers()
        for name, value in (extra_headers or []):
            self.send_header(name, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def _send_json(self, status, payload, extra_headers=None):
        self._send_bytes(status, json.dumps(payload, separators=(',', ':')), 'application/json; charset=utf-8', extra_headers)

    def _error(self, status, message, code):
        self._send_json(status, {'success': False, 'code': code, 'message': message})

    def _is_authenticated(self):
        raw = self.headers.get('Cookie', '')
        if not raw:
            return False
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            return False
        morsel = jar.get(COOKIE_NAME)
        if morsel is None:
            return False
        return hmac.compare_digest(morsel.value, self.viewer.session_token)

    def _require_auth(self):
        if not self._is_authenticated():
            self._error(401, 'Open the viewer from its local launch link first.', 'viewer_auth_required')
            return False
        return True

    def _serve_asset(self, path):
        name = path.removeprefix('/assets/')
        allowed = {'app.js': 'text/javascript; charset=utf-8', 'app.css': 'text/css; charset=utf-8'}
        content_type = allowed.get(name)
        if content_type is None:
            return False
        try:
            body = (STATIC_DIR / name).read_bytes()
        except OSError:
            return False
        self._send_bytes(200, body, content_type)
        return True

    def do_GET(self):
        try:
            self._handle_get()
        except ViewerApiError as exc:
            self._error(exc.status_code, exc.message, exc.code)
        except Exception:
            self._error(500, 'The viewer could not complete this request.', 'viewer_error')

    def do_HEAD(self):
        self.do_GET()

    def _handle_get(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == '/healthz':
            self._send_json(200, {'success': True, 'service': 'guardian-viewer'})
            return
        if path.startswith('/assets/') and self._serve_asset(path):
            return
        if path == '/':
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
            supplied = (query.get('viewer_token') or [None])[0]
            if supplied is not None:
                if not hmac.compare_digest(str(supplied), self.viewer.session_token):
                    self._error(401, 'This viewer launch link is not valid.', 'viewer_auth_invalid')
                    return
                self._send_bytes(
                    302,
                    b'',
                    'text/plain; charset=utf-8',
                    [('Location', '/'), ('Set-Cookie', f'{COOKIE_NAME}={self.viewer.session_token}; HttpOnly; SameSite=Strict; Path=/')],
                )
                return
            if not self._require_auth():
                return
            try:
                html = (STATIC_DIR / 'index.html').read_text(encoding='utf-8')
            except OSError:
                self._error(500, 'The viewer page is not available.', 'viewer_asset_missing')
                return
            self._send_bytes(200, html, 'text/html; charset=utf-8')
            return
        if path == '/api/reviews':
            if not self._require_auth():
                return
            query = urllib.parse.parse_qs(parsed.query)
            status = (query.get('status') or [None])[0]
            if status and (len(status) > 40 or not all(ch.isalnum() or ch in '_-' for ch in status)):
                self._error(400, 'Invalid review status filter.', 'invalid_request')
                return
            reviews = self.viewer.client.list_reviews(status=status)
            self._send_json(200, {'success': True, 'reviews': [project_review(item) for item in reviews if isinstance(item, dict)]})
            return
        if path.startswith('/api/reviews/'):
            if not self._require_auth():
                return
            review_ref = path.removeprefix('/api/reviews/')
            if not self.viewer.is_valid_review_ref(review_ref):
                self._error(404, 'Review not found.', 'review_not_found')
                return
            review = self.viewer.client.get_review(review_ref)
            self._send_json(200, {'success': True, 'review': project_review(review)})
            return
        if path == '/api/audit':
            if not self._require_auth():
                return
            query = urllib.parse.parse_qs(parsed.query)
            try:
                limit = int((query.get('limit') or ['30'])[0])
            except (TypeError, ValueError):
                self._error(400, 'limit must be a whole number.', 'invalid_request')
                return
            if not 1 <= limit <= MAX_AUDIT_LIMIT:
                self._error(400, f'limit must be between 1 and {MAX_AUDIT_LIMIT}.', 'invalid_request')
                return
            payload = self.viewer.client.get_audit(limit=limit)
            events = payload.get('events', []) if isinstance(payload, dict) else []
            self._send_json(200, {
                'success': True,
                'events': events,
                'append_only': bool(payload.get('append_only', True)) if isinstance(payload, dict) else True,
                'note': 'This is the same append-only audit record a parent can see. Notes are separate records, never edits.',
            })
            return
        self._error(404, 'Not found.', 'not_found')

    def do_POST(self):
        try:
            self._handle_post()
        except ViewerApiError as exc:
            self._error(exc.status_code, exc.message, exc.code)
        except Exception:
            self._error(500, 'The viewer could not complete this request.', 'viewer_error')

    def _read_json_body(self):
        content_type = self.headers.get('Content-Type', '').split(';', 1)[0].strip().lower()
        if content_type != 'application/json':
            raise _BadRequest('Expected application/json.', 'invalid_request')
        raw_length = self.headers.get('Content-Length')
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            raise _BadRequest('Content-Length is required.', 'invalid_request')
        if length < 0 or length > MAX_BODY_BYTES:
            raise _BadRequest('Request body is too large.', 'request_too_large')
        raw = self.rfile.read(length) if length else b''
        try:
            payload = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise _BadRequest('Request body must be valid JSON.', 'invalid_request')
        if not isinstance(payload, dict):
            raise _BadRequest('Request body must be a JSON object.', 'invalid_request')
        return payload

    def _handle_post(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if not path.startswith('/api/reviews/') or not path.endswith('/annotations'):
            self._error(404, 'Not found.', 'not_found')
            return
        if not self._require_auth():
            return
        if self.headers.get(CSRF_HEADER) != '1':
            self._error(403, 'This action needs the viewer request header.', 'viewer_csrf_required')
            return
        middle = path[len('/api/reviews/'):-len('/annotations')]
        if not self.viewer.is_valid_review_ref(middle):
            self._error(404, 'Review not found.', 'review_not_found')
            return
        try:
            payload = self._read_json_body()
        except _BadRequest as exc:
            self._error(exc.status, exc.message, exc.code)
            return
        if set(payload) != {'body'}:
            self._error(400, 'Only a note body may be submitted.', 'invalid_request')
            return
        body = payload.get('body')
        if not isinstance(body, str):
            self._error(400, 'The note must be text.', 'invalid_request')
            return
        body = body.strip()
        if not body:
            self._error(400, 'Write a short note first.', 'invalid_request')
            return
        if len(body) > MAX_NOTE_CHARS:
            self._error(400, f'Notes are limited to {MAX_NOTE_CHARS} characters.', 'invalid_request')
            return
        result = self.viewer.client.add_annotation(middle, body)
        review = result.get('review') if isinstance(result, dict) else None
        annotation = result.get('annotation') if isinstance(result, dict) else None
        self._send_json(201, {
            'success': True,
            'annotation': project_annotation(annotation),
            'review': project_review(review) if isinstance(review, dict) else None,
        })


class _BadRequest(Exception):
    def __init__(self, message, code):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = 400


class ViewerServer:
    """A bound loopback viewer server. Call serve_forever() or use httpd in a thread."""

    def __init__(self, config: ViewerConfig, *, client=None):
        self.config = config
        self.client = client or SupervisorClient(
            config.supervisor_url,
            config.workspace_public_id,
            config.supervisor_token,
            timeout=config.timeout,
        )
        self.session_token = secrets.token_urlsafe(24)
        family = socket.AF_INET6 if ':' in config.bind else socket.AF_INET
        self.httpd = _ThreadingHTTPServer((config.bind, config.port), ViewerHandler, family=family)
        self.httpd.viewer = self

    @property
    def port(self):
        return self.httpd.server_address[1]

    @property
    def base_url(self):
        host = f'[{self.config.bind}]' if ':' in self.config.bind else self.config.bind
        return f'http://{host}:{self.port}'

    def launch_url(self):
        return f'{self.base_url}/?viewer_token={self.session_token}'

    def serve_forever(self):
        self.httpd.serve_forever(poll_interval=0.25)

    def shutdown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    @staticmethod
    def is_valid_review_ref(review_ref):
        if not isinstance(review_ref, str) or not review_ref:
            return False
        if review_ref.isdigit():
            return len(review_ref) <= 12 and int(review_ref) > 0
        return len(review_ref) <= 80 and all(ch.isalnum() or ch in '_-' for ch in review_ref)
