import base64
import dataclasses
import http.client
import json
import os
import socket
import threading
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path

import pytest

from guardian_viewer.display import (
    OP_BINARY,
    OP_CLOSE,
    OP_CONTINUATION,
    OP_PING,
    OP_PONG,
    WebSocketFrameDecoder,
    accept_key,
    encode_frame,
)
from guardian_viewer.errors import ViewerApiError
from guardian_viewer.server import ViewerServer

STATIC_DIR = Path(__file__).resolve().parents[1] / 'guardian_viewer' / 'static'
SESSION = {
    'session_id': 'ds_session_1',
    'workspace_id': 'ws_abcdefghijklmnop',
    'status': 'active',
    'expires_at': '2026-12-24T01:00:00+00:00',
    'display_protocol': 'rfb',
    'transport': 'rfb-websocket',
    'notice': 'Your workspace display is ready.',
    'secret': 'must-not-leak',
    'token': 'gws_sup_must_not_leak',
}


class FakeDisplayClient:
    def __init__(self, session=None, error=None):
        self.session = dict(session or SESSION)
        self.error = error
        self.activations = []

    def activate_display_session(self, token):
        self.activations.append(token)
        if self.error is not None:
            raise self.error
        return dict(self.session)

    def list_reviews(self, status=None):
        return []

    def get_audit(self, limit=50):
        return {'events': [], 'append_only': True}


@contextmanager
def running_viewer(config, client):
    server = ViewerServer(config, client=client)
    thread = threading.Thread(
        target=server.httpd.serve_forever,
        kwargs={'poll_interval': 0.05},
        daemon=True,
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=3)


class EchoRfbServer:
    def __init__(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._clients = []
        self._lock = threading.Lock()
        self.received = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self._sock.settimeout(0.1)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._clients.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.sendall(b'RFB 003.008\n')
            conn.settimeout(0.1)
            while not self._stop.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                self.received.append(data)
                conn.sendall(b'ECHO:' + data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)
        with self._lock:
            clients = list(self._clients)
        for conn in clients:
            try:
                conn.close()
            except OSError:
                pass


@contextmanager
def echo_rfb_server():
    server = EchoRfbServer()
    try:
        yield server
    finally:
        server.close()


def raw_request(port, method, path, *, headers=None, body=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, data
    finally:
        connection.close()


def json_body(payload):
    return json.dumps(payload).encode('utf-8')


def login(server, display_token=None):
    path = f'/?viewer_token={server.session_token}'
    if display_token is not None:
        path += '&display_token=' + urllib.parse.quote(display_token, safe='')
    status, headers, _ = raw_request(server.port, 'GET', path)
    assert status == 302
    assert headers['location'] == '/'
    return headers['set-cookie'].split(';', 1)[0]


def post_display(server, cookie, body=b'{}', *, headers=None):
    request_headers = {
        'Cookie': cookie,
        'Content-Type': 'application/json',
        'X-Guardian-Viewer': '1',
    }
    if headers is not None:
        request_headers.update(headers)
    return raw_request(server.port, 'POST', '/api/display/session', headers=request_headers, body=body)


def ws_upgrade_headers(cookie, *, origin=None, key=None, version='13'):
    key = key or base64.b64encode(os.urandom(16)).decode('ascii')
    headers = {
        'Upgrade': 'websocket',
        'Connection': 'Upgrade',
        'Sec-WebSocket-Key': key,
        'Sec-WebSocket-Version': version,
    }
    if cookie is not None:
        headers['Cookie'] = cookie
    if origin is not None:
        headers['Origin'] = origin
    return headers, key


def open_ws(port, path, cookie, *, origin=None):
    key = base64.b64encode(os.urandom(16)).decode('ascii')
    sock = socket.create_connection(('127.0.0.1', port), timeout=3)
    sock.settimeout(3)
    lines = [
        f'GET {path} HTTP/1.1',
        f'Host: 127.0.0.1:{port}',
        'Upgrade: websocket',
        'Connection: Upgrade',
        f'Sec-WebSocket-Key: {key}',
        'Sec-WebSocket-Version: 13',
    ]
    if origin is not None:
        lines.append(f'Origin: {origin}')
    if cookie is not None:
        lines.append(f'Cookie: {cookie}')
    request = ('\r\n'.join(lines) + '\r\n\r\n').encode('ascii')
    sock.sendall(request)
    raw = bytearray()
    while b'\r\n\r\n' not in raw:
        chunk = sock.recv(1)
        if not chunk:
            sock.close()
            raise AssertionError('WebSocket handshake closed before response headers.')
        raw.extend(chunk)
        if len(raw) > 16384:
            sock.close()
            raise AssertionError('WebSocket handshake response headers were too large.')
    head = bytes(raw).partition(b'\r\n\r\n')[0].decode('latin1')
    return sock, head, key


class WSReader:
    def __init__(self, sock):
        self.sock = sock
        self.decoder = WebSocketFrameDecoder(require_mask=False)
        self.frames = []

    def next_frame(self, timeout=3):
        deadline = time.monotonic() + timeout
        while not self.frames:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Timed out waiting for a WebSocket frame.')
            self.sock.settimeout(remaining)
            try:
                data = self.sock.recv(65536)
            except socket.timeout as exc:
                raise TimeoutError('Timed out waiting for a WebSocket frame.') from exc
            if not data:
                raise EOFError('WebSocket connection closed.')
            self.frames.extend(self.decoder.feed(data))
        return self.frames.pop(0)

    def read_binary_until(self, needle, timeout=3):
        deadline = time.monotonic() + timeout
        data = bytearray()
        while needle not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f'Timed out waiting for binary data {needle!r}.')
            frame = self.next_frame(remaining)
            if frame.opcode == OP_CLOSE:
                raise AssertionError('Connection closed before expected binary data.')
            if frame.opcode == OP_BINARY:
                data.extend(frame.payload)
        return bytes(data)

    def read_opcode(self, opcode, timeout=3):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f'Timed out waiting for opcode {opcode}.')
            frame = self.next_frame(remaining)
            if frame.opcode == opcode:
                return frame


def test_display_session_uses_launch_token_and_projects_safe_fields(config):
    display_config = dataclasses.replace(config, display_port=5900)
    client = FakeDisplayClient()
    with running_viewer(display_config, client) as server:
        status, headers, _ = raw_request(
            server.port,
            'GET',
            f'/?viewer_token={server.session_token}&display_token=gws_dsp_launchtoken',
        )
        assert status == 302
        assert 'display_token' not in headers['location']
        cookie = headers['set-cookie'].split(';', 1)[0]

        status, headers, body = post_display(server, cookie)
        assert status == 200
        payload = json.loads(body)
        assert payload['success'] is True
        assert payload['protocol'] == 'rfb'
        assert payload['display_available'] is True
        assert payload['websocket_path'].startswith('/display/ws?token=')
        assert payload['expires_at'] == SESSION['expires_at']
        assert isinstance(payload['launch_expires_at'], str)
        assert payload['session'] == {
            key: SESSION[key]
            for key in ('session_id', 'workspace_id', 'status', 'expires_at',
                        'display_protocol', 'transport', 'notice')
        }
        serialized = body.decode()
        assert 'must-not-leak' not in serialized
        assert 'gws_sup_' not in serialized
        assert client.activations == ['gws_dsp_launchtoken']

        # The captured launch token was consumed once.
        status, _, body = post_display(server, cookie)
        assert status == 409
        assert json.loads(body)['code'] == 'display_token_required'
        assert client.activations == ['gws_dsp_launchtoken']

        # A body-supplied token overrides the launch slot.
        status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_bodytoken'}))
        assert status == 200
        assert json.loads(body)['success'] is True
        assert client.activations[-1] == 'gws_dsp_bodytoken'


def test_launch_query_rejects_bad_tokens_without_capturing(config):
    display_config = dataclasses.replace(config, display_port=5900)
    client = FakeDisplayClient()
    with running_viewer(display_config, client) as server:
        status, headers, _ = raw_request(
            server.port,
            'GET',
            f'/?viewer_token={server.session_token}&display_token=not-a-display-token',
        )
        assert status == 400
        assert 'set-cookie' not in headers

        status, headers, _ = raw_request(
            server.port,
            'GET',
            '/?viewer_token=wrong&display_token=gws_dsp_launchtoken',
        )
        assert status == 401
        assert 'set-cookie' not in headers

        # The rejected launches did not capture any display token.
        cookie = login(server)
        status, _, body = post_display(server, cookie)
        assert status == 409
        assert json.loads(body)['code'] == 'display_token_required'
        assert client.activations == []


def test_display_session_validation_and_upstream_error_mapping(config, token_file):
    display_config = dataclasses.replace(config, display_port=5900)
    client = FakeDisplayClient()
    with running_viewer(display_config, client) as server:
        cookie = login(server)

        status, _, _ = raw_request(
            server.port,
            'POST',
            '/api/display/session',
            headers={'Content-Type': 'application/json', 'X-Guardian-Viewer': '1'},
            body=b'{}',
        )
        assert status == 401

        status, _, _ = post_display(server, cookie, headers={'X-Guardian-Viewer': '0'})
        assert status == 403

        status, _, _ = post_display(server, cookie, headers={'Content-Type': 'text/plain'})
        assert status == 400

        status, _, _ = post_display(server, cookie, body=b'not json')
        assert status == 400

        status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_ok', 'extra': 1}))
        assert status == 400
        assert json.loads(body)['code'] == 'invalid_request'

        for bad_token in ['bad', 'gws_dsp_', 3, ['gws_dsp_ok']]:
            status, _, body = post_display(server, cookie, json_body({'display_token': bad_token}))
            assert status == 400
            assert json.loads(body)['code'] == 'invalid_display_token'

        status, _, body = post_display(server, cookie, body=b'{}')
        assert status == 409
        assert json.loads(body)['code'] == 'display_token_required'

        client.error = ViewerApiError(
            'upstream secret gws_sup_must_not_leak',
            status=409,
            code='display_token_rejected',
        )
        status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_replay'}))
        assert status == 409
        payload = json.loads(body)
        assert payload['code'] == 'display_token_rejected'
        assert 'secret' not in body.decode()
        assert 'gws_sup_' not in body.decode()

        client.error = ViewerApiError(
            'upstream secret details',
            status=500,
            code='upstream_internal',
        )
        status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_fail'}))
        assert status == 502
        payload = json.loads(body)
        assert payload['code'] == 'display_activation_failed'
        assert 'upstream secret' not in body.decode()
        assert 'upstream_internal' not in body.decode()


def test_display_not_configured_is_reported_clearly(config):
    client = FakeDisplayClient()
    with running_viewer(config, client) as server:
        assert server.display_configured is False
        cookie = login(server)
        status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_unused'}))
        assert status == 200
        payload = json.loads(body)
        assert payload['display_available'] is False
        assert payload['protocol'] == 'rfb'

        headers, _ = ws_upgrade_headers(cookie)
        status, _, body = raw_request(server.port, 'GET', '/display/ws?token=anything', headers=headers)
        assert status == 503
        assert json.loads(body)['code'] == 'display_not_configured'


def test_display_ws_handshake_rejections(config):
    display_config = dataclasses.replace(config, display_port=5900)
    client = FakeDisplayClient()
    with running_viewer(display_config, client) as server:
        cookie = login(server)
        path = '/display/ws?token=missing'

        headers, _ = ws_upgrade_headers(None)
        status, _, body = raw_request(server.port, 'GET', path, headers=headers)
        assert status == 401
        assert json.loads(body)['code'] == 'viewer_auth_required'

        status, _, body = raw_request(server.port, 'GET', path, headers={'Cookie': cookie})
        assert status == 400
        assert json.loads(body)['code'] == 'invalid_websocket_handshake'

        headers, _ = ws_upgrade_headers(cookie, version='8')
        status, headers, body = raw_request(server.port, 'GET', path, headers=headers)
        assert status == 426
        assert headers['sec-websocket-version'] == '13'

        headers, _ = ws_upgrade_headers(cookie, key='not-base64')
        status, _, body = raw_request(server.port, 'GET', path, headers=headers)
        assert status == 400

        headers, _ = ws_upgrade_headers(cookie, origin='http://evil.example')
        status, _, body = raw_request(server.port, 'GET', path, headers=headers)
        assert status == 403
        assert json.loads(body)['code'] == 'display_origin_rejected'

        headers, _ = ws_upgrade_headers(cookie, origin=f'http://127.0.0.1:{server.port}')
        status, _, body = raw_request(server.port, 'GET', path, headers=headers)
        assert status == 403
        assert json.loads(body)['code'] == 'display_socket_token_invalid'


def test_display_ws_echo_bridge_binary_fragments_busy_replay_and_close(config):
    with echo_rfb_server() as echo:
        display_config = dataclasses.replace(config, display_port=echo.port)
        client = FakeDisplayClient()
        with running_viewer(display_config, client) as server:
            cookie = login(server)
            status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_first'}))
            assert status == 200
            ws_path = json.loads(body)['websocket_path']
            token1 = urllib.parse.parse_qs(urllib.parse.urlsplit(ws_path).query)['token'][0]

            sock, head, key = open_ws(
                server.port, ws_path, cookie, origin=f'http://127.0.0.1:{server.port}'
            )
            try:
                assert head.startswith('HTTP/1.1 101 Switching Protocols')
                assert f'Sec-WebSocket-Accept: {accept_key(key)}' in head
                reader = WSReader(sock)
                greeting = reader.read_binary_until(b'RFB 003.008\n')
                assert greeting.startswith(b'RFB 003.008\n')

                sock.sendall(encode_frame(OP_BINARY, b'\x00\x01hello\xff', masked=True))
                echoed = reader.read_binary_until(b'ECHO:\x00\x01hello\xff')
                assert b'ECHO:\x00\x01hello\xff' in echoed

                # Fragmented binary message is reassembled before reaching TCP.
                sock.sendall(encode_frame(OP_BINARY, b'part1-', fin=False, masked=True))
                sock.sendall(encode_frame(OP_CONTINUATION, b'part2', fin=True, masked=True))
                echoed = reader.read_binary_until(b'ECHO:part1-part2')
                assert b'ECHO:part1-part2' in echoed

                # Ping is answered by the bridge and not forwarded to TCP.
                sock.sendall(encode_frame(OP_PING, b'ping!', masked=True))
                pong = reader.read_opcode(OP_PONG)
                assert pong.payload == b'ping!'

                # A second session token cannot open a parallel display connection.
                status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_second'}))
                assert status == 200
                second_path = json.loads(body)['websocket_path']
                headers, _ = ws_upgrade_headers(cookie, origin=f'http://127.0.0.1:{server.port}')
                status, _, body = raw_request(server.port, 'GET', second_path, headers=headers)
                assert status == 409
                assert json.loads(body)['code'] == 'display_busy'

                # Replaying the first (already consumed) token is rejected.
                headers, _ = ws_upgrade_headers(cookie, origin=f'http://127.0.0.1:{server.port}')
                status, _, body = raw_request(server.port, 'GET', f'/display/ws?token={token1}', headers=headers)
                assert status == 403
                assert json.loads(body)['code'] == 'display_socket_token_invalid'

                # Normal close handshake is echoed and closes the TCP bridge.
                sock.sendall(encode_frame(OP_CLOSE, b'\x03\xe8bye', masked=True))
                close = reader.read_opcode(OP_CLOSE)
                assert close.payload == b'\x03\xe8bye'
                sock.settimeout(2)
                assert sock.recv(1) == b''
            finally:
                sock.close()

            # Once the first connection has fully closed, a new one is allowed.
            status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_third'}))
            assert status == 200
            third_path = json.loads(body)['websocket_path']
            sock2, head2, _ = open_ws(server.port, third_path, cookie)
            try:
                assert head2.startswith('HTTP/1.1 101')
                reader2 = WSReader(sock2)
                reader2.read_binary_until(b'RFB 003.008\n')
            finally:
                sock2.close()


def test_display_ws_rejects_unmasked_frames_and_idle_closes(config):
    with echo_rfb_server() as echo:
        display_config = dataclasses.replace(
            config,
            display_port=echo.port,
            display_idle_timeout_seconds=0.25,
        )
        client = FakeDisplayClient()
        with running_viewer(display_config, client) as server:
            cookie = login(server)
            status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_unmasked'}))
            assert status == 200
            ws_path = json.loads(body)['websocket_path']
            sock, head, _ = open_ws(server.port, ws_path, cookie)
            try:
                assert head.startswith('HTTP/1.1 101')
                reader = WSReader(sock)
                reader.read_binary_until(b'RFB 003.008\n')
                sock.sendall(encode_frame(OP_BINARY, b'unmasked', masked=False))
                close = reader.read_opcode(OP_CLOSE)
                assert close.payload[:2] == b'\x03\xea'  # 1002 protocol error
            finally:
                sock.close()

            status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_idle'}))
            assert status == 200
            ws_path = json.loads(body)['websocket_path']
            sock2, head2, _ = open_ws(server.port, ws_path, cookie)
            try:
                assert head2.startswith('HTTP/1.1 101')
                reader2 = WSReader(sock2)
                reader2.read_binary_until(b'RFB 003.008\n')
                close = reader2.read_opcode(OP_CLOSE, timeout=2)
                assert close.payload[:2] == b'\x03\xe9'  # 1001 idle timeout
                sock2.settimeout(2)
                assert sock2.recv(1) == b''
            finally:
                sock2.close()


def test_display_ws_unreachable_display_returns_502_before_upgrade(config):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(('127.0.0.1', 0))
    unused_port = probe.getsockname()[1]
    probe.close()
    display_config = dataclasses.replace(config, display_port=unused_port)
    client = FakeDisplayClient()
    with running_viewer(display_config, client) as server:
        cookie = login(server)
        status, _, body = post_display(server, cookie, json_body({'display_token': 'gws_dsp_closed'}))
        assert status == 200
        ws_path = json.loads(body)['websocket_path']
        headers, _ = ws_upgrade_headers(cookie)
        status, _, body = raw_request(server.port, 'GET', ws_path, headers=headers)
        assert status == 502
        assert json.loads(body)['code'] == 'display_unavailable'


def test_static_display_assets_and_js_syntax(config):
    client = FakeDisplayClient()
    with running_viewer(config, client) as server:
        cookie = login(server)
        status, headers, page = raw_request(server.port, 'GET', '/', headers={'Cookie': cookie})
        assert status == 200
        html = page.decode()
        for expected in [
            'Workspace display', 'display-start', 'display-connect', 'display-stop',
            'Start display', 'Connect display', 'Use display token', 'display-token-input',
            'display-canvas', 'display-status',
        ]:
            assert expected in html
        assert 'connect-src \'self\'' in headers['content-security-policy']
        assert 'unsafe-inline' not in headers['content-security-policy']

        status, headers, script = raw_request(server.port, 'GET', '/assets/app.js')
        assert status == 200
        js = script.decode()
        for expected in ['class RfbClient', 'new WebSocket', 'RFB 003.008', 'tryFramebufferUpdate',
                         'pointerdown', 'keydown', 'binaryType = \'arraybuffer\'']:
            assert expected in js
        assert 'gws_sup_' not in js
        assert 'ServerCutText' not in js

        status, headers, css = raw_request(server.port, 'GET', '/assets/app.css')
        assert status == 200
        assert '.display-canvas' in css.decode()

        status, _, health = raw_request(server.port, 'GET', '/healthz')
        assert status == 200
        assert json.loads(health) == {'success': True, 'service': 'guardian-viewer'}
        assert server.session_token.encode() not in health

        node = os.environ.get('NODE_BIN', 'node')
        try:
            import subprocess
            completed = subprocess.run(
                [node, '--check', str(STATIC_DIR / 'app.js')],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            completed = None
        if completed is not None:
            assert completed.returncode == 0, completed.stderr
