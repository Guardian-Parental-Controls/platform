import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from guardian_transfer import cli
from guardian_transfer.errors import TransferGateError
from guardian_transfer.gate import SupervisorReviewGate
from guardian_transfer.service import TransferConfig


class GateHandler(BaseHTTPRequestHandler):
    calls = []
    statuses = ['allowed']

    def log_message(self, *args):
        return

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        payload = json.loads(self.rfile.read(length).decode())
        self.__class__.calls.append((self.command, self.path, self.headers.get('Authorization'), payload))
        if self.headers.get('Authorization') != 'Bearer gws_sup_test':
            self._send(401, {'success': False, 'code': 'not_authenticated', 'message': 'No'})
            return
        status = self.__class__.statuses[0]
        self._send(200, {'success': True, 'duplicate': False, 'review': {'id': 9, 'status': status, 'summary': 'ok'}})

    def do_GET(self):
        self.__class__.calls.append((self.command, self.path, self.headers.get('Authorization'), None))
        if self.headers.get('Authorization') != 'Bearer gws_sup_test':
            self._send(401, {'success': False, 'code': 'not_authenticated', 'message': 'No'})
            return
        self._send(200, {'success': True, 'review': {'id': 9, 'status': self.__class__.statuses[0]}})


@pytest.fixture
def gate_server():
    GateHandler.calls = []
    GateHandler.statuses = ['allowed']
    server = HTTPServer(('127.0.0.1', 0), GateHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_review_gate_http_contract_and_errors(gate_server):
    gate = SupervisorReviewGate(gate_server, 'ws_abcdefgh', 'gws_sup_test', timeout=4)
    result = gate.submit_export_review({'request_id': 'export-1', 'action_type': 'export_file'})
    assert result['review']['status'] == 'allowed'
    method, path, auth, payload = GateHandler.calls[-1]
    assert method == 'POST'
    assert path == '/api/workspaces/supervisor/ws_abcdefgh/reviews'
    assert auth == 'Bearer gws_sup_test'
    assert payload == {'request_id': 'export-1', 'action_type': 'export_file'}
    assert gate.get_review('9')['id'] == 9
    assert GateHandler.calls[-1][:2] == ('GET', '/api/workspaces/supervisor/ws_abcdefgh/reviews/9')

    bad = SupervisorReviewGate(gate_server, 'ws_abcdefgh', 'gws_sup_bad')
    with pytest.raises(TransferGateError) as captured:
        bad.submit_export_review({'request_id': 'x'})
    assert captured.value.status_code == 401

    with pytest.raises(TransferGateError):
        SupervisorReviewGate('http://guardian.example', 'ws_abcdefgh', 'gws_sup_test')
    with pytest.raises(TransferGateError):
        SupervisorReviewGate('http://127.0.0.1:5000', 'bad', 'gws_sup_test')


def test_cli_import_and_export_end_to_end(gate_server, tmp_path, capsys):
    project = tmp_path / 'project'
    inbox = tmp_path / 'inbox'
    outbox = tmp_path / 'outbox'
    state = tmp_path / 'state'
    inbox.mkdir()
    (inbox / 'notes.txt').write_text('hello', encoding='utf-8')
    token_file = tmp_path / 'token'
    token_file.write_text('gws_sup_test\n', encoding='utf-8')
    os.chmod(token_file, 0o600)
    common = [
        '--project-root', str(project), '--import-root', str(inbox),
        '--export-root', str(outbox), '--state-dir', str(state),
    ]
    assert cli.main(common + ['import', 'notes.txt']) == 0
    imported = json.loads(capsys.readouterr().out)
    assert imported['status'] == 'completed'
    assert (project / 'notes.txt').read_text() == 'hello'

    assert cli.main(common + [
        'export', 'notes.txt', '--supervisor-url', gate_server,
        '--workspace', 'ws_abcdefgh', '--token-file', str(token_file),
        '--request-id', 'cli-export-1', '--project-name', 'Notes', '--target', 'outbox',
    ]) == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported['allowed'] is True
    assert (tmp_path / 'outbox' / exported['job_id'] / 'notes.txt').read_text() == 'hello'

    assert cli.main(common + ['events', '--limit', '5']) == 0
    events = json.loads(capsys.readouterr().out)
    assert len(events['events']) <= 5


def test_cli_error_returns_two(tmp_path, capsys):
    project = tmp_path / 'project'
    inbox = tmp_path / 'inbox'
    outbox = tmp_path / 'outbox'
    state = tmp_path / 'state'
    inbox.mkdir()
    code = cli.main([
        '--project-root', str(project), '--import-root', str(inbox),
        '--export-root', str(outbox), '--state-dir', str(state),
        'import', 'missing.txt',
    ])
    assert code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload['success'] is False
    assert payload['code'] == 'file_not_found'
