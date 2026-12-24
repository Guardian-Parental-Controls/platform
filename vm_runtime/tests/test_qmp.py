import json
import socket
import threading
import time
from pathlib import Path

import pytest

from guardian_vm_runtime import QMPClient, QMPError


def _send(f, obj):
    f.write((json.dumps(obj) + '\n').encode('utf-8'))
    f.flush()


def _read_command(server, f):
    line = f.readline()
    if not line:
        return None
    message = json.loads(line.decode('utf-8'))
    server.commands.append(message)
    return message


class ScriptedQMP:
    """One-shot QMP Unix server running a test handler on a daemon thread."""

    def __init__(self, path, handler, *, greeting=None):
        self.path = Path(path)
        self.handler = handler
        self.greeting = greeting if greeting is not None else {
            'QMP': {'version': {'qemu': {'major': 11, 'minor': 1, 'micro': 3}}, 'capabilities': ['oob']}
        }
        self.commands = []
        self.error = None
        self.ready = threading.Event()
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self.thread.start()
        assert self.ready.wait(2), 'QMP test server did not start'
        return self

    def __exit__(self, exc_type, exc, tb):
        self.done.wait(3)
        self.thread.join(3)
        return False

    def _run(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn = None
        f = None
        try:
            sock.bind(str(self.path))
            sock.listen(1)
            sock.settimeout(2)
            self.ready.set()
            conn, _ = sock.accept()
            conn.settimeout(2)
            f = conn.makefile('rwb')
            _send(f, self.greeting)
            self.handler(self, f)
        except Exception as exc:  # expected for client timeout/EOF tests
            self.error = exc
        finally:
            self.done.set()
            for obj in (f, conn, sock):
                if obj is not None:
                    try:
                        obj.close()
                    except OSError:
                        pass


def test_qmp_client_handshake_commands_and_events(tmp_path):
    def handler(server, f):
        while True:
            message = _read_command(server, f)
            if message is None:
                return
            command = message.get('execute')
            if command == 'qmp_capabilities':
                _send(f, {'return': {}})
            elif command == 'query-status':
                _send(f, {'event': 'RESUME'})
                _send(f, {'return': {'status': 'running', 'running': True}})
            elif command == 'stop':
                _send(f, {'return': {}})
                _send(f, {'event': 'STOP'})
            elif command == 'cont':
                _send(f, {'return': {}})
            elif command == 'quit':
                _send(f, {'return': {}})
                return
            else:
                _send(f, {'error': {'class': 'CommandNotFound', 'desc': 'unexpected'}})

    socket_path = tmp_path / 'qmp.sock'
    with ScriptedQMP(socket_path, handler) as server:
        with QMPClient(socket_path, timeout=2) as client:
            assert 'QMP' in client.greeting
            assert client.query_status()['status'] == 'running'
            assert client.stop() == {}
            assert client.cont() == {}
            assert client.quit() == {}
    assert server.error is None
    assert [entry.get('execute') for entry in server.commands] == [
        'qmp_capabilities', 'query-status', 'stop', 'cont', 'quit',
    ]


def test_qmp_client_error_response(tmp_path):
    def handler(server, f):
        while True:
            message = _read_command(server, f)
            if message is None:
                return
            command = message.get('execute')
            if command == 'qmp_capabilities':
                _send(f, {'return': {}})
            elif command == 'query-status':
                _send(f, {'error': {'class': 'GenericError', 'desc': 'boom'}})
            else:
                _send(f, {'return': {}})

    socket_path = tmp_path / 'qmp.sock'
    with ScriptedQMP(socket_path, handler) as server:
        with QMPClient(socket_path, timeout=2) as client:
            with pytest.raises(QMPError, match='boom'):
                client.query_status()
    assert server.error is None


def test_qmp_client_eof_and_quit_allow_eof(tmp_path):
    def eof_handler(server, f):
        while True:
            message = _read_command(server, f)
            if message is None:
                return
            if message.get('execute') == 'qmp_capabilities':
                _send(f, {'return': {}})
            elif message.get('execute') == 'query-status':
                return  # close without a response

    path_a = tmp_path / 'a.sock'
    with ScriptedQMP(path_a, eof_handler) as server:
        with QMPClient(path_a, timeout=2) as client:
            with pytest.raises(QMPError, match='closed'):
                client.query_status()
    assert server.error is None

    def quit_handler(server, f):
        while True:
            message = _read_command(server, f)
            if message is None:
                return
            if message.get('execute') == 'qmp_capabilities':
                _send(f, {'return': {}})
            elif message.get('execute') == 'quit':
                return  # QEMU may exit before sending the quit response

    path_b = tmp_path / 'b.sock'
    with ScriptedQMP(path_b, quit_handler) as server:
        with QMPClient(path_b, timeout=2) as client:
            assert client.quit() is None
    assert server.error is None


def test_qmp_client_invalid_json_and_invalid_greeting(tmp_path):
    def bad_json(server, f):
        _read_command(server, f)
        f.write(b'not-json\n')
        f.flush()

    path_a = tmp_path / 'bad-json.sock'
    with ScriptedQMP(path_a, bad_json) as server:
        with pytest.raises(QMPError, match='invalid JSON'):
            QMPClient(path_a, timeout=2).connect()

    def bad_greeting(server, f):
        _read_command(server, f)

    path_b = tmp_path / 'bad-greeting.sock'
    with ScriptedQMP(path_b, bad_greeting, greeting={'hello': 'world'}) as server:
        with pytest.raises(QMPError, match='greeting'):
            QMPClient(path_b, timeout=2).connect()
    # The server handler simply ends after the client disconnects; no assertion
    # on server.error is needed for these protocol-failure cases.


def test_qmp_client_timeout_and_missing_socket(tmp_path):
    def silent(server, f):
        _read_command(server, f)
        time.sleep(0.6)

    socket_path = tmp_path / 'silent.sock'
    with ScriptedQMP(socket_path, silent) as server:
        started = time.monotonic()
        with pytest.raises(QMPError):
            QMPClient(socket_path, timeout=0.15).connect()
        assert time.monotonic() - started < 1.5

    with pytest.raises(QMPError):
        QMPClient(tmp_path / 'missing.sock', timeout=0.2).connect()
    with pytest.raises(QMPError):
        QMPClient(tmp_path / 'unused.sock', timeout=0)
    with pytest.raises(QMPError):
        QMPClient(tmp_path / 'unused.sock', timeout=True)

    # A closed client cannot issue commands.
    client = QMPClient(tmp_path / 'unused.sock')
    with pytest.raises(QMPError):
        client.execute('query-status')
