"""Minimal stdlib QMP client for QEMU's Unix-domain monitor socket."""

from __future__ import annotations

import json
import socket

from .errors import QMPError

MAX_LINE_BYTES = 1024 * 1024


class QMPClient:
    """One QMP connection with handshake, events/errors and timeouts handled.

    Use as a context manager or call :meth:`connect` / :meth:`close` explicitly.
    """

    def __init__(self, socket_path, *, timeout=5.0):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise QMPError('QMP timeout must be a positive number.')
        self.socket_path = str(socket_path)
        self.timeout = float(timeout)
        self._socket = None
        self._reader = None
        self._greeting = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    @property
    def greeting(self):
        return self._greeting

    def connect(self):
        if self._socket is not None:
            return self
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
        except (OSError, socket.timeout) as exc:
            sock.close()
            raise QMPError(f'Could not connect to QMP socket: {exc}') from exc
        self._socket = sock
        try:
            self._reader = sock.makefile('rb')
            greeting = self._read_message()
        except Exception:
            self.close()
            raise
        if not isinstance(greeting, dict) or 'QMP' not in greeting:
            self.close()
            raise QMPError('QMP server did not send a valid greeting.')
        self._greeting = greeting
        try:
            self.execute('qmp_capabilities')
        except Exception:
            self.close()
            raise
        return self

    def close(self):
        reader, sock = self._reader, self._socket
        self._reader = None
        self._socket = None
        if reader is not None:
            try:
                reader.close()
            except OSError:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _read_message(self):
        if self._reader is None:
            raise QMPError('QMP connection is not open.')
        try:
            line = self._reader.readline(MAX_LINE_BYTES + 1)
        except (OSError, socket.timeout, TimeoutError) as exc:
            raise QMPError('Timed out or failed while reading from QMP.') from exc
        if not line:
            raise QMPError('QMP connection closed unexpectedly.')
        if len(line) > MAX_LINE_BYTES or not line.endswith(b'\n'):
            raise QMPError('QMP message was too large or incomplete.')
        try:
            message = json.loads(line.decode('utf-8'))
        except (UnicodeDecodeError, ValueError) as exc:
            raise QMPError('QMP server sent invalid JSON.') from exc
        if not isinstance(message, dict):
            raise QMPError('QMP message must be a JSON object.')
        return message

    def _write_message(self, payload):
        if self._socket is None:
            raise QMPError('QMP connection is not open.')
        data = (json.dumps(payload, separators=(',', ':')) + '\n').encode('utf-8')
        try:
            self._socket.sendall(data)
        except (OSError, socket.timeout, TimeoutError) as exc:
            raise QMPError('Failed while writing to QMP.') from exc

    def execute(self, command, arguments=None, *, allow_eof=False):
        if not isinstance(command, str) or not command:
            raise QMPError('QMP command must be a non-empty string.')
        request = {'execute': command}
        if arguments is not None:
            if not isinstance(arguments, dict):
                raise QMPError('QMP arguments must be a dictionary.')
            request['arguments'] = arguments
        if self._socket is None:
            raise QMPError('QMP connection is not open.')
        self._write_message(request)
        while True:
            try:
                message = self._read_message()
            except QMPError:
                if allow_eof:
                    return None
                raise
            if 'event' in message:
                continue
            if 'error' in message:
                error = message.get('error')
                if isinstance(error, dict):
                    detail = error.get('desc') or error.get('class') or 'unknown QMP error'
                else:
                    detail = str(error)
                raise QMPError(f'QMP command {command!r} failed: {detail}')
            if 'return' in message:
                return message['return']
            # Ignore unrelated asynchronous messages, but keep waiting for the
            # matching command response until EOF or timeout.

    def query_status(self):
        result = self.execute('query-status')
        if not isinstance(result, dict):
            raise QMPError('QMP query-status returned an invalid response.')
        return result

    def stop(self):
        return self.execute('stop')

    def cont(self):
        return self.execute('cont')

    def quit(self):
        return self.execute('quit', allow_eof=True)
