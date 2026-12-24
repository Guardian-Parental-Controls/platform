"""Loopback WebSocket-to-RFB display bridge (standard library only).

The viewer never accepts an arbitrary host or port from the browser. It only
connects to the configured loopback RFB/VNC TCP endpoint, and only after a
single-use WebSocket token exchanged by an authenticated viewer session has
been consumed. This is real framing, not a full remote-desktop implementation:
RFB protocol handling lives in the child-facing browser page.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import secrets
import select
import socket
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
MAX_FRAME_SIZE = 1024 * 1024
WS_TOKEN_TTL = 60.0
LAUNCH_DISPLAY_TOKEN_TTL = 300.0
MAX_WS_TOKEN_LENGTH = 256

OP_CONTINUATION = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA
CONTROL_OPCODES = {OP_CLOSE, OP_PING, OP_PONG}
DATA_OPCODES = {OP_CONTINUATION, OP_TEXT, OP_BINARY}
VALID_OPCODES = DATA_OPCODES | CONTROL_OPCODES


class WebSocketProtocolError(Exception):
    def __init__(self, message, *, close_code=1002):
        super().__init__(message)
        self.message = message
        self.close_code = close_code


@dataclass(frozen=True)
class Frame:
    fin: bool
    opcode: int
    payload: bytes
    masked: bool


def accept_key(key):
    digest = hashlib.sha1((key + WS_GUID).encode('ascii')).digest()
    return base64.b64encode(digest).decode('ascii')


def is_valid_websocket_key(value):
    if not isinstance(value, str):
        return False
    value = value.strip()
    if not value or len(value) > 64:
        return False
    try:
        decoded = base64.b64decode(value.encode('ascii'), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return False
    return len(decoded) == 16


def origin_matches_host(origin, host):
    """Allow an absent Origin (non-browser client) or an exact same-origin one."""
    if origin is None or not str(origin).strip():
        return True
    if not isinstance(host, str) or not host.strip():
        return False
    try:
        parsed_origin = urllib.parse.urlsplit(str(origin).strip())
        if parsed_origin.scheme != 'http' or not parsed_origin.hostname:
            return False
        if parsed_origin.username or parsed_origin.password or parsed_origin.path not in {'', '/'}:
            return False
        parsed_host = urllib.parse.urlsplit('http://' + host.strip())
        if not parsed_host.hostname:
            return False
        if parsed_origin.hostname.lower() != parsed_host.hostname.lower():
            return False
        origin_port = parsed_origin.port
        if origin_port is None:
            origin_port = 80
        host_port = parsed_host.port
        if host_port is None:
            host_port = 80
        return origin_port == host_port
    except ValueError:
        return False


def encode_frame(opcode, payload=b'', *, fin=True, masked=False, mask_key=None):
    if opcode not in VALID_OPCODES:
        raise ValueError('Unsupported WebSocket opcode.')
    if opcode in CONTROL_OPCODES and (not fin or len(payload) > 125):
        raise ValueError('Control frames must be final and at most 125 bytes.')
    if len(payload) > MAX_FRAME_SIZE:
        raise ValueError('WebSocket frame is too large.')
    first = (0x80 if fin else 0) | opcode
    length = len(payload)
    second = 0x80 if masked else 0
    header = bytearray([first])
    if length <= 125:
        header.append(second | length)
    elif length <= 65535:
        header.append(second | 126)
        header.extend(struct.pack('!H', length))
    else:
        header.append(second | 127)
        header.extend(struct.pack('!Q', length))
    if not masked:
        return bytes(header) + bytes(payload)
    if mask_key is None:
        mask_key = os.urandom(4)
    if len(mask_key) != 4:
        raise ValueError('Mask key must be four bytes.')
    header.extend(mask_key)
    masked_payload = bytes(byte ^ mask_key[index & 3] for index, byte in enumerate(payload))
    return bytes(header) + masked_payload


class WebSocketFrameDecoder:
    """Incremental RFC6455 frame decoder for client-to-server frames."""

    def __init__(self, *, require_mask=True, max_frame_size=MAX_FRAME_SIZE):
        self.require_mask = require_mask
        self.max_frame_size = max_frame_size
        self._buffer = bytearray()

    @property
    def buffered_bytes(self):
        return len(self._buffer)

    def feed(self, data):
        if data:
            self._buffer.extend(data)
        frames = []
        while True:
            frame = self._decode_one()
            if frame is None:
                return frames
            frames.append(frame)

    def _decode_one(self):
        buffer = self._buffer
        if len(buffer) < 2:
            return None
        first, second = buffer[0], buffer[1]
        fin = bool(first & 0x80)
        if first & 0x70:
            raise WebSocketProtocolError('Reserved WebSocket bits must be zero.')
        opcode = first & 0x0F
        if opcode not in VALID_OPCODES:
            raise WebSocketProtocolError('Unsupported WebSocket opcode.')
        masked = bool(second & 0x80)
        if self.require_mask and not masked:
            raise WebSocketProtocolError('Client WebSocket frames must be masked.')
        length = second & 0x7F
        offset = 2
        if length == 126:
            if len(buffer) < 4:
                return None
            length = struct.unpack('!H', buffer[2:4])[0]
            if length < 126:
                raise WebSocketProtocolError('Non-minimal WebSocket length encoding.')
            offset = 4
        elif length == 127:
            if len(buffer) < 10:
                return None
            length = struct.unpack('!Q', buffer[2:10])[0]
            if length < 65536 or length & (1 << 63):
                raise WebSocketProtocolError('Invalid WebSocket length encoding.')
            offset = 10
        if opcode in CONTROL_OPCODES:
            if not fin:
                raise WebSocketProtocolError('Control frames must not be fragmented.')
            if length > 125:
                raise WebSocketProtocolError('Control frame is too long.')
        if length > self.max_frame_size:
            raise WebSocketProtocolError('WebSocket frame is too large.', close_code=1009)
        mask_key = None
        if masked:
            if len(buffer) < offset + 4:
                return None
            mask_key = bytes(buffer[offset:offset + 4])
            offset += 4
        total = offset + length
        if len(buffer) < total:
            return None
        payload = bytes(buffer[offset:total])
        del buffer[:total]
        if masked:
            payload = bytes(byte ^ mask_key[index & 3] for index, byte in enumerate(payload))
        return Frame(fin=fin, opcode=opcode, payload=payload, masked=masked)


class OneTimeTokenStore:
    """In-memory single-use tokens with a short monotonic lifetime."""

    def __init__(self, ttl=WS_TOKEN_TTL, *, clock=time.monotonic):
        self.ttl = float(ttl)
        self._clock = clock
        self._lock = threading.Lock()
        self._tokens = {}

    def issue(self):
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._prune(now)
            self._tokens[token] = now + self.ttl
        return token

    def consume(self, token):
        if not isinstance(token, str) or not token or len(token) > MAX_WS_TOKEN_LENGTH:
            return False
        now = self._clock()
        with self._lock:
            expires = self._tokens.pop(token, None)
            self._prune(now)
        return expires is not None and now <= expires

    def _prune(self, now):
        expired = [key for key, expires in self._tokens.items() if expires < now]
        for key in expired:
            self._tokens.pop(key, None)


class LaunchDisplayTokenSlot:
    """One bounded launch-link display token slot, consumed once."""

    def __init__(self, ttl=LAUNCH_DISPLAY_TOKEN_TTL, *, clock=time.monotonic):
        self.ttl = float(ttl)
        self._clock = clock
        self._lock = threading.Lock()
        self._entry = None

    def set(self, token):
        now = self._clock()
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=self.ttl)
        with self._lock:
            self._entry = (token, now + self.ttl, expires_at)
        return expires_at.isoformat()

    def consume(self):
        now = self._clock()
        with self._lock:
            entry = self._entry
            self._entry = None
        if entry is None:
            return None
        token, expires, expires_at = entry
        if now > expires:
            return None
        return token, expires_at.isoformat()

    def clear(self):
        with self._lock:
            self._entry = None


class WebSocketBridge:
    """Relay one upgraded WebSocket connection to one TCP display socket."""

    def __init__(
        self,
        client_sock,
        tcp_sock,
        *,
        idle_timeout=300.0,
        max_message_size=MAX_FRAME_SIZE,
        max_frame_size=MAX_FRAME_SIZE,
    ):
        self.client_sock = client_sock
        self.tcp_sock = tcp_sock
        self.idle_timeout = float(idle_timeout)
        self.max_message_size = int(max_message_size)
        self.max_frame_size = int(max_frame_size)
        self._stop = threading.Event()
        self._send_lock = threading.Lock()
        self._close_sent = False

    def _send(self, opcode, payload=b''):
        frame = encode_frame(opcode, payload, fin=True, masked=False)
        with self._send_lock:
            if self._close_sent:
                return False
            try:
                self.client_sock.sendall(frame)
                return True
            except OSError:
                self._stop.set()
                return False

    def _send_close_payload(self, payload=b''):
        payload = payload[:125]
        with self._send_lock:
            if self._close_sent:
                return
            self._close_sent = True
            try:
                self.client_sock.sendall(encode_frame(OP_CLOSE, payload, fin=True, masked=False))
            except OSError:
                pass
            self._stop.set()

    def _send_close(self, code, reason=b''):
        reason = reason[:123]
        self._send_close_payload(struct.pack('!H', int(code)) + reason)

    def _shutdown(self, sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def run(self):
        last_activity = [time.monotonic()]
        try:
            self.tcp_sock.settimeout(0.25)
        except OSError:
            pass
        reader = threading.Thread(target=self._tcp_reader, args=(last_activity,), daemon=True)
        reader.start()
        decoder = WebSocketFrameDecoder(
            require_mask=True,
            max_frame_size=self.max_frame_size,
        )
        fragments = bytearray()
        fragmented = False
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                idle_for = now - last_activity[0]
                if idle_for >= self.idle_timeout:
                    self._send_close(1001, b'idle timeout')
                    break
                wait = min(0.25, max(0.01, self.idle_timeout - idle_for))
                try:
                    readable, _, _ = select.select([self.client_sock], [], [], wait)
                except (OSError, ValueError):
                    break
                if not readable:
                    continue
                try:
                    incoming = self.client_sock.recv(65536)
                except (BlockingIOError, socket.timeout):
                    continue
                except OSError:
                    break
                if not incoming:
                    break
                last_activity[0] = time.monotonic()
                try:
                    frames = decoder.feed(incoming)
                except WebSocketProtocolError as exc:
                    self._send_close(exc.close_code, str(exc.message).encode('utf-8', 'replace'))
                    break
                for frame in frames:
                    if self._stop.is_set():
                        break
                    last_activity[0] = time.monotonic()
                    if frame.opcode == OP_CLOSE:
                        if len(frame.payload) == 1:
                            self._send_close(1002, b'invalid close frame')
                        else:
                            self._send_close_payload(frame.payload[:125])
                        break
                    if frame.opcode == OP_PING:
                        self._send(OP_PONG, frame.payload)
                        continue
                    if frame.opcode == OP_PONG:
                        continue
                    if frame.opcode == OP_TEXT:
                        self._send_close(1003, b'binary frames required')
                        break
                    if frame.opcode == OP_BINARY:
                        if fragmented:
                            self._send_close(1002, b'interleaved data frame')
                            break
                        if frame.fin:
                            if not self._forward_payload(frame.payload):
                                break
                        else:
                            fragmented = True
                            fragments = bytearray(frame.payload)
                            if len(fragments) > self.max_message_size:
                                self._send_close(1009, b'message too large')
                                break
                        continue
                    if frame.opcode == OP_CONTINUATION:
                        if not fragmented:
                            self._send_close(1002, b'unexpected continuation')
                            break
                        fragments.extend(frame.payload)
                        if len(fragments) > self.max_message_size:
                            self._send_close(1009, b'message too large')
                            break
                        if frame.fin:
                            fragmented = False
                            payload = bytes(fragments)
                            fragments.clear()
                            if not self._forward_payload(payload):
                                break
                        continue
        finally:
            self._stop.set()
            self._shutdown(self.tcp_sock)
            try:
                self.tcp_sock.close()
            except OSError:
                pass
            reader.join(timeout=1.0)
            self._shutdown(self.client_sock)

    def _forward_payload(self, payload):
        if not payload:
            return True
        if len(payload) > self.max_message_size:
            self._send_close(1009, b'message too large')
            return False
        try:
            self.tcp_sock.sendall(payload)
            return True
        except OSError:
            self._send_close(1011, b'display connection closed')
            return False

    def _tcp_reader(self, last_activity):
        while not self._stop.is_set():
            try:
                data = self.tcp_sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            last_activity[0] = time.monotonic()
            if not self._send(OP_BINARY, data):
                break
        if not self._stop.is_set():
            self._send_close(1000, b'')
            self._shutdown(self.client_sock)
