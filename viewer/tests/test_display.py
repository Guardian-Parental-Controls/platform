import struct

import pytest

from guardian_viewer.display import (
    OP_BINARY,
    OP_CLOSE,
    OP_PING,
    OP_PONG,
    Frame,
    LaunchDisplayTokenSlot,
    OneTimeTokenStore,
    WebSocketFrameDecoder,
    WebSocketProtocolError,
    accept_key,
    encode_frame,
    is_valid_websocket_key,
    origin_matches_host,
)


def test_accept_key_matches_rfc_example():
    assert accept_key('dGhlIHNhbXBsZSBub25jZQ==') == 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='


def test_websocket_key_validation():
    assert is_valid_websocket_key('dGhlIHNhbXBsZSBub25jZQ==')
    for bad in ['', 'abc', 'not base64!', 'AAAA', None, 3, 'A' * 200]:
        assert not is_valid_websocket_key(bad)


def test_origin_matching_allows_absent_or_same_origin_only():
    assert origin_matches_host(None, '127.0.0.1:5180')
    assert origin_matches_host('', '127.0.0.1:5180')
    assert origin_matches_host('http://127.0.0.1:5180', '127.0.0.1:5180')
    assert origin_matches_host('http://127.0.0.1', '127.0.0.1:80')
    assert not origin_matches_host('http://127.0.0.1:5181', '127.0.0.1:5180')
    assert not origin_matches_host('http://localhost:5180', '127.0.0.1:5180')
    assert not origin_matches_host('http://evil.example:5180', '127.0.0.1:5180')
    assert not origin_matches_host('null', '127.0.0.1:5180')
    assert not origin_matches_host('https://127.0.0.1:5180', '127.0.0.1:5180')
    assert not origin_matches_host('http://127.0.0.1:5180', '')


@pytest.mark.parametrize('payload', [b'', b'x', b'a' * 125, b'b' * 126, b'c' * 70000])
def test_frame_codec_roundtrip_lengths_and_masking(payload):
    masked = encode_frame(OP_BINARY, payload, masked=True, mask_key=b'\x01\x02\x03\x04')
    assert masked[1] & 0x80
    frames = WebSocketFrameDecoder().feed(masked)
    assert frames == [Frame(fin=True, opcode=OP_BINARY, payload=payload, masked=True)]

    unmasked = encode_frame(OP_BINARY, payload, masked=False)
    assert not (unmasked[1] & 0x80)
    frames = WebSocketFrameDecoder(require_mask=False).feed(unmasked)
    assert frames == [Frame(fin=True, opcode=OP_BINARY, payload=payload, masked=False)]


def test_frame_decoder_handles_partial_and_multiple_frames():
    first = encode_frame(OP_BINARY, b'hello', masked=True, mask_key=b'abcd')
    second = encode_frame(OP_PING, b'p', masked=True, mask_key=b'wxyz')
    decoder = WebSocketFrameDecoder()
    frames = []
    for byte in first + second:
        frames.extend(decoder.feed(bytes([byte])))
    assert [frame.opcode for frame in frames] == [OP_BINARY, OP_PING]
    assert frames[0].payload == b'hello'
    assert frames[1].payload == b'p'


def test_frame_decoder_rejects_unmasked_client_frames():
    decoder = WebSocketFrameDecoder()
    with pytest.raises(WebSocketProtocolError) as captured:
        decoder.feed(encode_frame(OP_BINARY, b'hi', masked=False))
    assert captured.value.close_code == 1002


def test_frame_decoder_rejects_protocol_violations():
    zero_mask = b'\x00\x00\x00\x00'
    bad_frames = [
        bytes([0xC2, 0x80]) + zero_mask,  # RSV1 set
        bytes([0x83, 0x80]) + zero_mask,  # invalid opcode
        bytes([0x09, 0x80]) + zero_mask,  # fragmented control frame
        bytes([0x89, 0x80 | 126, 0, 126]) + zero_mask + b'x' * 126,  # control too long
        bytes([0x82, 0x80 | 126, 0, 5]) + zero_mask + b'x' * 5,  # non-minimal length
        bytes([0x82, 0x80 | 127]) + struct.pack('!Q', 1 << 63) + zero_mask,  # 64-bit length MSB
    ]
    for raw in bad_frames:
        with pytest.raises(WebSocketProtocolError):
            WebSocketFrameDecoder().feed(raw)


def test_frame_decoder_enforces_max_frame_size():
    payload = encode_frame(OP_BINARY, b'x' * 11, masked=True, mask_key=b'\x01\x02\x03\x04')
    with pytest.raises(WebSocketProtocolError) as captured:
        WebSocketFrameDecoder(max_frame_size=10).feed(payload)
    assert captured.value.close_code == 1009


def test_one_time_token_store_is_single_use_and_expires():
    now = [100.0]
    store = OneTimeTokenStore(ttl=60, clock=lambda: now[0])
    token = store.issue()
    assert store.consume(token)
    assert not store.consume(token)

    expired = store.issue()
    now[0] += 61
    assert not store.consume(expired)

    other = store.issue()
    now[0] += 30
    assert store.consume(other)


def test_launch_display_token_slot_is_bounded_and_single_use():
    now = [10.0]
    slot = LaunchDisplayTokenSlot(ttl=5, clock=lambda: now[0])
    expires_at = slot.set('gws_dsp_first')
    assert 'T' in expires_at
    second_expires_at = slot.set('gws_dsp_second')
    assert 'T' in second_expires_at
    captured = slot.consume()
    assert captured == ('gws_dsp_second', second_expires_at)
    assert slot.consume() is None

    slot.set('gws_dsp_expired')
    now[0] += 6
    assert slot.consume() is None
