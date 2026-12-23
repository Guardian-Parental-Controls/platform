"""Tests for the screenshot timeline API, pagination, thumbnails, and live events."""

import base64
import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from src.models import (
    AgentDevice,
    DeviceScreenshot,
    DeviceScreenshotSettings,
    db,
)
from src.device.screenshot_events import (
    ScreenshotEventsHub,
    notify_screenshot_stored,
    notify_screenshots_reset,
    screenshot_events_hub,
)
from src.device.screenshots import (
    delete_all_screenshots_for_device,
    delete_screenshot,
    encode_screenshot_cursor,
    get_screenshot_by_id,
    get_screenshot_media,
    handle_screenshot_report,
    list_screenshot_timeline,
    list_screenshots_for_device,
    normalize_screenshot_report,
    parse_screenshot_timestamp,
)

_TINY_PNG = base64.b64decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=='
)


@pytest.fixture
def linux_device(db_session):
    device = AgentDevice(
        system_id='linux-timeline-1',
        status='approved',
        platform='linux',
    )
    db_session.add(device)
    db_session.commit()
    return device


@pytest.fixture
def android_device(db_session):
    device = AgentDevice(
        system_id='android-timeline-1',
        status='approved',
        platform='android',
    )
    db_session.add(device)
    db_session.commit()
    return device


def _report(
    system_id,
    *,
    screenshot_id=None,
    captured_at=None,
    username='child',
    title='Test Window',
    data=_TINY_PNG,
    mime_type='image/png',
    thumbnail=None,
    thumbnail_mime_type=None,
):
    payload = {
        'type': 'screenshot_report',
        'screenshot_id': screenshot_id or str(uuid.uuid4()),
        'linux_username': username,
        'captured_at': (captured_at or datetime.now(timezone.utc)).isoformat().replace('+00:00', 'Z'),
        'mime_type': mime_type,
        'width': 1,
        'height': 1,
        'content_hash': hashlib.sha256(data).hexdigest(),
        'active_window_title': title,
        'data_base64': base64.b64encode(data).decode('ascii'),
    }
    if thumbnail is not None:
        payload['thumbnail_base64'] = base64.b64encode(thumbnail).decode('ascii')
        payload['thumbnail_mime_type'] = thumbnail_mime_type or 'image/jpeg'
    return payload


def _login(client):
    with client.session_transaction() as session:
        session['logged_in'] = True


def _store(system_id, **kwargs):
    return handle_screenshot_report(system_id, _report(system_id, **kwargs))


def test_normalize_and_store_thumbnail(linux_device):
    sid = linux_device.system_id
    thumbnail = b'fake-thumbnail-bytes'
    result = _store(sid, thumbnail=thumbnail, thumbnail_mime_type='image/png')
    assert result['success'] is True

    screenshot = get_screenshot_by_id(result['id'])
    assert screenshot.thumbnail_data == thumbnail
    assert screenshot.thumbnail_mime_type == 'image/png'
    assert get_screenshot_media(screenshot, thumbnail=True) == (thumbnail, 'image/png')

    normalized = normalize_screenshot_report(sid, _report(sid))
    assert normalized['thumbnail_data'] is None
    assert normalized['thumbnail_mime_type'] is None


def test_normalize_thumbnail_validation(linux_device):
    sid = linux_device.system_id

    with pytest.raises(ValueError, match='thumbnail_mime_type'):
        normalize_screenshot_report(
            sid,
            _report(sid, thumbnail=b'thumb', thumbnail_mime_type='image/svg+xml'),
        )

    payload = _report(sid)
    payload['thumbnail_base64'] = 'not-base64!'
    with pytest.raises(ValueError, match='thumbnail_base64'):
        normalize_screenshot_report(sid, payload)

    oversized = _report(sid)
    oversized['thumbnail_base64'] = base64.b64encode(b'x' * (256 * 1024 + 1)).decode('ascii')
    with pytest.raises(ValueError, match='Thumbnail exceeds'):
        normalize_screenshot_report(sid, oversized)


def test_cursor_pagination_and_time_range(linux_device):
    sid = linux_device.system_id
    base = datetime.now(timezone.utc) - timedelta(minutes=30)
    ids = []
    for index in range(5):
        result = _store(
            sid,
            captured_at=base + timedelta(seconds=index * 60),
            title=f'Window {index}',
        )
        ids.append(result['id'])

    first_page = list_screenshots_for_device(sid, per_page=2)
    assert first_page['total'] == 5
    assert first_page['pages'] == 3
    assert first_page['has_more'] is True
    assert first_page['next_cursor']
    assert [item['id'] for item in first_page['items']] == [ids[4], ids[3]]

    second_page = list_screenshots_for_device(sid, per_page=2, before=first_page['next_cursor'])
    assert [item['id'] for item in second_page['items']] == [ids[2], ids[1]]
    assert second_page['has_more'] is True

    third_page = list_screenshots_for_device(sid, per_page=2, before=second_page['next_cursor'])
    assert [item['id'] for item in third_page['items']] == [ids[0]]
    assert third_page['has_more'] is False
    assert third_page['next_cursor'] is None

    offset_page = list_screenshots_for_device(sid, page=2, per_page=2)
    assert [item['id'] for item in offset_page['items']] == [ids[2], ids[1]]

    cursor_item = list_screenshots_for_device(sid, per_page=5)['items'][3]
    after_cursor = encode_screenshot_cursor(
        parse_screenshot_timestamp(cursor_item['captured_at']),
        cursor_item['id'],
    )
    newer = list_screenshots_for_device(sid, per_page=2, after=after_cursor)
    assert [item['id'] for item in newer['items']] == [ids[2], ids[3]]
    assert newer['has_more'] is True
    final_newer = list_screenshots_for_device(sid, per_page=2, after=newer['next_cursor'])
    assert [item['id'] for item in final_newer['items']] == [ids[4]]
    assert final_newer['has_more'] is False

    filtered = list_screenshots_for_device(
        sid,
        start=base + timedelta(seconds=60),
        end=base + timedelta(seconds=180),
    )
    assert filtered['total'] == 3
    assert [item['id'] for item in filtered['items']] == [ids[3], ids[2], ids[1]]

    with pytest.raises(ValueError, match='from must not be after to'):
        list_screenshots_for_device(sid, start=base + timedelta(minutes=5), end=base)
    with pytest.raises(ValueError, match='cannot be combined'):
        list_screenshots_for_device(sid, before=first_page['next_cursor'], after=after_cursor)
    with pytest.raises(ValueError, match='Invalid screenshot cursor'):
        list_screenshots_for_device(sid, before='not-valid')


def test_timeline_bucketing_and_range(linux_device):
    sid = linux_device.system_id
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    base = now - timedelta(minutes=now.minute % 5 + 10)
    first = _store(sid, captured_at=base + timedelta(seconds=10))
    second = _store(sid, captured_at=base + timedelta(seconds=40))
    third = _store(sid, captured_at=base + timedelta(minutes=5, seconds=5))

    timeline = list_screenshot_timeline(sid)
    assert timeline['total'] == 3
    assert timeline['bucket_seconds'] == 60
    assert len(timeline['buckets']) == 2
    assert timeline['buckets'][0]['count'] == 2
    assert timeline['buckets'][0]['first_id'] == first['id']
    assert timeline['buckets'][0]['last_id'] == second['id']
    assert timeline['buckets'][1]['count'] == 1
    assert timeline['buckets'][1]['first_id'] == third['id']
    assert timeline['min_captured_at']
    assert timeline['max_captured_at']

    five_minute = list_screenshot_timeline(sid, bucket_seconds=300)
    assert five_minute['bucket_seconds'] == 300
    assert [bucket['count'] for bucket in five_minute['buckets']] == [2, 1]
    assert all(
        parse_screenshot_timestamp(bucket['start']).timestamp() % 300 == 0
        for bucket in five_minute['buckets']
    )

    limited = list_screenshot_timeline(
        sid,
        start=base,
        end=base + timedelta(minutes=2),
    )
    assert limited['total'] == 2
    assert len(limited['buckets']) == 1
    assert limited['buckets'][0]['count'] == 2

    delete_all_screenshots_for_device(sid)
    empty = list_screenshot_timeline(sid)
    assert empty['total'] == 0
    assert empty['buckets'] == []
    assert empty['min_captured_at'] is None
    assert empty['max_captured_at'] is None


def test_screenshot_events_hub_and_bounded_queue():
    hub = ScreenshotEventsHub()
    queue = hub.subscribe('device-a')
    assert hub.subscriber_count('device-a') == 1
    hub.publish('device-a', {'type': 'reset', 'reason': 'one'})
    assert queue.get_nowait()['reason'] == 'one'
    hub.unsubscribe('device-a', queue)
    assert hub.subscriber_count('device-a') == 0

    queue = hub.subscribe('device-b')
    for index in range(105):
        hub.publish('device-b', {'type': 'reset', 'reason': str(index)})
    drained = [queue.get_nowait() for _ in range(100)]
    assert drained[0]['reason'] == '5'
    assert drained[-1]['reason'] == '104'
    hub.unsubscribe('device-b', queue)


def test_notifications_emitted_for_store_delete_and_prune(linux_device):
    sid = linux_device.system_id
    queue = screenshot_events_hub.subscribe(sid)
    try:
        first = _store(sid)
        event = queue.get_nowait()
        assert event['type'] == 'screenshot'
        assert event['reason'] == 'stored'
        assert event['screenshot']['id'] == first['id']
        assert event['screenshot']['active_window_title'] == 'Test Window'

        screenshot = get_screenshot_by_id(first['id'])
        delete_screenshot(screenshot)
        event = queue.get_nowait()
        assert event['type'] == 'reset'
        assert event['reason'] == 'deleted'

        second = _store(sid)
        assert queue.get_nowait()['type'] == 'screenshot'
        assert delete_all_screenshots_for_device(sid) == 1
        event = queue.get_nowait()
        assert event['type'] == 'reset'
        assert event['reason'] == 'cleared'

        settings = DeviceScreenshotSettings(
            system_id=sid,
            enabled=False,
            interval_seconds=300,
            retention_hours=24,
        )
        db.session.add(settings)
        db.session.commit()
        stale = _report(
            sid,
            screenshot_id=str(uuid.uuid4()),
            captured_at=datetime.now(timezone.utc) - timedelta(hours=48),
        )
        # Insert a stale row directly so handling the fresh report triggers pruning.
        stale_payload = normalize_screenshot_report(sid, stale)
        db.session.add(DeviceScreenshot(**stale_payload))
        db.session.commit()
        _store(sid)
        event_types = []
        while not queue.empty():
            event_types.append(queue.get_nowait())
        assert [event['type'] for event in event_types] == ['screenshot', 'reset']
        assert event_types[1]['reason'] == 'pruned'
    finally:
        screenshot_events_hub.unsubscribe(sid, queue)


def test_screenshot_api_timeline_thumbnails_and_errors(client, linux_device, android_device):
    sid = linux_device.system_id
    thumbnail = b'thumbnail-png-bytes'
    with_thumb = _store(sid, thumbnail=thumbnail, thumbnail_mime_type='image/png')
    without_thumb = _store(sid)
    _store(sid)

    unauthenticated = client.get(f'/api/devices/{sid}/screenshots/timeline')
    assert unauthenticated.status_code == 401

    _login(client)

    listing = client.get(f'/api/devices/{sid}/screenshots?per_page=2')
    assert listing.status_code == 200
    listing_data = listing.get_json()
    assert listing_data['success'] is True
    assert len(listing_data['items']) == 2
    assert listing_data['has_more'] is True
    assert listing_data['next_cursor']
    assert 'data' not in listing_data['items'][0]

    next_page = client.get(
        f'/api/devices/{sid}/screenshots?per_page=2&before={listing_data["next_cursor"]}'
    )
    assert next_page.status_code == 200
    assert len(next_page.get_json()['items']) == 1

    assert client.get(f'/api/devices/{sid}/screenshots?per_page=nope').status_code == 400
    assert client.get(f'/api/devices/{sid}/screenshots?from=bad-time').status_code == 400
    assert client.get(f'/api/devices/{sid}/screenshots?before=bad-cursor').status_code == 400
    assert client.get(f'/api/devices/{sid}/screenshots?before=a&after=b').status_code == 400

    timeline = client.get(f'/api/devices/{sid}/screenshots/timeline')
    assert timeline.status_code == 200
    timeline_data = timeline.get_json()
    assert timeline_data['success'] is True
    assert timeline_data['total'] == 3
    assert timeline_data['bucket_seconds'] >= 60
    assert sum(bucket['count'] for bucket in timeline_data['buckets']) == 3
    assert client.get(
        f'/api/devices/{sid}/screenshots/timeline?bucket_seconds=abc'
    ).status_code == 400
    assert client.get(
        f'/api/devices/{sid}/screenshots/timeline?from=2026-01-02&to=2026-01-01'
    ).status_code == 400
    assert client.get(
        f'/api/devices/{android_device.system_id}/screenshots/timeline'
    ).status_code == 400

    thumb_response = client.get(f'/api/screenshots/{with_thumb["id"]}/thumbnail')
    assert thumb_response.status_code == 200
    assert thumb_response.data == thumbnail
    assert thumb_response.mimetype == 'image/png'
    assert thumb_response.headers.get('ETag')
    assert 'private' in thumb_response.headers.get('Cache-Control', '')

    fallback_response = client.get(f'/api/screenshots/{without_thumb["id"]}/thumbnail')
    assert fallback_response.status_code == 200
    assert fallback_response.data == _TINY_PNG
    assert fallback_response.mimetype == 'image/png'

    full_response = client.get(f"/api/screenshots/{with_thumb['id']}")
    assert full_response.status_code == 200
    assert full_response.data == _TINY_PNG
    assert full_response.headers.get('ETag')
    assert 'private' in full_response.headers.get('Cache-Control', '')
    assert client.get('/api/screenshots/999999/thumbnail').status_code == 404

    events_response = client.get(
        f'/api/devices/{sid}/screenshots/events',
        buffered=False,
    )
    assert events_response.status_code == 200
    assert events_response.mimetype == 'text/event-stream'
    first_chunk = next(events_response.response)
    assert b'event: ready' in first_chunk
    events_response.close()
