"""Storage and retrieval for agent desktop screenshot history."""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import math
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, asc, desc, func, or_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import load_only

from src.models import AgentDevice, DeviceScreenshotSettings, DeviceScreenshot, db

_LOGGER = logging.getLogger(__name__)

MAX_SCREENSHOT_BYTES = 2 * 1024 * 1024
MAX_THUMBNAIL_BYTES = 256 * 1024
ALLOWED_MIME_TYPES = {'image/jpeg', 'image/png'}
SHA256_HEX_RE = re.compile(r'^[a-f0-9]{64}$')
SCREENSHOT_ID_RE = re.compile(r'^[a-f0-9-]{36}$', re.IGNORECASE)

MAX_TIMELINE_BUCKETS = 400
TIMELINE_BUCKET_STEPS = (
    60,
    300,
    900,
    1800,
    3600,
    7200,
    14400,
    21600,
    43200,
    86400,
)

_SUMMARY_COLUMNS = (
    DeviceScreenshot.id,
    DeviceScreenshot.system_id,
    DeviceScreenshot.screenshot_id,
    DeviceScreenshot.linux_username,
    DeviceScreenshot.captured_at,
    DeviceScreenshot.mime_type,
    DeviceScreenshot.width,
    DeviceScreenshot.height,
    DeviceScreenshot.content_hash,
    DeviceScreenshot.active_window_title,
)


def _normalize_linux_username(value):
    if value is None:
        return None
    username = str(value).strip()
    if not username:
        return None
    if len(username) > 80:
        raise ValueError('linux_username exceeds maximum length of 80')
    return username


def _as_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso_utc(value):
    value = _as_utc(value)
    return value.isoformat() if value else None


def parse_screenshot_timestamp(value, field_name='captured_at'):
    if not isinstance(value, str):
        raise ValueError(f'{field_name} must be an ISO-8601 string')

    normalized = value.strip()
    if not normalized:
        raise ValueError(f'{field_name} must not be empty')

    if normalized.endswith('Z'):
        normalized = normalized[:-1] + '+00:00'

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f'{field_name} must be a valid ISO-8601 timestamp') from exc

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed


def _coerce_datetime(value, field_name):
    if value is None:
        return None
    if isinstance(value, datetime):
        return _as_utc(value)
    return parse_screenshot_timestamp(value, field_name=field_name)


def _decode_image_data(data_base64: str) -> bytes:
    if not isinstance(data_base64, str) or not data_base64.strip():
        raise ValueError('data_base64 is required')
    try:
        decoded = base64.b64decode(data_base64, validate=True)
    except (TypeError, ValueError, binascii.Error) as exc:
        raise ValueError('data_base64 must be valid base64') from exc
    if not decoded:
        raise ValueError('Screenshot payload is empty')
    if len(decoded) > MAX_SCREENSHOT_BYTES:
        raise ValueError(f'Screenshot exceeds maximum size of {MAX_SCREENSHOT_BYTES} bytes')
    return decoded


def _decode_thumbnail_data(data_base64):
    if data_base64 is None:
        return None
    if not isinstance(data_base64, str) or not data_base64.strip():
        return None
    try:
        decoded = base64.b64decode(data_base64, validate=True)
    except (TypeError, ValueError, binascii.Error) as exc:
        raise ValueError('thumbnail_base64 must be valid base64') from exc
    if not decoded:
        return None
    if len(decoded) > MAX_THUMBNAIL_BYTES:
        raise ValueError(f'Thumbnail exceeds maximum size of {MAX_THUMBNAIL_BYTES} bytes')
    return decoded


def normalize_screenshot_report(system_id: str, payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValueError('screenshot report must be an object')

    screenshot_id = (payload.get('screenshot_id') or '').strip()
    if not screenshot_id or len(screenshot_id) > 64:
        raise ValueError('screenshot_id is required')
    if not SCREENSHOT_ID_RE.match(screenshot_id):
        raise ValueError('screenshot_id must be a UUID string')

    mime_type = (payload.get('mime_type') or 'image/jpeg').strip().lower()
    if mime_type not in ALLOWED_MIME_TYPES:
        raise ValueError('mime_type must be image/jpeg or image/png')

    captured_at = parse_screenshot_timestamp(payload.get('captured_at'))
    linux_username = _normalize_linux_username(payload.get('linux_username'))
    image_bytes = _decode_image_data(payload.get('data_base64'))

    content_hash = hashlib.sha256(image_bytes).hexdigest()
    reported_hash = (payload.get('content_hash') or '').strip().lower()
    if reported_hash and reported_hash != content_hash:
        raise ValueError('content_hash does not match screenshot data')

    thumbnail_data = _decode_thumbnail_data(payload.get('thumbnail_base64'))
    thumbnail_mime_type = None
    if thumbnail_data is not None:
        thumbnail_mime_type = (
            (payload.get('thumbnail_mime_type') or 'image/jpeg').strip().lower()
        )
        if thumbnail_mime_type not in ALLOWED_MIME_TYPES:
            raise ValueError('thumbnail_mime_type must be image/jpeg or image/png')

    width = payload.get('width')
    height = payload.get('height')
    if width is not None:
        width = int(width)
        if width <= 0 or width > 10000:
            raise ValueError('width is out of range')
    if height is not None:
        height = int(height)
        if height <= 0 or height > 10000:
            raise ValueError('height is out of range')

    active_window_title = payload.get('active_window_title')
    if active_window_title is not None:
        active_window_title = str(active_window_title).strip()[:255] or None

    return {
        'system_id': system_id,
        'screenshot_id': screenshot_id,
        'linux_username': linux_username,
        'captured_at': captured_at,
        'mime_type': mime_type,
        'width': width,
        'height': height,
        'content_hash': content_hash,
        'active_window_title': active_window_title,
        'data': image_bytes,
        'thumbnail_data': thumbnail_data,
        'thumbnail_mime_type': thumbnail_mime_type,
    }


def prune_expired_screenshots(system_id: str, retention_hours: int) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max(retention_hours, 1))
    deleted = (
        DeviceScreenshot.query.filter(
            DeviceScreenshot.system_id == system_id,
            DeviceScreenshot.captured_at < cutoff,
        )
        .delete(synchronize_session=False)
    )
    return deleted


def handle_screenshot_report(system_id: str, payload: dict) -> dict:
    device = AgentDevice.query.get(system_id)
    if device is None:
        raise ValueError('Unknown device')

    normalized = normalize_screenshot_report(system_id, payload)
    existing = DeviceScreenshot.query.filter_by(
        system_id=system_id,
        screenshot_id=normalized['screenshot_id'],
    ).first()
    if existing is not None:
        return {
            'success': True,
            'duplicate': True,
            'screenshot_id': existing.screenshot_id,
        }

    screenshot = DeviceScreenshot(**normalized)
    db.session.add(screenshot)

    retention_hours = DeviceScreenshotSettings.DEFAULT_RETENTION_HOURS
    if device.screenshot_settings is not None:
        retention_hours = device.screenshot_settings.retention_hours
    pruned = prune_expired_screenshots(system_id, retention_hours)

    try:
        db.session.flush()
        summary = screenshot.to_summary_dict()
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _LOGGER.error('Failed to store screenshot for %s: %s', system_id, exc)
        raise

    from src.device.screenshot_events import (
        notify_screenshot_stored,
        notify_screenshots_reset,
    )

    notify_screenshot_stored(system_id, summary)
    if pruned:
        notify_screenshots_reset(system_id, 'pruned')

    return {
        'success': True,
        'duplicate': False,
        'screenshot_id': summary['screenshot_id'],
        'id': summary['id'],
    }


def encode_screenshot_cursor(captured_at, row_id) -> str:
    timestamp = _iso_utc(captured_at)
    raw = f'{timestamp}|{int(row_id)}'.encode('utf-8')
    return base64.urlsafe_b64encode(raw).decode('ascii')


def decode_screenshot_cursor(cursor) -> tuple[datetime, int]:
    if not isinstance(cursor, str) or not cursor.strip():
        raise ValueError('Invalid screenshot cursor')
    token = cursor.strip()
    token += '=' * (-len(token) % 4)
    try:
        decoded = base64.urlsafe_b64decode(token.encode('ascii')).decode('utf-8')
    except (ValueError, TypeError, binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError('Invalid screenshot cursor') from exc
    if '|' not in decoded:
        raise ValueError('Invalid screenshot cursor')
    timestamp_text, id_text = decoded.rsplit('|', 1)
    try:
        row_id = int(id_text)
    except ValueError as exc:
        raise ValueError('Invalid screenshot cursor') from exc
    try:
        timestamp = parse_screenshot_timestamp(timestamp_text, field_name='cursor')
    except ValueError as exc:
        raise ValueError('Invalid screenshot cursor') from exc
    return timestamp, row_id


def list_screenshots_for_device(
    system_id: str,
    *,
    page: int = 1,
    per_page: int = 24,
    linux_username: str | None = None,
    start=None,
    end=None,
    before=None,
    after=None,
) -> dict:
    start_dt = _coerce_datetime(start, 'from')
    end_dt = _coerce_datetime(end, 'to')
    if start_dt and end_dt and start_dt > end_dt:
        raise ValueError('from must not be after to')
    if before and after:
        raise ValueError('before and after cursors cannot be combined')

    query = DeviceScreenshot.query.filter_by(system_id=system_id)
    if linux_username:
        query = query.filter(DeviceScreenshot.linux_username == linux_username)
    if start_dt is not None:
        query = query.filter(DeviceScreenshot.captured_at >= start_dt)
    if end_dt is not None:
        query = query.filter(DeviceScreenshot.captured_at <= end_dt)

    total = query.count()
    page = max(int(page), 1)
    per_page = min(max(int(per_page), 1), 100)

    cursor_mode = bool(before or after)
    ascending = bool(after)
    if before:
        cursor_ts, cursor_id = decode_screenshot_cursor(before)
        query = query.filter(
            or_(
                DeviceScreenshot.captured_at < cursor_ts,
                and_(
                    DeviceScreenshot.captured_at == cursor_ts,
                    DeviceScreenshot.id < cursor_id,
                ),
            )
        )
    elif after:
        cursor_ts, cursor_id = decode_screenshot_cursor(after)
        query = query.filter(
            or_(
                DeviceScreenshot.captured_at > cursor_ts,
                and_(
                    DeviceScreenshot.captured_at == cursor_ts,
                    DeviceScreenshot.id > cursor_id,
                ),
            )
        )

    query = query.options(load_only(*_SUMMARY_COLUMNS))
    if ascending:
        query = query.order_by(asc(DeviceScreenshot.captured_at), asc(DeviceScreenshot.id))
    else:
        query = query.order_by(desc(DeviceScreenshot.captured_at), desc(DeviceScreenshot.id))

    if cursor_mode:
        rows = query.limit(per_page + 1).all()
        has_more = len(rows) > per_page
        items = rows[:per_page]
    else:
        items = (
            query.offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        has_more = (page * per_page) < total

    next_cursor = None
    if has_more and items:
        last_item = items[-1]
        next_cursor = encode_screenshot_cursor(last_item.captured_at, last_item.id)

    return {
        'items': [item.to_summary_dict() for item in items],
        'total': total,
        'page': page,
        'per_page': per_page,
        'pages': (total + per_page - 1) // per_page if total else 0,
        'has_more': has_more,
        'next_cursor': next_cursor,
    }


def _select_bucket_seconds(span_seconds: int, requested=None) -> int:
    span_seconds = max(1, int(span_seconds))
    min_for_cap = max(1, int(math.ceil(span_seconds / MAX_TIMELINE_BUCKETS)))
    if requested is not None:
        try:
            requested = int(requested)
        except (TypeError, ValueError) as exc:
            raise ValueError('bucket_seconds must be an integer') from exc
        if requested < 1:
            raise ValueError('bucket_seconds must be positive')
        return max(requested, min_for_cap)

    for step in TIMELINE_BUCKET_STEPS:
        if step >= min_for_cap:
            return step
    return int(math.ceil(min_for_cap / 86400) * 86400)


def list_screenshot_timeline(
    system_id: str,
    *,
    start=None,
    end=None,
    bucket_seconds=None,
    linux_username: str | None = None,
) -> dict:
    start_dt = _coerce_datetime(start, 'from')
    end_dt = _coerce_datetime(end, 'to')
    if start_dt and end_dt and start_dt > end_dt:
        raise ValueError('from must not be after to')

    bounds_query = db.session.query(
        func.min(DeviceScreenshot.captured_at),
        func.max(DeviceScreenshot.captured_at),
    ).filter(DeviceScreenshot.system_id == system_id)
    if linux_username:
        bounds_query = bounds_query.filter(DeviceScreenshot.linux_username == linux_username)
    min_captured, max_captured = bounds_query.one()
    min_captured = _as_utc(min_captured)
    max_captured = _as_utc(max_captured)

    if min_captured is None or max_captured is None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        range_start = start_dt or (now - timedelta(hours=1))
        range_end = end_dt or now
        if range_end <= range_start:
            range_end = range_start + timedelta(seconds=60)
        bucket = _select_bucket_seconds(
            int((range_end - range_start).total_seconds()),
            bucket_seconds,
        )
        return {
            'start': _iso_utc(range_start),
            'end': _iso_utc(range_end),
            'bucket_seconds': bucket,
            'total': 0,
            'buckets': [],
            'min_captured_at': None,
            'max_captured_at': None,
        }

    range_start = start_dt or min_captured
    range_end = end_dt or max_captured
    if range_end <= range_start:
        range_end = range_start + timedelta(seconds=60)

    bucket = _select_bucket_seconds(
        int((range_end - range_start).total_seconds()),
        bucket_seconds,
    )
    start_epoch = (int(range_start.timestamp()) // bucket) * bucket
    end_epoch = int(math.ceil(range_end.timestamp() / bucket)) * bucket
    if end_epoch <= start_epoch:
        end_epoch = start_epoch + bucket

    aligned_start = datetime.fromtimestamp(start_epoch, tz=timezone.utc)
    aligned_end = datetime.fromtimestamp(end_epoch, tz=timezone.utc)

    rows = (
        DeviceScreenshot.query.options(
            load_only(DeviceScreenshot.id, DeviceScreenshot.captured_at)
        )
        .filter(
            DeviceScreenshot.system_id == system_id,
            DeviceScreenshot.captured_at >= aligned_start,
            DeviceScreenshot.captured_at <= aligned_end,
        )
    )
    if linux_username:
        rows = rows.filter(DeviceScreenshot.linux_username == linux_username)
    rows = rows.order_by(
        asc(DeviceScreenshot.captured_at),
        asc(DeviceScreenshot.id),
    ).all()

    bucket_map = {}
    for row in rows:
        captured_at = _as_utc(row.captured_at)
        epoch = int(captured_at.timestamp())
        bucket_start = (epoch // bucket) * bucket
        entry = bucket_map.get(bucket_start)
        if entry is None:
            entry = {
                'start': _iso_utc(datetime.fromtimestamp(bucket_start, tz=timezone.utc)),
                'count': 0,
                'first_id': row.id,
                'last_id': row.id,
            }
            bucket_map[bucket_start] = entry
        entry['count'] += 1
        entry['last_id'] = row.id

    buckets = [bucket_map[key] for key in sorted(bucket_map)]

    return {
        'start': _iso_utc(aligned_start),
        'end': _iso_utc(aligned_end),
        'bucket_seconds': bucket,
        'total': len(rows),
        'buckets': buckets,
        'min_captured_at': _iso_utc(min_captured),
        'max_captured_at': _iso_utc(max_captured),
    }


def get_screenshot_by_id(screenshot_db_id: int) -> DeviceScreenshot | None:
    return (
        DeviceScreenshot.query.options(
            load_only(*_SUMMARY_COLUMNS, DeviceScreenshot.thumbnail_mime_type)
        ).get(screenshot_db_id)
    )


def get_screenshot_media(screenshot: DeviceScreenshot, *, thumbnail: bool = False):
    if thumbnail and screenshot.thumbnail_data:
        return (
            screenshot.thumbnail_data,
            screenshot.thumbnail_mime_type or 'image/jpeg',
        )
    return screenshot.data, screenshot.mime_type


def delete_screenshot(screenshot: DeviceScreenshot) -> None:
    system_id = screenshot.system_id
    db.session.delete(screenshot)
    db.session.commit()
    from src.device.screenshot_events import notify_screenshots_reset

    notify_screenshots_reset(system_id, 'deleted')


def delete_all_screenshots_for_device(system_id: str) -> int:
    deleted = DeviceScreenshot.query.filter_by(system_id=system_id).delete(
        synchronize_session=False,
    )
    db.session.commit()
    if deleted:
        from src.device.screenshot_events import notify_screenshots_reset

        notify_screenshots_reset(system_id, 'cleared')
    return deleted
