"""REST API for desktop device screenshot history."""

import json
import logging
import queue
from datetime import datetime, timezone
from io import BytesIO

from flask import Blueprint, Response, jsonify, request, send_file, session, stream_with_context

from src.common.errors import public_error_message
from src.models import AgentDevice
from src.device.screenshot_settings import (
    build_settings_summary,
    get_or_create_settings,
    sync_screenshot_policy_for_device,
    upsert_settings,
)
from src.device.screenshots import (
    delete_all_screenshots_for_device,
    get_screenshot_by_id,
    get_screenshot_media,
    list_screenshot_timeline,
    list_screenshots_for_device,
    parse_screenshot_timestamp,
)
from src.agent.helper import AgentConnectionManager

_LOGGER = logging.getLogger(__name__)

api_screenshots_bp = Blueprint('api_screenshots', __name__)


def _require_auth():
    if not session.get('logged_in'):
        return jsonify({'success': False, 'message': 'Not authenticated'}), 401
    return None


def _get_desktop_device_or_404(system_id):
    device = AgentDevice.query.get(system_id)
    if device is None:
        return None, (jsonify({'success': False, 'message': 'Device not found'}), 404)
    platform = (device.platform or 'linux').strip().lower()
    if platform in {'android', 'nintendo', 'xbox'}:
        return None, (
            jsonify({'success': False, 'message': 'Screen history is only available for Linux and Windows devices'}),
            400,
        )
    return device, None


@api_screenshots_bp.route('/api/devices/<system_id>/screenshot-settings', methods=['GET'])
def get_device_screenshot_settings(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    try:
        settings = get_or_create_settings(device)
    except ValueError as exc:
        return jsonify({'success': False, 'message': public_error_message(exc, 'Invalid screenshot settings')}), 400

    return jsonify({
        'success': True,
        'settings': build_settings_summary(settings, device),
        'agent_online': AgentConnectionManager.is_online(system_id),
    })


@api_screenshots_bp.route('/api/devices/<system_id>/screenshot-settings', methods=['PUT'])
def update_device_screenshot_settings(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    body = request.get_json(silent=True) or {}
    try:
        settings = upsert_settings(device, body)
        from src.models import db
        db.session.commit()
    except ValueError as exc:
        return jsonify({'success': False, 'message': public_error_message(exc, 'Invalid screenshot settings')}), 400

    sync_success = False
    sync_message = None
    queued = False
    sync_success, sync_message = sync_screenshot_policy_for_device(device)
    if sync_message and 'Queued' in sync_message:
        queued = True

    status_code = 202 if queued else 200
    return jsonify({
        'success': True,
        'settings': build_settings_summary(settings, device),
        'sync_success': sync_success,
        'sync_message': ('Queued for reconnect' if queued else 'Screenshot policy synchronized') if sync_success else 'Screenshot policy sync failed',
        'queued': queued,
    }), status_code


@api_screenshots_bp.route('/api/devices/<system_id>/screenshot-settings/sync', methods=['POST'])
def sync_device_screenshot_settings(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    success, message = sync_screenshot_policy_for_device(device)
    settings = get_or_create_settings(device)
    queued = bool(message and 'Queued' in message)
    status_code = 202 if queued else (200 if success else 409)
    return jsonify({
        'success': success,
        'message': ('Queued for reconnect' if queued else 'Screenshot policy synchronized') if success else 'Screenshot policy sync failed',
        'settings': build_settings_summary(settings, device),
        'queued': queued,
    }), status_code


def _int_arg(name, default):
    raw = request.args.get(name)
    if raw is None or raw.strip() == '':
        return default
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'{name} must be an integer') from exc


def _parse_time_arg(name):
    raw = (request.args.get(name) or '').strip()
    if not raw:
        return None
    return parse_screenshot_timestamp(raw, field_name=name)


def _format_sse_event(event_name, payload):
    return f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"


@api_screenshots_bp.route('/api/devices/<system_id>/screenshots', methods=['GET'])
def list_device_screenshots(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    from src.common.helpers import check_parent_device_access
    check_parent_device_access(system_id)

    linux_username = (request.args.get('linux_username') or '').strip() or None
    try:
        page = _int_arg('page', 1)
        per_page = _int_arg('per_page', 24)
        start = _parse_time_arg('from')
        end = _parse_time_arg('to')
        result = list_screenshots_for_device(
            system_id,
            page=page,
            per_page=per_page,
            linux_username=linux_username,
            start=start,
            end=end,
            before=(request.args.get('before') or '').strip() or None,
            after=(request.args.get('after') or '').strip() or None,
        )
    except ValueError as exc:
        return jsonify({
            'success': False,
            'message': public_error_message(exc, 'Invalid screenshot query'),
        }), 400
    return jsonify({'success': True, **result})


@api_screenshots_bp.route('/api/devices/<system_id>/screenshots/timeline', methods=['GET'])
def get_device_screenshot_timeline(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    from src.common.helpers import check_parent_device_access
    check_parent_device_access(system_id)

    linux_username = (request.args.get('linux_username') or '').strip() or None
    try:
        result = list_screenshot_timeline(
            system_id,
            start=_parse_time_arg('from'),
            end=_parse_time_arg('to'),
            bucket_seconds=_int_arg('bucket_seconds', None),
            linux_username=linux_username,
        )
    except ValueError as exc:
        return jsonify({
            'success': False,
            'message': public_error_message(exc, 'Invalid screenshot timeline query'),
        }), 400
    return jsonify({'success': True, **result})


@api_screenshots_bp.route('/api/devices/<system_id>/screenshots/events', methods=['GET'])
def stream_device_screenshot_events(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    from src.common.helpers import check_parent_device_access
    check_parent_device_access(system_id)

    from src.device.screenshot_events import screenshot_events_hub

    def generate():
        subscriber_queue = screenshot_events_hub.subscribe(system_id)
        try:
            yield _format_sse_event('ready', {
                'type': 'ready',
                'ts': datetime.now(timezone.utc).isoformat(),
            })
            while True:
                try:
                    payload = subscriber_queue.get(timeout=30)
                except queue.Empty:
                    yield ': keepalive\n\n'
                    continue
                event_name = payload.get('type') or 'screenshot'
                yield _format_sse_event(event_name, payload)
        finally:
            screenshot_events_hub.unsubscribe(system_id, subscriber_queue)

    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
        },
    )


@api_screenshots_bp.route('/api/screenshots/<int:screenshot_id>', methods=['GET'])
def get_screenshot_image(screenshot_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    screenshot = get_screenshot_by_id(screenshot_id)
    if screenshot is None:
        return jsonify({'success': False, 'message': 'Screenshot not found'}), 404

    from src.common.helpers import check_parent_device_access
    check_parent_device_access(screenshot.system_id)

    data, mime_type = get_screenshot_media(screenshot)
    response = send_file(
        BytesIO(data),
        mimetype=mime_type,
        download_name=f'screenshot-{screenshot.screenshot_id}.jpg',
    )
    response.set_etag(screenshot.content_hash)
    response.headers['Cache-Control'] = 'private, max-age=86400'
    return response


@api_screenshots_bp.route('/api/screenshots/<int:screenshot_id>/thumbnail', methods=['GET'])
def get_screenshot_thumbnail(screenshot_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    screenshot = get_screenshot_by_id(screenshot_id)
    if screenshot is None:
        return jsonify({'success': False, 'message': 'Screenshot not found'}), 404

    from src.common.helpers import check_parent_device_access
    check_parent_device_access(screenshot.system_id)

    data, mime_type = get_screenshot_media(screenshot, thumbnail=True)
    response = send_file(
        BytesIO(data),
        mimetype=mime_type,
        download_name=f'screenshot-{screenshot.screenshot_id}-thumb.jpg',
    )
    response.set_etag(f'{screenshot.content_hash}-thumb')
    response.headers['Cache-Control'] = 'private, max-age=86400'
    return response


@api_screenshots_bp.route('/api/devices/<system_id>/screenshots/capture', methods=['POST'])
def capture_device_screenshot(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    body = request.get_json(silent=True) or {}
    linux_username = (body.get('linux_username') or '').strip() or None

    from src.agent.helper import AgentClient

    try:
        result = AgentClient(system_id).capture_screenshot(linux_username)
    except RuntimeError as exc:
        _LOGGER.exception('Screenshot capture failed')
        return jsonify({'success': False, 'message': 'Unable to capture a screenshot; check that the device is online'}), 409

    queued = bool(isinstance(result, dict) and result.get('queued'))
    status_code = 202 if queued else 200
    return jsonify({'success': True, 'result': result, 'queued': queued}), status_code


@api_screenshots_bp.route('/api/devices/<system_id>/screenshots', methods=['DELETE'])
def clear_device_screenshots(system_id):
    auth_response = _require_auth()
    if auth_response is not None:
        return auth_response

    device, error_response = _get_desktop_device_or_404(system_id)
    if error_response is not None:
        return error_response

    deleted = delete_all_screenshots_for_device(system_id)
    return jsonify({'success': True, 'deleted': deleted})
