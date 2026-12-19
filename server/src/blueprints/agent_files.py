"""Bearer-authenticated callbacks used by device agents for file transfers."""

from __future__ import annotations

import logging

from flask import Blueprint, Response, jsonify, request

from src.device.files import (
    CONTENT_CHUNK_SIZE,
    FileBrowserError,
    _job_lock,
    _safe_int,
    authenticate_agent_job,
    content_path_for_job,
    ensure_callback_json_limit,
    expire_job,
    get_file_limits,
    job_is_expired,
    mark_job_complete,
    mark_job_failed,
    normalize_result,
    remove_job_files,
    upload_source_path_for_job,
    utcnow,
)
from src.models import FileJob, db

_LOGGER = logging.getLogger(__name__)

agent_files_bp = Blueprint('agent_files', __name__)


def _agent_error(message: str, status: int = 400, code: str | None = None):
    payload = {'success': False, 'message': message}
    if code:
        payload['code'] = code
    return jsonify(payload), status


def _authenticate(job_id: str):
    if job_is_expired_by_lookup(job_id):
        return None
    job = authenticate_agent_job(job_id)
    if job is None:
        return None
    return job


def job_is_expired_by_lookup(job_id: str) -> bool:
    job = db.session.get(FileJob, job_id)
    if job is None:
        return False
    if job_is_expired(job):
        expire_job(job)
        db.session.commit()
        return True
    return False


def _refresh_active(job: FileJob) -> bool:
    db.session.refresh(job)
    return job.status in {'queued', 'running'} and bool(job.token_hash)


def _json_body() -> dict:
    ensure_callback_json_limit()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise FileBrowserError('A JSON object is required', 'invalid_request', 400)
    return body


def _integer_arg(name: str, default: int | None = None) -> int:
    raw = request.args.get(name)
    if raw is None or raw == '':
        if default is not None:
            return default
        raise FileBrowserError(f'{name} is required', 'invalid_request', 400)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise FileBrowserError(f'{name} must be an integer', 'invalid_request', 400)
    if value < 0 or value > 1024 * 1024 * 1024 * 1024:
        raise FileBrowserError(f'{name} is out of range', 'invalid_request', 400)
    return value


def _progress_limit(job: FileJob) -> int | None:
    limits = get_file_limits()
    if job.operation == 'preview':
        return limits['preview_max_bytes']
    if job.operation in {'download', 'upload'}:
        return limits['max_transfer_bytes']
    return None


@agent_files_bp.route('/agent/files/jobs/<job_id>', methods=['GET'])
def get_agent_job(job_id):
    job = _authenticate(job_id)
    if job is None:
        return _agent_error('Invalid or expired transfer token', 401, 'unauthorized')
    return jsonify({
        'success': True,
        'job_id': job.id,
        'operation': job.operation,
        'status': job.status,
        'cancel_requested': bool(job.cancel_requested),
    })


@agent_files_bp.route('/agent/files/jobs/<job_id>/progress', methods=['POST'])
def post_agent_progress(job_id):
    job = _authenticate(job_id)
    if job is None:
        return _agent_error('Invalid or expired transfer token', 401, 'unauthorized')
    try:
        body = _json_body()
        current = body.get('current')
        total = body.get('total')
        if isinstance(current, bool) or not isinstance(current, int) or current < 0 or current > 16 * 1024 * 1024 * 1024:
            raise FileBrowserError('current must be a non-negative integer')
        if total is not None and (isinstance(total, bool) or not isinstance(total, int) or total < 0 or total > 16 * 1024 * 1024 * 1024):
            raise FileBrowserError('total must be a non-negative integer')
    except FileBrowserError as exc:
        return _agent_error(exc.public_message, exc.status, exc.code)
    with _job_lock(job.id):
        if not _refresh_active(job):
            return _agent_error('File job is no longer active', 409, 'inactive')
        limit = _progress_limit(job)
        if total is not None and limit is not None and total > limit:
            code = 'preview_too_large' if job.operation == 'preview' else 'file_too_large'
            message = 'This file is too large to preview' if job.operation == 'preview' else 'This file exceeds the transfer size limit'
            mark_job_failed(job, code, message)
            db.session.commit()
            return _agent_error(message, 413, code)
        if job.status == 'queued':
            job.status = 'running'
        job.progress_current = max(int(job.progress_current or 0), current)
        if total is not None:
            job.progress_total = total
        elif job.progress_total is None:
            job.progress_total = (job.request_json or {}).get('size')
        db.session.commit()
    return jsonify({'success': True, 'current': job.progress_current, 'total': job.progress_total})


@agent_files_bp.route('/agent/files/jobs/<job_id>/content', methods=['PUT'])
def put_agent_content(job_id):
    job = _authenticate(job_id)
    if job is None:
        return _agent_error('Invalid or expired transfer token', 401, 'unauthorized')
    if job.operation not in {'download', 'preview'}:
        return _agent_error('This job does not accept uploaded content', 400, 'invalid_operation')
    try:
        offset = _integer_arg('offset')
    except FileBrowserError as exc:
        return _agent_error(exc.public_message, exc.status, exc.code)
    data = request.get_data(cache=False)
    if len(data) > CONTENT_CHUNK_SIZE:
        return _agent_error('Transfer chunk is too large', 413, 'chunk_too_large')
    if request.content_length and request.content_length > CONTENT_CHUNK_SIZE:
        return _agent_error('Transfer chunk is too large', 413, 'chunk_too_large')
    limits = get_file_limits()
    max_bytes = limits['preview_max_bytes'] if job.operation == 'preview' else limits['max_transfer_bytes']
    with _job_lock(job.id):
        if not _refresh_active(job):
            return _agent_error('File job is no longer active', 409, 'inactive')
        path = content_path_for_job(job)
        existing = path.stat().st_size if path.exists() else 0
        if offset != existing:
            return jsonify({'success': False, 'code': 'offset_mismatch', 'offset': existing}), 409
        if offset + len(data) > max_bytes:
            code = 'preview_too_large' if job.operation == 'preview' else 'file_too_large'
            message = 'This file is too large to preview' if job.operation == 'preview' else 'This file exceeds the transfer size limit'
            mark_job_failed(job, code, message)
            remove_job_files(job.id)
            db.session.commit()
            return _agent_error(message, 413, code)
        try:
            if job.status == 'queued':
                job.status = 'running'
            with path.open('ab') as handle:
                handle.write(data)
            new_offset = offset + len(data)
            job.progress_current = new_offset
            if job.progress_total is None:
                job.progress_total = None
            db.session.commit()
        except OSError:
            _LOGGER.exception('Failed writing transfer chunk for job %s', job.id)
            mark_job_failed(job, 'io_error', 'The server could not store the transferred file')
            db.session.commit()
            return _agent_error('Could not store transferred data', 500, 'io_error')
        return jsonify({'success': True, 'offset': new_offset})


@agent_files_bp.route('/agent/files/jobs/<job_id>/content', methods=['GET'])
def get_agent_content(job_id):
    job = _authenticate(job_id)
    if job is None:
        return _agent_error('Invalid or expired transfer token', 401, 'unauthorized')
    if job.operation != 'upload':
        return _agent_error('This job has no upload content', 400, 'invalid_operation')
    try:
        offset = _integer_arg('offset')
        limit = _integer_arg('limit', CONTENT_CHUNK_SIZE)
    except FileBrowserError as exc:
        return _agent_error(exc.public_message, exc.status, exc.code)
    limit = max(1, min(limit, CONTENT_CHUNK_SIZE))
    with _job_lock(job.id):
        if not _refresh_active(job):
            return _agent_error('File job is no longer active', 401, 'inactive')
        source = upload_source_path_for_job(job)
        try:
            size = source.stat().st_size
        except OSError:
            mark_job_failed(job, 'upload_expired', 'The staged upload is no longer available')
            db.session.commit()
            return _agent_error('The staged upload is no longer available', 410, 'upload_expired')
        if offset > size:
            response = Response(b'', status=416, mimetype='application/octet-stream')
            response.headers['X-File-Offset'] = str(offset)
            response.headers['X-File-Size'] = str(size)
            return response
        remaining = size - offset
        length = min(limit, remaining)
        try:
            with source.open('rb') as handle:
                handle.seek(offset)
                blob = handle.read(length)
        except OSError:
            _LOGGER.exception('Failed reading upload stage for job %s', job.id)
            return _agent_error('Could not read staged upload', 500, 'io_error')
        response = Response(blob, mimetype='application/octet-stream')
        response.headers['X-File-Offset'] = str(offset)
        response.headers['X-File-Size'] = str(size)
        response.headers['Cache-Control'] = 'no-store'
        return response


@agent_files_bp.route('/agent/files/jobs/<job_id>/result', methods=['POST'])
def post_agent_result(job_id):
    job = _authenticate(job_id)
    if job is None:
        return _agent_error('Invalid or expired transfer token', 401, 'unauthorized')
    try:
        body = _json_body()
    except FileBrowserError as exc:
        return _agent_error(exc.public_message, exc.status, exc.code)
    success = body.get('success')
    if not isinstance(success, bool):
        return _agent_error('success must be a boolean', 400, 'invalid_request')
    with _job_lock(job.id):
        if not _refresh_active(job):
            return _agent_error('File job is no longer active', 409, 'inactive')
        if success:
            try:
                result = normalize_result(job, body.get('result'))
            except FileBrowserError as exc:
                if exc.code in {'integrity_mismatch', 'preview_too_large'}:
                    remove_job_files(job.id)
                    job.progress_current = 0
                mark_job_failed(job, exc.code, exc.public_message)
                db.session.commit()
                return _agent_error(exc.public_message, exc.status, exc.code)
            mark_job_complete(job, result)
            if job.operation == 'upload':
                try:
                    upload_source_path_for_job(job).unlink(missing_ok=True)
                except OSError:
                    pass
            db.session.commit()
            return jsonify({'success': True, 'status': job.status})
        raw_code = body.get('error_code')
        code = ''
        if isinstance(raw_code, str):
            code = ''.join(ch for ch in raw_code.lower() if ch.isalnum() or ch in {'_', '-'})[:64]
        code = code or 'device_error'
        raw_message = body.get('error_message')
        message = ''
        if isinstance(raw_message, str):
            message = ''.join(ch for ch in raw_message if ch in {'\n', '\t'} or ord(ch) >= 32)[:400]
        message = message.strip() or 'The device could not complete the file operation'
        if code == 'canceled':
            job.status = 'canceled'
            job.error_code = 'canceled'
            job.error_message = 'Canceled'
            job.token_hash = None
            job.cancel_requested = True
            job.updated_at = utcnow()
            db.session.commit()
        else:
            mark_job_failed(job, code, message)
            db.session.commit()
        return jsonify({'success': True, 'status': job.status})
