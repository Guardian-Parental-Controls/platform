"""Session-authenticated file browser API for managed devices."""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
from pathlib import Path
from urllib.parse import quote

from flask import Blueprint, Response, jsonify, request, send_file, session

from src.common.helpers import parent_has_access_to_device, resolve_session_parent_id
from src.device.files import (
    FileBrowserError,
    cancel_job,
    capabilities_for_device,
    cleanup_expired_file_jobs,
    content_path_for_job,
    create_file_job,
    dispatch_file_job,
    file_permissions_for_device,
    get_file_limits,
    get_parent_job,
    job_is_expired,
    permission_for_operation,
    request_file_access,
    retry_job,
    serialize_job,
    validate_job_spec,
    expire_job,
)
from src.models import AgentDevice, FileJob, db

_LOGGER = logging.getLogger(__name__)

api_files_bp = Blueprint('api_files', __name__)


def _error(message: str, code: str = 'error', status: int = 400):
    return jsonify({'success': False, 'code': code, 'message': message}), status


def _require_session():
    if not session.get('logged_in'):
        return _error('Not authenticated', 'not_authenticated', 401)
    return None


def _load_device(system_id: str):
    """Return (device, error_response), enforcing device isolation."""
    auth_error = _require_session()
    if auth_error is not None:
        return None, auth_error
    device = db.session.get(AgentDevice, system_id)
    if device is None:
        return None, _error('Device not found', 'not_found', 404)
    parent_id = resolve_session_parent_id()
    if parent_id and not parent_has_access_to_device(parent_id, system_id):
        return None, _error('You do not have access to this device', 'forbidden', 403)
    _cleanup_expired()
    return device, None


def _cleanup_expired():
    try:
        cleanup_expired_file_jobs(limit=10)
    except Exception:  # pragma: no cover - cleanup is best effort
        _LOGGER.exception('File job cleanup failed')
        db.session.rollback()


def _require_permission(device: AgentDevice, permission: str):
    permissions = file_permissions_for_device(device)
    if not permissions.get(permission, False):
        return _error('You do not have permission for this file action', 'permission_denied', 403)
    return None


def _dispatch_and_return(job_id: str, token: str, resume_offset: int = 0):
    job = db.session.get(FileJob, job_id)
    dispatch_file_job(job, token, resume_offset=resume_offset)
    db.session.expire_all()
    job = db.session.get(FileJob, job_id)
    return jsonify({'success': True, 'job': serialize_job(job)}), 202


@api_files_bp.route('/api/devices/<system_id>/files/capabilities', methods=['GET'])
def get_file_capabilities(system_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    return jsonify({'success': True, 'capabilities': capabilities_for_device(device)})


@api_files_bp.route('/api/devices/<system_id>/files/jobs', methods=['POST'])
def create_job(system_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error('A JSON request body is required', 'invalid_request', 400)
    operation = body.get('operation')
    try:
        if not isinstance(operation, str):
            raise FileBrowserError('operation is required')
        spec = validate_job_spec(operation, body)
    except FileBrowserError as exc:
        return _error(exc.public_message, exc.code, exc.status)
    permission_error = _require_permission(device, permission_for_operation(operation))
    if permission_error is not None:
        return permission_error
    parent_id = resolve_session_parent_id()
    try:
        job, token = create_file_job(device, operation, spec, parent_id=parent_id)
    except FileBrowserError as exc:
        return _error(exc.public_message, exc.code, exc.status)
    return _dispatch_and_return(job.id, token)


def _upload_filename() -> str:
    form_name = request.form.get('name')
    if isinstance(form_name, str) and form_name.strip():
        return form_name.strip()
    file_storage = request.files.get('file')
    raw = getattr(file_storage, 'filename', '') or ''
    return raw.replace('\\', '/').rsplit('/', 1)[-1].strip()


@api_files_bp.route('/api/devices/<system_id>/files/access/request', methods=['POST'])
def request_file_access_settings(system_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    permission_error = _require_permission(device, 'browse')
    if permission_error is not None:
        return permission_error
    try:
        result = request_file_access(device)
    except FileBrowserError as exc:
        return _error(exc.public_message, exc.code, exc.status)
    return jsonify({'success': True, 'opened': result['opened']})


@api_files_bp.route('/api/devices/<system_id>/files/uploads', methods=['POST'])
def create_upload_job(system_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    permission_error = _require_permission(device, 'upload')
    if permission_error is not None:
        return permission_error
    if device.status != 'approved':
        return _error('File uploads are available after the device is approved', 'device_not_approved', 409)
    limits = get_file_limits()
    declared_length = request.content_length
    if declared_length is not None and declared_length > limits['max_transfer_bytes'] + 2 * 1024 * 1024:
        return _error('File is too large', 'file_too_large', 413)
    upload = request.files.get('file')
    if upload is None:
        return _error('A file is required', 'invalid_request', 400)
    name = _upload_filename()
    try:
        spec = validate_job_spec('upload', {
            'storage_id': request.form.get('storage_id'),
            'path': request.form.get('path', ''),
            'name': name,
            'size': 0,
            'conflict_policy': request.form.get('conflict_policy', 'rename'),
        })
    except FileBrowserError as exc:
        return _error(exc.public_message, exc.code, exc.status)

    temp_path: Path | None = None
    try:
        from src.device.files import get_transfer_dir
        transfer_dir = get_transfer_dir()
        fd, temp_name = tempfile.mkstemp(prefix='upload-', suffix='.part', dir=str(transfer_dir))
        temp_path = Path(temp_name)
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, 'wb') as target:
            while True:
                chunk = upload.stream.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limits['max_transfer_bytes']:
                    raise FileBrowserError('File is too large', 'file_too_large', 413)
                digest.update(chunk)
                target.write(chunk)
        spec['size'] = total
        job, token = create_file_job(
            device,
            'upload',
            spec,
            parent_id=resolve_session_parent_id(),
            upload_source=temp_path,
            upload_sha256=digest.hexdigest(),
        )
        temp_path = None  # moved into job staging by create_file_job
        return _dispatch_and_return(job.id, token)
    except FileBrowserError as exc:
        return _error(exc.public_message, exc.code, exc.status)
    except OSError:
        _LOGGER.exception('Failed to stage upload for device %s', system_id)
        return _error('The upload could not be staged', 'io_error', 500)
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _lookup_job(device: AgentDevice, job_id: str):
    job = get_parent_job(device, job_id)
    if job is None:
        return None, _error('File job not found', 'not_found', 404)
    if job_is_expired(job):
        expire_job(job)
        db.session.commit()
    return job, None


@api_files_bp.route('/api/devices/<system_id>/files/jobs/<job_id>', methods=['GET'])
def get_job(system_id, job_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    job, error = _lookup_job(device, job_id)
    if error is not None:
        return error
    permission = permission_for_operation(job.operation)
    permission_error = _require_permission(device, permission)
    if permission_error is not None:
        return permission_error
    return jsonify({'success': True, 'job': serialize_job(job)})


@api_files_bp.route('/api/devices/<system_id>/files/jobs/<job_id>/cancel', methods=['POST'])
def cancel_file_job(system_id, job_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    job, error = _lookup_job(device, job_id)
    if error is not None:
        return error
    permission_error = _require_permission(device, permission_for_operation(job.operation))
    if permission_error is not None:
        return permission_error
    job = cancel_job(job)
    return jsonify({'success': True, 'job': serialize_job(job)})


@api_files_bp.route('/api/devices/<system_id>/files/jobs/<job_id>/retry', methods=['POST'])
def retry_file_job(system_id, job_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    job, error = _lookup_job(device, job_id)
    if error is not None:
        return error
    permission_error = _require_permission(device, permission_for_operation(job.operation))
    if permission_error is not None:
        return permission_error
    try:
        job, token = retry_job(job)
    except FileBrowserError as exc:
        return _error(exc.public_message, exc.code, exc.status)
    resume_offset = int(job.progress_current or 0)
    return _dispatch_and_return(job.id, token, resume_offset=resume_offset)


@api_files_bp.route('/api/devices/<system_id>/files/jobs/<job_id>/content', methods=['GET'])
def get_job_content(system_id, job_id):
    device, error = _load_device(system_id)
    if error is not None:
        return error
    job, error = _lookup_job(device, job_id)
    if error is not None:
        return error
    permission_error = _require_permission(device, 'download')
    if permission_error is not None:
        return permission_error
    if job.operation not in {'download', 'preview'}:
        return _error('This file job has no downloadable content', 'invalid_request', 400)
    if job.status != 'completed':
        return _error('The file is not ready yet', 'not_ready', 409)
    if job_is_expired(job):
        expire_job(job)
        db.session.commit()
        return _error('This file has expired', 'expired', 410)
    content_path = content_path_for_job(job)
    if not content_path.exists():
        return _error('The transferred file is no longer available', 'expired', 410)
    result = job.result_json or {}
    name = result.get('name') or 'download'
    preview_kind = result.get('preview_kind') or 'none'
    preview_mime = result.get('preview_mime') or 'application/octet-stream'
    force_download = request.args.get('download') == '1'
    inline = (
        not force_download
        and job.operation == 'preview'
        and preview_kind != 'none'
    )
    headers = {
        'Cache-Control': 'no-store, max-age=0',
        'Pragma': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
    }
    if inline and preview_kind == 'text':
        limits = get_file_limits()
        with content_path.open('rb') as handle:
            blob = handle.read(limits['text_preview_bytes'] + 1)
        truncated = len(blob) > limits['text_preview_bytes']
        if truncated:
            blob = blob[:limits['text_preview_bytes']]
        response = Response(blob, mimetype='text/plain')
        response.headers['Content-Type'] = 'text/plain; charset=utf-8'
        response.headers['Content-Disposition'] = f"inline; filename*=UTF-8''{quote(name, safe='')}"
        response.headers['X-Preview-Truncated'] = '1' if truncated else '0'
        response.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
    elif inline:
        response = send_file(
            content_path,
            mimetype=preview_mime,
            as_attachment=False,
            download_name=name,
            conditional=True,
            max_age=0,
        )
        response.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
    else:
        response = send_file(
            content_path,
            mimetype='application/octet-stream',
            as_attachment=True,
            download_name=name,
            conditional=True,
            max_age=0,
        )
    for key, value in headers.items():
        response.headers[key] = value
    return response
