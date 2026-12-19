"""File-browser job helpers, validation, and temporary transfer storage.

The server never reads arbitrary device paths. Devices receive opaque path
specifiers over the authenticated WebSocket, then call back over HTTPS with a
short-lived bearer token while transferring file chunks and bounded metadata.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import mimetypes
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from flask import current_app, request

from src.common.helpers import (
    parent_has_access_to_device,
    resolve_session_parent_id,
)
from src.models import AgentDevice, FileJob, HouseholdParentMembership, db

_LOGGER = logging.getLogger(__name__)

SUPPORTED_FILE_PLATFORMS = frozenset({'linux', 'windows', 'android'})
FILE_PERMISSION_KEYS = {
    'browse': 'can_browse_files',
    'download': 'can_download_files',
    'upload': 'can_upload_files',
}
FILE_OPERATIONS = frozenset({'roots', 'browse', 'search', 'preview', 'download', 'upload'})
BROWSE_OPERATIONS = frozenset({'roots', 'browse', 'search'})
RETRYABLE_OPERATIONS = frozenset({'preview', 'download', 'upload'})
TERMINAL_STATUSES = frozenset({'completed', 'failed', 'canceled', 'expired'})
HIDDEN_OPERATIONS = frozenset({'preview', 'download', 'upload'})

MAX_PATH_CHARS = 4096
MAX_NAME_CHARS = 255
MAX_STORAGE_ID_CHARS = 128
MAX_QUERY_CHARS = 200
MAX_PAGE_SIZE = 200
MAX_RESULT_BYTES = 256 * 1024
MAX_CALLBACK_BYTES = 64 * 1024
TEXT_PREVIEW_BYTES = 256 * 1024
CONTENT_CHUNK_SIZE = 1024 * 1024
TRANSFER_FILE_SUFFIX = '.content'
UPLOAD_SOURCE_SUFFIX = '.source'
_JOB_ID_RE = re.compile(r'^[a-f0-9]{32}$')
_HEX64_RE = re.compile(r'^[a-f0-9]{64}$')
_JOB_LOCKS: dict[str, threading.RLock] = {}
_JOB_LOCKS_GUARD = threading.Lock()

# Preview types are deliberately allow-listed. HTML/SVG/XML are treated as plain
# text and are never rendered as active content.
_PREVIEW_MIME = {
    'png': ('image', 'image/png'),
    'jpg': ('image', 'image/jpeg'),
    'jpeg': ('image', 'image/jpeg'),
    'gif': ('image', 'image/gif'),
    'webp': ('image', 'image/webp'),
    'bmp': ('image', 'image/bmp'),
    'ico': ('image', 'image/x-icon'),
    'pdf': ('pdf', 'application/pdf'),
    'mp3': ('audio', 'audio/mpeg'),
    'wav': ('audio', 'audio/wav'),
    'ogg': ('audio', 'audio/ogg'),
    'oga': ('audio', 'audio/ogg'),
    'm4a': ('audio', 'audio/mp4'),
    'flac': ('audio', 'audio/flac'),
    'mp4': ('video', 'video/mp4'),
    'm4v': ('video', 'video/mp4'),
    'webm': ('video', 'video/webm'),
}
_TEXT_EXTENSIONS = frozenset({
    'txt', 'text', 'md', 'markdown', 'log', 'csv', 'tsv', 'json', 'xml', 'yaml', 'yml',
    'ini', 'conf', 'cfg', 'properties', 'env', 'toml', 'sql', 'html', 'htm', 'css',
    'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'py', 'rb', 'php', 'java', 'kt', 'kts',
    'c', 'h', 'cc', 'cpp', 'hpp', 'rs', 'go', 'sh', 'bash', 'zsh', 'ps1', 'bat',
    'cmd', 'diff', 'patch', 'tex', 'rst', 'srt', 'vtt', 'svg', 'xhtml', 'gitignore',
    'dockerfile', 'makefile',
})
_TEXT_MIMES = frozenset({
    'application/json', 'application/xml', 'application/javascript',
    'application/x-javascript', 'application/x-yaml', 'application/yaml',
    'application/toml', 'application/x-sh', 'application/sql',
})


class FileBrowserError(ValueError):
    """A validation/business error with a stable public error code."""

    def __init__(self, message: str, code: str = 'invalid_request', status: int = 400):
        super().__init__(message)
        self.public_message = message
        self.code = code
        self.status = status


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _config_int(key: str, env_name: str, default: int, minimum: int, maximum: int) -> int:
    raw = current_app.config.get(key)
    if raw is None:
        raw = os.environ.get(env_name, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


def get_file_limits() -> dict[str, int]:
    max_transfer = _config_int(
        'FILE_TRANSFER_MAX_BYTES',
        'GUARDIAN_FILE_TRANSFER_MAX_BYTES',
        2 * 1024 * 1024 * 1024,
        1024 * 1024,
        16 * 1024 * 1024 * 1024,
    )
    preview_max = _config_int(
        'FILE_PREVIEW_MAX_BYTES',
        'GUARDIAN_FILE_PREVIEW_MAX_BYTES',
        25 * 1024 * 1024,
        64 * 1024,
        max_transfer,
    )
    browse_ttl = _config_int(
        'FILE_BROWSE_JOB_TTL_SECONDS',
        'GUARDIAN_FILE_BROWSE_JOB_TTL_SECONDS',
        180,
        30,
        3600,
    )
    transfer_ttl = _config_int(
        'FILE_TRANSFER_JOB_TTL_SECONDS',
        'GUARDIAN_FILE_TRANSFER_JOB_TTL_SECONDS',
        1800,
        120,
        24 * 3600,
    )
    return {
        'max_transfer_bytes': max_transfer,
        'preview_max_bytes': preview_max,
        'browse_ttl_seconds': browse_ttl,
        'transfer_ttl_seconds': transfer_ttl,
        'text_preview_bytes': TEXT_PREVIEW_BYTES,
        'chunk_bytes': CONTENT_CHUNK_SIZE,
    }


def get_transfer_dir() -> Path:
    configured = current_app.config.get('FILE_TRANSFER_DIR') or os.environ.get('GUARDIAN_FILE_TRANSFER_DIR')
    if not configured:
        configured = os.path.join(current_app.instance_path, 'file-transfers')
    path = Path(configured).resolve()
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def job_file_path(job_id: str, suffix: str) -> Path:
    if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
        raise FileBrowserError('Invalid file job id', 'invalid_request', 400)
    if suffix not in {TRANSFER_FILE_SUFFIX, UPLOAD_SOURCE_SUFFIX}:
        raise FileBrowserError('Invalid transfer type', 'invalid_request', 400)
    return get_transfer_dir() / f'{job_id}{suffix}'


def _job_lock(job_id: str) -> threading.RLock:
    with _JOB_LOCKS_GUARD:
        lock = _JOB_LOCKS.get(job_id)
        if lock is None:
            lock = threading.RLock()
            _JOB_LOCKS[job_id] = lock
        return lock


def remove_job_files(job_id: str) -> None:
    for suffix in (TRANSFER_FILE_SUFFIX, UPLOAD_SOURCE_SUFFIX):
        try:
            path = job_file_path(job_id, suffix)
        except FileBrowserError:
            continue
        try:
            path.unlink(missing_ok=True)
        except OSError:
            _LOGGER.warning('Could not remove temporary file job data for %s', job_id)


def sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as handle:
        while True:
            chunk = handle.read(CONTENT_CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), size


def _platform(device: AgentDevice) -> str:
    return (device.platform or 'linux').strip().lower()


def is_file_platform_supported(device: AgentDevice) -> bool:
    return _platform(device) in SUPPORTED_FILE_PLATFORMS


def file_permissions_for_device(device: AgentDevice) -> dict[str, bool]:
    """Resolve file permissions for the current session.

    Local-admin mode gets all file permissions. Household owners/admins get all
    three by default. Other members need explicit ``can_*_files`` flags on their
    membership, and must have direct access to the device household. Access to a
    child or another device never implies device-wide file access.
    """
    parent_id = resolve_session_parent_id()
    if not parent_id:
        return {'browse': True, 'download': True, 'upload': True}
    if not parent_has_access_to_device(parent_id, device.system_id):
        return {'browse': False, 'download': False, 'upload': False}
    if not device.household_id:
        return {'browse': False, 'download': False, 'upload': False}
    membership = HouseholdParentMembership.query.filter_by(
        parent_account_id=parent_id,
        household_id=device.household_id,
    ).first()
    if membership is None:
        return {'browse': False, 'download': False, 'upload': False}
    perms = membership.permissions_json or {}
    if perms.get('is_owner') or perms.get('is_admin'):
        return {'browse': True, 'download': True, 'upload': True}
    return {
        action: bool(perms.get(key, False))
        for action, key in FILE_PERMISSION_KEYS.items()
    }


def permission_for_operation(operation: str) -> str:
    if operation in {'roots', 'browse', 'search'}:
        return 'browse'
    if operation in {'download', 'preview'}:
        return 'download'
    if operation == 'upload':
        return 'upload'
    raise FileBrowserError('Unsupported file operation', 'invalid_request', 400)


def capabilities_for_device(device: AgentDevice) -> dict[str, Any]:
    online = _agent_online(device.system_id)
    supported = is_file_platform_supported(device)
    permissions = file_permissions_for_device(device)
    limits = get_file_limits()
    return {
        'supported': supported,
        'agent_online': online,
        'platform': _platform(device),
        'permissions': permissions,
        'allowed': supported and any(permissions.values()),
        'operations': ['roots', 'browse', 'search', 'preview', 'download', 'upload'],
        'limits': {
            'max_transfer_bytes': limits['max_transfer_bytes'],
            'preview_max_bytes': limits['preview_max_bytes'],
            'chunk_bytes': limits['chunk_bytes'],
            'max_page_size': MAX_PAGE_SIZE,
        },
    }


def _agent_online(system_id: str) -> bool:
    from src.agent.helper import AgentConnectionManager

    return AgentConnectionManager.is_online(system_id)


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------

def _optional_bool(value: Any, field: str, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    raise FileBrowserError(f'{field} must be a boolean')


def _bounded_int(value: Any, field: str, minimum: int, maximum: int, default: int | None = None) -> int:
    if value is None:
        if default is not None:
            return default
        raise FileBrowserError(f'{field} is required')
    if isinstance(value, bool) or not isinstance(value, int):
        raise FileBrowserError(f'{field} must be an integer')
    if value < minimum or value > maximum:
        raise FileBrowserError(f'{field} is out of range')
    return value


def _clean_string(value: Any, field: str, *, required: bool = True, max_len: int = 255, strip: bool = True) -> str:
    if value is None:
        if required:
            raise FileBrowserError(f'{field} is required')
        return ''
    if not isinstance(value, str):
        raise FileBrowserError(f'{field} must be a string')
    result = value.strip() if strip else value
    if required and not result:
        raise FileBrowserError(f'{field} is required')
    if len(result) > max_len:
        raise FileBrowserError(f'{field} is too long')
    if '\x00' in result:
        raise FileBrowserError(f'{field} contains invalid characters')
    return result


def _clean_path(value: Any, field: str = 'path', *, required: bool = True) -> str:
    return _clean_string(value, field, required=required, max_len=MAX_PATH_CHARS, strip=False)


def _clean_filename(value: Any) -> str:
    name = _clean_string(value, 'name', max_len=MAX_NAME_CHARS + 8, strip=False)
    if '/' in name or '\\' in name or name in {'.', '..'}:
        raise FileBrowserError('File name must not contain path separators')
    if len(name.encode('utf-8')) > MAX_NAME_CHARS:
        raise FileBrowserError('File name is too long')
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise FileBrowserError('File name contains control characters')
    return name


def _clean_storage_id(value: Any, *, required: bool = True) -> str:
    return _clean_string(value, 'storage_id', required=required, max_len=MAX_STORAGE_ID_CHARS, strip=False)


def validate_job_spec(operation: str, body: dict[str, Any]) -> dict[str, Any]:
    if operation not in FILE_OPERATIONS:
        raise FileBrowserError('Unsupported file operation', 'invalid_request', 400)
    body = body if isinstance(body, dict) else {}
    if operation == 'roots':
        return {}
    if operation == 'browse':
        return {
            'storage_id': _clean_storage_id(body.get('storage_id')),
            'path': _clean_path(body.get('path', ''), required=False),
            'show_hidden': _optional_bool(body.get('show_hidden'), 'show_hidden', False),
            'sort': _validate_choice(body.get('sort'), 'sort', {'name', 'size', 'modified', 'kind'}, 'name'),
            'order': _validate_choice(body.get('order'), 'order', {'asc', 'desc'}, 'asc'),
            'offset': _bounded_int(body.get('offset'), 'offset', 0, 10_000_000, 0),
            'limit': _bounded_int(body.get('limit'), 'limit', 1, MAX_PAGE_SIZE, 100),
        }
    if operation == 'search':
        return {
            'storage_id': _clean_storage_id(body.get('storage_id')),
            'path': _clean_path(body.get('path', ''), required=False),
            'query': _clean_string(body.get('query'), 'query', max_len=MAX_QUERY_CHARS),
            'show_hidden': _optional_bool(body.get('show_hidden'), 'show_hidden', False),
            'limit': _bounded_int(body.get('limit'), 'limit', 1, MAX_PAGE_SIZE, 100),
        }
    if operation in {'preview', 'download'}:
        return {
            'storage_id': _clean_storage_id(body.get('storage_id')),
            'path': _clean_path(body.get('path')),
            'max_bytes': get_file_limits()['preview_max_bytes' if operation == 'preview' else 'max_transfer_bytes'],
        }
    if operation == 'upload':
        return {
            'storage_id': _clean_storage_id(body.get('storage_id')),
            'path': _clean_path(body.get('path', ''), required=False),
            'name': _clean_filename(body.get('name')),
            'size': _bounded_int(body.get('size'), 'size', 0, get_file_limits()['max_transfer_bytes']),
            'conflict_policy': _validate_choice(
                body.get('conflict_policy'),
                'conflict_policy',
                {'fail', 'rename', 'replace'},
                'rename',
            ),
        }
    raise FileBrowserError('Unsupported file operation', 'invalid_request', 400)


def _validate_choice(value: Any, field: str, allowed: set[str], default: str) -> str:
    if value is None or value == '':
        return default
    if not isinstance(value, str) or value not in allowed:
        raise FileBrowserError(f'{field} is invalid')
    return value


def sanitize_spec_for_agent(job: FileJob) -> dict[str, Any]:
    spec = dict(job.request_json or {})
    if job.operation == 'upload':
        limits = get_file_limits()
        spec['max_bytes'] = limits['max_transfer_bytes']
        path = job_file_path(job.id, UPLOAD_SOURCE_SUFFIX)
        if path.exists():
            spec['sha256'] = _cached_source_sha256(job, path)
    return spec


def _cached_source_sha256(job: FileJob, path: Path) -> str:
    result = dict(job.request_json or {})
    digest = result.get('sha256')
    if isinstance(digest, str) and _HEX64_RE.match(digest):
        return digest
    computed, _size = sha256_file(path)
    result['sha256'] = computed
    job.request_json = result
    return computed


# ---------------------------------------------------------------------------
# Job lifecycle
# ---------------------------------------------------------------------------

def _job_ttl(operation: str) -> int:
    limits = get_file_limits()
    if operation in BROWSE_OPERATIONS:
        return limits['browse_ttl_seconds']
    return limits['transfer_ttl_seconds']


def _new_token(job: FileJob) -> str:
    token = secrets.token_urlsafe(32)
    job.token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
    return token


def create_file_job(
    device: AgentDevice,
    operation: str,
    spec: dict[str, Any],
    *,
    parent_id: int | None,
    upload_source: Path | None = None,
    upload_sha256: str | None = None,
) -> tuple[FileJob, str]:
    if not is_file_platform_supported(device):
        raise FileBrowserError('File browsing is not supported on this device', 'unsupported_platform', 400)
    if device.status != 'approved':
        raise FileBrowserError('File browsing is available after the device is approved', 'device_not_approved', 409)
    if not _agent_online(device.system_id):
        raise FileBrowserError('The device is offline. File browsing needs a live connection.', 'device_offline', 409)
    spec = dict(spec)
    if upload_sha256 and _HEX64_RE.match(str(upload_sha256).lower()):
        spec['sha256'] = str(upload_sha256).lower()
    now = utcnow()
    job = FileJob(
        id=secrets.token_hex(16),
        system_id=device.system_id,
        parent_id=parent_id,
        operation=operation,
        status='queued',
        request_json=spec,
        progress_current=0,
        progress_total=spec.get('size') if operation == 'upload' else None,
        cancel_requested=False,
        created_at=now,
        updated_at=now,
        expires_at=now + timedelta(seconds=_job_ttl(operation)),
    )
    token = _new_token(job)
    if upload_source is not None:
        source_path = job_file_path(job.id, UPLOAD_SOURCE_SUFFIX)
        upload_source.replace(source_path)
        _cached_source_sha256(job, source_path)
    db.session.add(job)
    db.session.commit()
    return job, token


def dispatch_file_job(job: FileJob, token: str, *, resume_offset: int = 0) -> None:
    """Send the start command once. Files are never queued for offline replay."""
    from src.agent.helper import AgentConnectionManager

    args = {
        'job_id': job.id,
        'operation': job.operation,
        'token': token,
        'spec': sanitize_spec_for_agent(job),
    }
    if resume_offset:
        args['resume_offset'] = int(resume_offset)
    try:
        success, message, data = AgentConnectionManager.send_command_sync(
            job.system_id,
            'file_job_start',
            '',
            args,
            timeout=12,
            queue_if_offline=False,
        )
    except Exception:  # pragma: no cover - defensive around transport errors
        _LOGGER.exception('Failed to dispatch file job %s', job.id)
        success, message, data = False, '', None
    fresh = db.session.get(FileJob, job.id)
    if fresh is None:
        return
    if isinstance(data, dict) and data.get('job_id') and data.get('job_id') != fresh.id:
        success = False
    if fresh.status != 'queued':
        return
    if success:
        fresh.status = 'running'
        fresh.updated_at = utcnow()
    else:
        lowered = (message or '').lower()
        if 'offline' in lowered:
            code, public_message = 'device_offline', 'The device is offline. File browsing needs a live connection.'
        elif 'unsupported' in lowered or 'unknown action' in lowered:
            code, public_message = 'agent_unsupported', 'This device agent needs an update to support files.'
        elif 'timed out' in lowered or 'timeout' in lowered:
            code, public_message = 'agent_timeout', 'The device did not answer in time.'
        else:
            code, public_message = 'agent_rejected', 'The device could not start the file operation.'
        _fail_job(fresh, code, public_message)
        db.session.commit()
        return
    db.session.commit()


def request_file_access(device: AgentDevice) -> dict[str, Any]:
    """Ask an Android agent to open the all-files access screen."""
    if _platform(device) != 'android':
        raise FileBrowserError('File access setup is only available on Android', 'unsupported_platform', 400)
    if device.status != 'approved':
        raise FileBrowserError('File access is available after the device is approved', 'device_not_approved', 409)
    if not _agent_online(device.system_id):
        raise FileBrowserError('The device is offline. File access needs a live connection.', 'device_offline', 409)
    from src.agent.helper import AgentConnectionManager

    try:
        success, message, data = AgentConnectionManager.send_command_sync(
            device.system_id,
            'file_access_request',
            '',
            {},
            timeout=12,
            queue_if_offline=False,
        )
    except Exception:  # pragma: no cover - defensive around transport errors
        _LOGGER.exception('Failed to request file access for %s', device.system_id)
        success, message, data = False, '', None
    if not success:
        lowered = (message or '').lower()
        if 'offline' in lowered:
            raise FileBrowserError('The device is offline. File access needs a live connection.', 'device_offline', 409)
        if 'unsupported' in lowered or 'unknown action' in lowered:
            raise FileBrowserError('This device agent needs an update to support files', 'agent_unsupported', 409)
        if 'timed out' in lowered or 'timeout' in lowered:
            raise FileBrowserError('The device did not answer in time.', 'agent_timeout', 504)
        raise FileBrowserError('The device could not open file access settings.', 'agent_rejected', 409)
    opened = bool(data.get('opened')) if isinstance(data, dict) else False
    return {'opened': opened}


def get_parent_job(device: AgentDevice, job_id: str) -> FileJob | None:
    return FileJob.query.filter_by(id=job_id, system_id=device.system_id).first()


def cancel_job(job: FileJob) -> FileJob:
    if job.status in TERMINAL_STATUSES:
        return job
    with _job_lock(job.id):
        if job.status in TERMINAL_STATUSES:
            return job
        job.cancel_requested = True
        job.status = 'canceled'
        job.error_code = 'canceled'
        job.error_message = 'Canceled'
        job.token_hash = None
        job.updated_at = utcnow()
        remove_job_files(job.id)
        db.session.commit()
    return job


def retry_job(job: FileJob) -> tuple[FileJob, str]:
    if job.operation not in RETRYABLE_OPERATIONS:
        raise FileBrowserError('Only file transfers can be retried', 'invalid_request', 409)
    if job.status not in {'failed', 'canceled'}:
        raise FileBrowserError('Only failed or canceled transfers can be retried', 'invalid_request', 409)
    if not _agent_online(job.system_id):
        raise FileBrowserError('The device is offline. File browsing needs a live connection.', 'device_offline', 409)
    now = utcnow()
    limits = get_file_limits()
    resume_offset = 0
    if job.operation in {'download', 'preview'}:
        content = job_file_path(job.id, TRANSFER_FILE_SUFFIX)
        resume_offset = content.stat().st_size if content.exists() else 0
        max_bytes = limits['preview_max_bytes'] if job.operation == 'preview' else limits['max_transfer_bytes']
        if resume_offset > max_bytes:
            resume_offset = 0
            content.unlink(missing_ok=True)
    else:
        source = job_file_path(job.id, UPLOAD_SOURCE_SUFFIX)
        if not source.exists():
            raise FileBrowserError('The staged upload is no longer available. Upload the file again.', 'upload_expired', 410)
        request_json = dict(job.request_json or {})
        request_json['sha256'] = _cached_source_sha256(job, source)
        job.request_json = request_json
        resume_offset = max(0, min(job.progress_current or 0, source.stat().st_size))
    job.status = 'queued'
    job.error_code = None
    job.error_message = None
    job.result_json = None
    job.cancel_requested = False
    job.progress_current = resume_offset
    job.updated_at = now
    job.expires_at = now + timedelta(seconds=_job_ttl(job.operation))
    token = _new_token(job)
    db.session.commit()
    return job, token


def _fail_job(job: FileJob, code: str, message: str) -> None:
    job.status = 'failed'
    job.error_code = code[:64]
    job.error_message = (message or 'File operation failed')[:512]
    job.token_hash = None
    job.updated_at = utcnow()
    # Failed transfers keep their partial content only for downloads so Retry can
    # resume. Upload source staging is always retained for retry.
    if job.operation in BROWSE_OPERATIONS:
        remove_job_files(job.id)
    elif job.operation in {'download', 'preview'} and code in {
        'source_changed', 'integrity_mismatch', 'file_too_large', 'preview_too_large',
    }:
        remove_job_files(job.id)
        job.progress_current = 0


def expire_job(job: FileJob) -> None:
    with _job_lock(job.id):
        if job.status == 'expired':
            return
        job.status = 'expired'
        job.error_code = job.error_code or 'expired'
        job.error_message = job.error_message or 'This file operation expired.'
        job.token_hash = None
        job.cancel_requested = True
        job.updated_at = utcnow()
        remove_job_files(job.id)


def cleanup_expired_file_jobs(limit: int = 25) -> int:
    """Expire stale jobs and prune their temporary files. Safe to call often."""
    now = utcnow()
    candidates = FileJob.query.filter(
        FileJob.expires_at.isnot(None),
        FileJob.expires_at <= now,
        FileJob.status != 'expired',
    ).order_by(FileJob.expires_at.asc()).limit(limit).all()
    for job in candidates:
        expire_job(job)
        job.expires_at = now
    if candidates:
        db.session.commit()
    # Remove old terminal rows after one day so metadata does not accumulate.
    old_cutoff = now - timedelta(days=1)
    old_rows = FileJob.query.filter(
        FileJob.status == 'expired',
        FileJob.expires_at.isnot(None),
        FileJob.expires_at <= old_cutoff,
    ).limit(limit).all()
    for job in old_rows:
        remove_job_files(job.id)
        db.session.delete(job)
    if old_rows:
        db.session.commit()
    return len(candidates) + len(old_rows)


def job_is_expired(job: FileJob) -> bool:
    expires_at = as_utc(job.expires_at)
    return bool(expires_at and expires_at <= utcnow())


def serialize_job(job: FileJob) -> dict[str, Any]:
    operation = job.operation
    current = int(job.progress_current or 0)
    total = job.progress_total
    if total is not None:
        total = int(total)
    percent = None
    if total and total > 0:
        percent = max(0, min(100, int(current * 100 / total)))
    elif job.status in {'completed', 'failed', 'canceled'} and operation in HIDDEN_OPERATIONS:
        percent = 100 if job.status == 'completed' else 0
    content_url = None
    if job.status == 'completed' and operation in {'download', 'preview'}:
        content_url = f'/api/devices/{job.system_id}/files/jobs/{job.id}/content'
    retryable = (
        job.status in {'failed', 'canceled'}
        and operation in RETRYABLE_OPERATIONS
        and not (operation == 'upload' and not job_file_path(job.id, UPLOAD_SOURCE_SUFFIX).exists())
    )
    return {
        'id': job.id,
        'operation': operation,
        'status': job.status,
        'progress': {
            'current': current,
            'total': total,
            'percent': percent,
        },
        'cancel_requested': bool(job.cancel_requested),
        'result': job.result_json,
        'error': (
            {
                'code': job.error_code or 'error',
                'message': job.error_message or 'File operation failed',
            }
            if job.error_code or job.error_message
            else None
        ),
        'content_url': content_url,
        'content_expires_at': job.expires_at.isoformat() if content_url and job.expires_at else None,
        'retryable': retryable,
        'created_at': job.created_at.isoformat() if job.created_at else None,
        'updated_at': job.updated_at.isoformat() if job.updated_at else None,
        'expires_at': job.expires_at.isoformat() if job.expires_at else None,
    }


# ---------------------------------------------------------------------------
# Agent authentication and result normalization
# ---------------------------------------------------------------------------

def authenticate_agent_job(job_id: str) -> FileJob | None:
    header = request.headers.get('Authorization', '')
    if not header.startswith('Bearer '):
        return None
    token = header[len('Bearer '):].strip()
    if not token or len(token) > 256:
        return None
    digest = hashlib.sha256(token.encode('utf-8')).hexdigest()
    job = FileJob.query.filter_by(id=job_id, token_hash=digest).first()
    if job is None:
        return None
    if not hmac.compare_digest(job.token_hash or '', digest):
        return None
    if job_is_expired(job):
        return None
    if job.status not in {'queued', 'running'}:
        return None
    return job


def ensure_callback_json_limit() -> None:
    length = request.content_length or 0
    if length > MAX_CALLBACK_BYTES:
        raise FileBrowserError('Request body is too large', 'invalid_request', 413)


def _clip(value: Any, max_len: int, default: str = '') -> str:
    if not isinstance(value, str):
        return default
    cleaned = ''.join(ch for ch in value if ch == '\n' or ch == '\t' or ord(ch) >= 32)
    return cleaned[:max_len]


def _safe_int(value: Any, default: int = 0, *, minimum: int = 0, maximum: int = 2**63 - 1) -> int:
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(number, maximum))


def _safe_bool(value: Any, default: bool = False) -> bool:
    return value if isinstance(value, bool) else default


def _safe_sha256(value: Any) -> str:
    if not isinstance(value, str):
        return ''
    cleaned = value.strip().lower()
    return cleaned if _HEX64_RE.match(cleaned) else ''


def _preview_extension(name: str) -> str:
    lower = name.lower()
    if lower in {'makefile', 'dockerfile', 'gitignore', '.gitignore', '.env'}:
        return lower.rsplit('.', 1)[-1]
    _stem, dot, ext = lower.rpartition('.')
    return ext if dot else ''


def classify_preview(name: str, mime: str = '', *, size: int | None = None) -> tuple[str, str]:
    limits = get_file_limits()
    if size is not None and size > limits['preview_max_bytes']:
        return 'none', 'application/octet-stream'
    ext = _preview_extension(name or '')
    if ext in _PREVIEW_MIME:
        return _PREVIEW_MIME[ext]
    normalized_mime = (mime or '').split(';', 1)[0].strip().lower()
    if ext in _TEXT_EXTENSIONS or normalized_mime.startswith('text/') or normalized_mime in _TEXT_MIMES:
        return 'text', 'text/plain'
    return 'none', 'application/octet-stream'


def safe_download_name(name: Any, fallback: str = 'download') -> str:
    cleaned = _clip(name, 255, '').replace('/', '_').replace('\\', '_').strip()
    cleaned = ''.join(ch for ch in cleaned if ord(ch) >= 32 and ord(ch) != 127)
    if not cleaned or cleaned in {'.', '..'}:
        return fallback
    return cleaned


def normalize_entry(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = safe_download_name(raw.get('name'), '')
    if not name:
        return None
    path = _clip(raw.get('path'), MAX_PATH_CHARS, '')
    if not path:
        return None
    kind = raw.get('kind') if raw.get('kind') in {'file', 'directory'} else 'file'
    size = _safe_int(raw.get('size'), 0) if kind == 'file' else None
    modified = raw.get('modified')
    modified_text = None
    if isinstance(modified, (int, float)) and not isinstance(modified, bool):
        try:
            modified_text = datetime.fromtimestamp(float(modified), tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            modified_text = None
    elif isinstance(modified, str):
        modified_text = _clip(modified, 64, '') or None
    mime = _clip(raw.get('mime'), 128, '') or 'application/octet-stream'
    preview_kind, preview_mime = classify_preview(name, mime, size=size) if kind == 'file' else ('none', 'application/octet-stream')
    return {
        'name': name,
        'path': path,
        'kind': kind,
        'size': size,
        'modified': modified_text,
        'mime': mime,
        'preview_kind': preview_kind,
        'preview_mime': preview_mime,
        'readable': _safe_bool(raw.get('readable'), True),
        'writable': _safe_bool(raw.get('writable'), False),
    }


def _normalize_entries(raw: Any, max_entries: int = MAX_PAGE_SIZE) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    entries = []
    for item in raw[:max_entries]:
        normalized = normalize_entry(item)
        if normalized is not None:
            entries.append(normalized)
    return entries


def _normalize_breadcrumbs(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    crumbs = []
    for item in raw[:64]:
        if not isinstance(item, dict):
            continue
        name = _clip(item.get('name'), 120, '')
        path = _clip(item.get('path'), MAX_PATH_CHARS, '')
        if name and path:
            crumbs.append({'name': name, 'path': path})
    return crumbs


def normalize_result(job: FileJob, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise FileBrowserError('The device returned an invalid result', 'invalid_result', 422)
    if len(json.dumps(raw, separators=(',', ':')).encode('utf-8')) > MAX_RESULT_BYTES:
        raise FileBrowserError('The device result is too large', 'invalid_result', 422)
    operation = job.operation
    if operation == 'roots':
        storages = []
        for item in (raw.get('storages') if isinstance(raw.get('storages'), list) else [])[:32]:
            if not isinstance(item, dict):
                continue
            storage_id = _clip(item.get('id'), MAX_STORAGE_ID_CHARS, '')
            name = _clip(item.get('name'), 120, '')
            if not storage_id or not name:
                continue
            state = item.get('access_state') if item.get('access_state') in {'ready', 'permission_required', 'unavailable'} else 'ready'
            kind = item.get('kind') if item.get('kind') in {'internal', 'removable', 'network', 'other'} else 'other'
            storages.append({
                'id': storage_id,
                'name': name,
                'kind': kind,
                'readable': _safe_bool(item.get('readable'), state == 'ready'),
                'writable': _safe_bool(item.get('writable'), False),
                'access_state': state,
                'message': _clip(item.get('message'), 300, ''),
            })
        return {
            'storages': storages,
            'permission_message': _clip(raw.get('permission_message'), 400, ''),
        }
    if operation == 'browse':
        entries = _normalize_entries(raw.get('entries'))
        total = raw.get('total')
        total_value = _safe_int(total, 0) if total is not None else None
        next_offset = raw.get('next_offset')
        next_offset_value = _safe_int(next_offset, 0) if next_offset is not None else None
        return {
            'storage_id': _clip(raw.get('storage_id'), MAX_STORAGE_ID_CHARS, ''),
            'path': _clip(raw.get('path'), MAX_PATH_CHARS, ''),
            'breadcrumbs': _normalize_breadcrumbs(raw.get('breadcrumbs')),
            'entries': entries,
            'total': total_value,
            'next_offset': next_offset_value,
        }
    if operation == 'search':
        return {
            'query': _clip(raw.get('query'), MAX_QUERY_CHARS, ''),
            'entries': _normalize_entries(raw.get('entries')),
            'scanned': _safe_int(raw.get('scanned'), 0),
            'truncated': _safe_bool(raw.get('truncated')),
        }
    if operation in {'download', 'preview'}:
        content = job_file_path(job.id, TRANSFER_FILE_SUFFIX)
        if not content.exists():
            raise FileBrowserError('The transferred file is missing', 'invalid_result', 422)
        actual_hash, actual_size = sha256_file(content)
        reported_size = _safe_int(raw.get('size'), -1, minimum=-1)
        reported_hash = _safe_sha256(raw.get('sha256'))
        if reported_size != actual_size or reported_hash != actual_hash:
            raise FileBrowserError('The file transfer could not be verified', 'integrity_mismatch', 422)
        limits = get_file_limits()
        if operation == 'preview' and actual_size > limits['preview_max_bytes']:
            raise FileBrowserError('This file is too large to preview', 'preview_too_large', 413)
        name = safe_download_name(raw.get('name'), 'download')
        mime = _clip(raw.get('mime'), 128, '') or mimetypes.guess_type(name)[0] or 'application/octet-stream'
        preview_kind, preview_mime = classify_preview(name, mime, size=actual_size)
        job.progress_current = actual_size
        job.progress_total = actual_size
        return {
            'name': name,
            'size': actual_size,
            'mime': mime,
            'sha256': actual_hash,
            'preview_kind': preview_kind,
            'preview_mime': preview_mime,
        }
    if operation == 'upload':
        source = job_file_path(job.id, UPLOAD_SOURCE_SUFFIX)
        if not source.exists():
            raise FileBrowserError('The staged upload is missing', 'invalid_result', 422)
        source_hash, source_size = sha256_file(source)
        reported_hash = _safe_sha256(raw.get('sha256'))
        reported_size = _safe_int(raw.get('size'), -1, minimum=-1)
        if reported_hash != source_hash or reported_size != source_size:
            raise FileBrowserError('The uploaded file could not be verified', 'integrity_mismatch', 422)
        final_name = safe_download_name(raw.get('name'), (job.request_json or {}).get('name', 'upload'))
        job.progress_current = source_size
        job.progress_total = source_size
        return {
            'name': final_name,
            'size': source_size,
            'sha256': source_hash,
            'replaced': _safe_bool(raw.get('replaced')),
        }
    raise FileBrowserError('Unsupported file operation', 'invalid_request', 400)


def mark_job_complete(job: FileJob, result: dict[str, Any]) -> None:
    limits = get_file_limits()
    job.status = 'completed'
    job.result_json = result
    job.error_code = None
    job.error_message = None
    job.token_hash = None
    job.updated_at = utcnow()
    ttl = limits['browse_ttl_seconds'] if job.operation in BROWSE_OPERATIONS else limits['transfer_ttl_seconds']
    job.expires_at = utcnow() + timedelta(seconds=ttl)


def mark_job_failed(job: FileJob, code: str, message: str) -> None:
    _fail_job(job, code, message)


# Content access for browser sessions is handled in the API blueprint using these
# helpers so authorization always runs against the current session.
def content_path_for_job(job: FileJob) -> Path:
    return job_file_path(job.id, TRANSFER_FILE_SUFFIX)


def upload_source_path_for_job(job: FileJob) -> Path:
    return job_file_path(job.id, UPLOAD_SOURCE_SUFFIX)


def parse_upload_size(value: Any) -> int:
    return _bounded_int(value, 'size', 0, get_file_limits()['max_transfer_bytes'])
