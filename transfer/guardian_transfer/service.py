"""Safe import and gated export mediary for Guardian workspace projects."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from .audit import TransferAuditStore
from .errors import (
    TransferConfigError,
    TransferConflict,
    TransferError,
    TransferGateError,
    TransferNotFound,
    TransferValidationError,
)
from .paths import (
    MAX_IMPORT_FILES,
    MAX_IMPORT_FILE_BYTES,
    MAX_IMPORT_TOTAL_BYTES,
    MAX_REVIEW_FILES,
    MAX_REVIEW_TOTAL_CHARS,
    MAX_REVIEW_FILE_CHARS,
    ensure_root,
    ensure_safe_target,
    is_within,
    normalize_relative_path,
    read_regular_file,
    sha256_bytes,
    write_new_file,
)

REQUEST_ID_PATTERN = re.compile(r'^[A-Za-z0-9_.-]{4,72}$')
ALLOWED_EXPORT_STATUSES = {'allowed'}
BLOCKED_EXPORT_STATUSES = {
    'blocked', 'needs_parent_review', 'held', 'not_allowed', 'learning_exercise', 'kept_paused',
}


def _now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def _overlaps(a, b):
    return is_within(a, b) or is_within(b, a)


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def _manifest_digest(manifest):
    return sha256_bytes(canonical_json(manifest).encode('utf-8'))


@dataclass(frozen=True)
class TransferConfig:
    project_root: Path
    import_root: Path
    export_root: Path
    state_dir: Path

    @classmethod
    def from_paths(cls, *, project_root, import_root, export_root, state_dir):
        project = ensure_root(project_root)
        inbox = ensure_root(import_root)
        outbox = ensure_root(export_root)
        state = ensure_root(state_dir)
        roots = {
            'project_root': project,
            'import_root': inbox,
            'export_root': outbox,
            'state_dir': state,
        }
        names = list(roots)
        for index, left in enumerate(names):
            for right in names[index + 1:]:
                if _overlaps(roots[left], roots[right]):
                    raise TransferConfigError(f'{left} and {right} must not overlap.')
        return cls(project_root=project, import_root=inbox, export_root=outbox, state_dir=state)


class TransferService:
    """Parent/background service meditating project imports and outward exports."""

    def __init__(self, config: TransferConfig, *, gate=None):
        self.config = config
        self.gate = gate
        self.store = TransferAuditStore(config.state_dir / 'transfer.sqlite')

    def close(self):
        self.store.close()

    # ----------------------------- import -----------------------------

    def import_files(self, paths):
        relative_paths = self._normalize_paths(paths, max_files=MAX_IMPORT_FILES)
        source_root = self.config.import_root
        project_root = self.config.project_root

        sources = []
        total = 0
        for relative in relative_paths:
            source = ensure_safe_target(source_root, relative)
            try:
                info = source.lstat()
            except FileNotFoundError as exc:
                raise TransferValidationError(f'Import file not found: {relative}.', code='file_not_found') from exc
            if not info.st_size and not source.is_file():
                raise TransferValidationError(f'Not a regular file: {relative}.', code='special_file_not_allowed')
            if info.st_size > MAX_IMPORT_FILE_BYTES:
                raise TransferValidationError(f'Import file is too large: {relative}.', code='file_too_large')
            total += info.st_size
            if total > MAX_IMPORT_TOTAL_BYTES:
                raise TransferValidationError('Import is too large in total.', code='import_too_large')
            target = ensure_safe_target(project_root, relative)
            if target.exists():
                raise TransferConflict(f'A project file already exists at {relative}.', code='file_exists')
            sources.append((relative, source))

        job_id = 'tr-' + uuid.uuid4().hex[:16]
        request_id = 'transfer-import-' + uuid.uuid4().hex
        copied = []
        try:
            for relative, source in sources:
                data = read_regular_file(source, max_bytes=MAX_IMPORT_FILE_BYTES)
                write_new_file(project_root, relative, data, mode=0o644, overwrite=False)
                copied.append((relative, sha256_bytes(data), len(data)))
            manifest = [{'path': path, 'sha256': digest, 'size': size} for path, digest, size in copied]
            digest = _manifest_digest(manifest)
            job = self.store.create_job(
                job_id=job_id,
                request_id=request_id,
                kind='import',
                status='completed',
                manifest_digest=digest,
                destination=None,
                detail={'files': manifest, 'outcome': 'completed'},
            )
            self._audit('transfer-import-' + job_id, job_id, 'import', 'completed', {'files': manifest})
            return {
                'success': True,
                'job_id': job_id,
                'status': 'completed',
                'files': manifest,
                'manifest_digest': digest,
                'job': job,
            }
        except Exception as exc:
            for relative, _digest, _size in copied:
                try:
                    target = project_root / relative
                    if target.exists():
                        target.unlink()
                except OSError:
                    pass
            code = getattr(exc, 'code', 'import_failed')
            status = getattr(exc, 'status_code', 500)
            self._audit('transfer-import-' + job_id, job_id, 'import', 'failed', {'code': code})
            if isinstance(exc, TransferError):
                raise
            raise TransferError('The import could not be completed.', code='import_failed', status_code=status) from exc

    # ----------------------------- export -----------------------------

    def export_files(self, paths, *, request_id=None, project_name='project', target='export', description=''):
        if self.gate is None:
            raise TransferGateError('A review gate is required for exports.', code='transfer_config_error', status_code=400)
        relative_paths = self._normalize_paths(paths, max_files=MAX_REVIEW_FILES)
        for relative in relative_paths:
            if relative == 'manifest.json' or relative.startswith('manifest.json/'):
                raise TransferValidationError('manifest.json is reserved for export metadata.', code='reserved_path')
        project_root = self.config.project_root
        project_name = self._validate_label(project_name, 'project_name', 80)
        target = self._validate_label(target, 'target', 200)
        if not isinstance(description, str) or len(description) > 500:
            raise TransferValidationError('description must be at most 500 characters.')
        if request_id is None:
            request_id = 'transfer-export-' + uuid.uuid4().hex
        if not isinstance(request_id, str) or not REQUEST_ID_PATTERN.match(request_id):
            raise TransferValidationError('request_id must be 4-72 characters of letters, digits, dot, dash or underscore.')

        files_payload = []
        manifest = []
        total_chars = 0
        for relative in relative_paths:
            source = ensure_safe_target(project_root, relative)
            try:
                source.lstat()
            except FileNotFoundError as exc:
                raise TransferValidationError(f'Project file not found: {relative}.', code='file_not_found') from exc
            data = read_regular_file(source, max_bytes=MAX_REVIEW_FILE_CHARS)
            try:
                text = data.decode('utf-8')
            except UnicodeDecodeError as exc:
                raise TransferError(
                    'Binary files need a deeper review path and cannot be exported by this static mediary.',
                    code='binary_review_unsupported',
                    status_code=422,
                ) from exc
            if '\x00' in text:
                raise TransferError(
                    'Binary files need a deeper review path and cannot be exported by this static mediary.',
                    code='binary_review_unsupported',
                    status_code=422,
                )
            total_chars += len(text)
            if total_chars > MAX_REVIEW_TOTAL_CHARS:
                raise TransferValidationError('Project selection is too large for static review.', code='export_too_large')
            files_payload.append({'path': relative, 'content': text})
            manifest.append({'path': relative, 'sha256': sha256_bytes(data), 'size': len(data)})
        manifest_digest = _manifest_digest(manifest)

        existing = self.store.get_job_by_request(request_id)
        if existing is not None:
            if existing['kind'] != 'export' or existing['manifest_digest'] != manifest_digest:
                raise TransferConflict(
                    'This request_id was already used with different export content.',
                    code='request_id_conflict',
                )
            if existing['status'] == 'completed':
                destination = self.config.export_root / existing['job_id']
                if not destination.is_dir() or destination.is_symlink():
                    raise TransferConflict('The completed export folder is missing.', code='export_missing')
                return {
                    'success': True,
                    'allowed': True,
                    'duplicate': True,
                    'job_id': existing['job_id'],
                    'status': 'completed',
                    'destination': str(destination),
                    'manifest_digest': manifest_digest,
                    'files': manifest,
                    'review': None,
                }
            job_id = existing['job_id']
            job = existing
        else:
            job_id = 'tr-' + uuid.uuid4().hex[:16]
            job = self.store.create_job(
                job_id=job_id,
                request_id=request_id,
                kind='export',
                status='review_pending',
                manifest_digest=manifest_digest,
                destination=None,
                detail={
                    'project_name': project_name,
                    'target': target,
                    'files': manifest,
                },
            )

        payload = {
            'request_id': request_id,
            'action_type': 'export_file',
            'project_name': project_name,
            'target': target,
            'description': description,
            'files': files_payload,
            'snapshot_digest': manifest_digest,
        }
        try:
            gate_result = self.gate.submit_export_review(payload)
        except Exception as exc:
            self._audit('transfer-export-review-' + job_id + '-' + uuid.uuid4().hex[:8], job_id, 'export_review', 'gate_failed', {'code': getattr(exc, 'code', 'review_gate_error')})
            raise
        review = gate_result['review']
        review_id = review.get('id')
        review_status = review.get('status')
        duplicate = bool(gate_result.get('duplicate'))
        self.store.update_job(job_id, status='review_' + str(review_status), review_id=review_id)
        self._audit(
            'transfer-export-review-' + job_id + '-' + uuid.uuid4().hex[:8],
            job_id,
            'export_review',
            str(review_status),
            {'review_id': review_id, 'request_id': request_id, 'manifest_digest': manifest_digest},
        )

        if review_status not in ALLOWED_EXPORT_STATUSES:
            final_status = review_status if review_status in BLOCKED_EXPORT_STATUSES else 'blocked'
            self.store.update_job(job_id, status=final_status)
            self._audit(
                'transfer-export-' + job_id + '-' + uuid.uuid4().hex[:8],
                job_id,
                'export',
                final_status,
                {'review_id': review_id, 'manifest_digest': manifest_digest},
            )
            return {
                'success': True,
                'allowed': False,
                'duplicate': duplicate,
                'job_id': job_id,
                'status': final_status,
                'review': review,
                'manifest_digest': manifest_digest,
                'files': manifest,
            }

        try:
            final_path = self._write_export(job_id, files_payload, manifest, manifest_digest, review_id, request_id)
        except Exception as exc:
            self.store.update_job(job_id, status='copy_failed')
            self._audit(
                'transfer-export-' + job_id + '-' + uuid.uuid4().hex[:8],
                job_id,
                'export',
                'copy_failed',
                {'review_id': review_id, 'code': getattr(exc, 'code', 'export_copy_failed')},
            )
            if isinstance(exc, TransferError):
                raise
            raise TransferError('The reviewed export could not be written.', code='export_copy_failed', status_code=500) from exc

        self.store.update_job(job_id, status='completed', destination=job_id)
        self._audit(
            'transfer-export-' + job_id + '-' + uuid.uuid4().hex[:8],
            job_id,
            'export',
            'completed',
            {'review_id': review_id, 'manifest_digest': manifest_digest, 'files': manifest},
        )
        return {
            'success': True,
            'allowed': True,
            'duplicate': duplicate,
            'job_id': job_id,
            'status': 'completed',
            'destination': str(final_path),
            'manifest_digest': manifest_digest,
            'files': manifest,
            'review': review,
        }

    def _write_export(self, job_id, files_payload, manifest, manifest_digest, review_id, request_id):
        outbox = self.config.export_root
        final_path = outbox / job_id
        if final_path.exists() or final_path.is_symlink():
            raise TransferConflict('Export destination already exists.', code='export_exists')
        stage = outbox / f'.{job_id}.tmp-{secrets.token_hex(4)}'
        stage.mkdir(mode=0o700)
        try:
            contents = {item['path']: item['content'] for item in files_payload}
            for entry in manifest:
                write_new_file(stage, entry['path'], contents[entry['path']].encode('utf-8'), mode=0o600, overwrite=False)
            manifest_doc = {
                'job_id': job_id,
                'request_id': request_id,
                'review_id': review_id,
                'snapshot_digest': manifest_digest,
                'created_at': _now_iso(),
                'files': manifest,
            }
            write_new_file(
                stage,
                'manifest.json',
                (json.dumps(manifest_doc, sort_keys=True, indent=2) + '\n').encode('utf-8'),
                mode=0o600,
                overwrite=False,
            )
            _fsync_dir(stage)
            if final_path.exists() or final_path.is_symlink():
                raise TransferConflict('Export destination already exists.', code='export_exists')
            os.rename(stage, final_path)
            _fsync_dir(outbox)
            return final_path
        except Exception:
            shutil.rmtree(stage, ignore_errors=True)
            raise

    # ----------------------------- helper -----------------------------

    @staticmethod
    def _normalize_paths(paths, *, max_files):
        if not isinstance(paths, (list, tuple)) or not paths:
            raise TransferValidationError('A non-empty list of relative file paths is required.')
        if len(paths) > max_files:
            raise TransferValidationError(f'At most {max_files} files may be processed at once.', code='too_many_files')
        normalized = []
        seen = set()
        for value in paths:
            relative = normalize_relative_path(value)
            if relative in seen:
                raise TransferValidationError(f'Duplicate file path: {relative}.')
            seen.add(relative)
            normalized.append(relative)
        return normalized

    @staticmethod
    def _validate_label(value, name, max_length):
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > max_length:
            raise TransferValidationError(f'{name} must be 1-{max_length} characters.')
        if any(ord(ch) < 32 for ch in value):
            raise TransferValidationError(f'{name} contains control characters.')
        return value.strip()

    def _audit(self, event_id, job_id, kind, outcome, detail):
        self.store.append(event_id=event_id, job_id=job_id, kind=kind, outcome=outcome, detail=detail)

    def list_events(self, limit=100):
        return self.store.list_events(limit=limit)

    def get_job(self, job_id):
        job = self.store.get_job(job_id)
        if job is None:
            raise TransferNotFound('Transfer job not found.')
        return job


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
