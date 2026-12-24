"""Optional companion services orchestrated by the workspace supervisor.

Two opt-in, non-fatal companion loops live here:

* package gate decision reporting reads the local package gate SQLite decision
  database and submits unsynced decisions to the workspace supervisor API;
* review dynamic-analysis worker polls review metadata and attaches bounded
  advisory analysis evidence for reviews that do not have it yet.

Both loops are disabled by default, run no more often than
``companion_interval_seconds``, skip while the control plane is offline, and
never raise into the workspace lifecycle reconciliation path. Their local
audit events use ``event_type='companion'`` and actions ``package_reporting``
and ``review_worker``. The supervisor bearer token is never included in audit
details or returned summaries.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from .security import utc_now

PACKAGE_REPORT_LIMIT = 100
MAX_REVIEWS_PER_TICK = 3
MAX_PROCESSED_REVIEW_IDS = 200
REVIEW_STATUSES = frozenset({'allowed', 'needs_parent_review', 'blocked'})

META_PACKAGE_LAST_AT = 'companion_package_reporting_last_run_at'
META_PACKAGE_LAST_OUTCOME = 'companion_package_reporting_last_outcome'
META_REVIEW_LAST_AT = 'companion_review_worker_last_run_at'
META_REVIEW_LAST_OUTCOME = 'companion_review_worker_last_outcome'
META_REVIEW_PROCESSED_IDS = 'companion_review_worker_processed_ids'

_TOKEN_VALUE_RE = re.compile(r'gws_sup_[A-Za-z0-9._~+/=-]+')
_BEARER_VALUE_RE = re.compile(r'(?i)\bbearer\s+\S+')


def sanitize_companion_text(config: Any, value: Any, *, limit: int = 500) -> str:
    """Return bounded, token-redacted text suitable for local audit data."""

    text = str(value if value is not None else '')
    token = getattr(config, 'token', None)
    if isinstance(token, str) and token:
        text = text.replace(token, '[redacted]')
    text = _TOKEN_VALUE_RE.sub('[redacted]', text)
    text = _BEARER_VALUE_RE.sub('Bearer [redacted]', text)
    text = ''.join(
        ch if (ord(ch) >= 32 and ord(ch) != 127) or ch == '\t' else ' '
        for ch in text
    )
    return text[: max(0, int(limit))]


class CompanionWorkers:
    """Rate-limited, fail-safe package-gate and review-runner companions."""

    def __init__(
        self,
        config: Any,
        store: Any,
        paths: Any,
        *,
        clock: Any = None,
        package_storage_factory: Any = None,
        package_reporter_factory: Any = None,
        package_sync: Any = None,
        review_worker_factory: Any = None,
    ) -> None:
        self.config = config
        self.store = store
        self.paths = paths
        self._clock = clock or time.time
        self._package_storage_factory = package_storage_factory
        self._package_reporter_factory = package_reporter_factory
        self._package_sync = package_sync
        self._review_worker_factory = review_worker_factory
        self._package_backend_cache: tuple[Any, Any, Any] | None = None

    # ------------------------------------------------------------- helpers

    def _now(self, now: Any = None) -> float:
        value = self._clock() if now is None else now
        return float(value)

    def _interval(self) -> float:
        return float(getattr(self.config, 'companion_interval_seconds', 30))

    def _due(self, meta_key: str, now: float) -> bool:
        raw = self.store.get_meta(meta_key)
        last: float | None = None
        if raw not in (None, ''):
            try:
                last = float(raw)
            except (TypeError, ValueError):
                last = None
        if last is not None:
            elapsed = now - last
            if 0 <= elapsed < self._interval():
                return False
        # Record the attempt before doing work so failures are rate-limited too.
        self.store.set_meta(meta_key, f'{now:.6f}')
        return True

    def _set_meta(self, key: str, value: str) -> None:
        try:
            self.store.set_meta(key, value)
        except Exception:  # noqa: BLE001 - metadata is best-effort observability
            pass

    def _audit(
        self,
        action: str,
        outcome: str,
        *,
        detail: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        payload = dict(data or {})
        payload['detail'] = sanitize_companion_text(self.config, detail, limit=500)
        self.store.append_event(
            event_type='companion',
            action=action,
            actor='supervisor',
            outcome=outcome,
            target=getattr(self.config, 'workspace_public_id', None),
            data=payload,
            occurred_at=utc_now(),
        )

    def _failure_text(self, exc: Exception) -> str:
        message = str(exc) or type(exc).__name__
        return sanitize_companion_text(
            self.config, f'{type(exc).__name__}: {message}', limit=500,
        )

    # --------------------------------------------------------- package gate

    def _package_backend(self):
        if self._package_backend_cache is not None:
            return self._package_backend_cache
        storage_cls = self._package_storage_factory
        reporter_cls = self._package_reporter_factory
        sync_fn = self._package_sync
        if storage_cls is None or reporter_cls is None or sync_fn is None:
            from ._siblings import ensure_sibling_packages

            ensure_sibling_packages()
            from guardian_package_gate.reporting import (
                SupervisorPackageReporter,
                sync_decisions,
            )
            from guardian_package_gate.storage import Storage

            if storage_cls is None:
                storage_cls = Storage
            if reporter_cls is None:
                reporter_cls = SupervisorPackageReporter
            if sync_fn is None:
                sync_fn = sync_decisions
        self._package_backend_cache = (storage_cls, reporter_cls, sync_fn)
        return self._package_backend_cache

    def run_package_reporting(
        self,
        api_client: Any = None,
        workspace_public_id: str | None = None,
        token: str | None = None,
        *,
        offline: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Sync local package-gate decisions to the supervisor API once per interval.

        The API client parameter is accepted for symmetry with supervisor
        wiring; the package reporting helper uses its own bound HTTP reporter
        with the same workspace URL and token and does not execute package code.
        """

        if offline:
            return {'ran': False, 'skipped': 'offline'}
        if not bool(getattr(self.config, 'package_reporting_enabled', False)):
            return {'ran': False, 'skipped': 'disabled'}
        try:
            now_value = self._now(now)
            if not self._due(META_PACKAGE_LAST_AT, now_value):
                return {'ran': False, 'skipped': 'interval'}
        except Exception as exc:  # noqa: BLE001 - companion boundary
            return {
                'ran': False, 'ok': False, 'error': self._failure_text(exc),
            }

        public_id = workspace_public_id or getattr(
            self.config, 'workspace_public_id', '',
        )
        token_value = token or getattr(self.config, 'token', '')
        storage = None
        try:
            data_dir = getattr(self.config, 'package_gate_data_dir', None)
            if not isinstance(data_dir, (str, Path)) or not str(data_dir):
                raise RuntimeError('package_gate_data_dir is not configured')
            storage_cls, reporter_cls, sync_fn = self._package_backend()
            db_path = Path(data_dir) / 'gate.sqlite3'
            storage = storage_cls(db_path)
            reporter = reporter_cls(
                self.config.server_url, public_id, token_value,
            )
            result = sync_fn(
                storage,
                reporter,
                getattr(self.config, 'package_gate_workspace_id', 'default'),
                limit=PACKAGE_REPORT_LIMIT,
            )
            if not isinstance(result, dict):
                result = {'checked': 0, 'synced': 0, 'last_decision_id': None}
            checked = int(result.get('checked') or 0)
            synced = int(result.get('synced') or 0)
            detail = (
                'Package gate reporting applied: '
                f'checked={checked} synced={synced}.'
            )
            data = {
                'checked': checked,
                'synced': synced,
                'last_decision_id': result.get('last_decision_id'),
                'workspace_id': getattr(
                    self.config, 'package_gate_workspace_id', 'default',
                ),
            }
            self._audit('package_reporting', 'applied', detail=detail, data=data)
            self._set_meta(META_PACKAGE_LAST_OUTCOME, 'applied')
            return {'ran': True, 'ok': True, 'result': result}
        except Exception as exc:  # noqa: BLE001 - companion failure is non-fatal
            message = self._failure_text(exc)
            try:
                self._audit(
                    'package_reporting',
                    'failed',
                    detail=message,
                    data={'error_type': type(exc).__name__[:80]},
                )
            except Exception:  # noqa: BLE001 - never break lifecycle auditing
                pass
            self._set_meta(META_PACKAGE_LAST_OUTCOME, 'failed')
            return {'ran': True, 'ok': False, 'error': message}
        finally:
            if storage is not None:
                close = getattr(storage, 'close', None)
                if callable(close):
                    try:
                        close()
                    except Exception:  # noqa: BLE001 - close best effort
                        pass

    # ------------------------------------------------------- review worker

    def _processed_ids(self) -> list[str]:
        raw = self.store.get_meta(META_REVIEW_PROCESSED_IDS)
        if not raw:
            return []
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            return []
        if not isinstance(parsed, list):
            return []
        result: list[str] = []
        for item in parsed:
            if isinstance(item, str) and item and item not in result:
                result.append(item[:240])
        return result[-MAX_PROCESSED_REVIEW_IDS:]

    def _save_processed_ids(self, ids: list[str]) -> None:
        bounded = ids[-MAX_PROCESSED_REVIEW_IDS:]
        self.store.set_meta(
            META_REVIEW_PROCESSED_IDS,
            json.dumps(bounded, separators=(',', ':')),
        )

    @staticmethod
    def _review_key(review: dict[str, Any]) -> str | None:
        request_id = review.get('request_id')
        if isinstance(request_id, str) and request_id.strip():
            return request_id.strip()[:240]
        review_id = review.get('id')
        if isinstance(review_id, int) and not isinstance(review_id, bool) and review_id > 0:
            return str(review_id)
        if isinstance(review_id, str) and review_id.strip():
            return review_id.strip()[:240]
        return None

    @staticmethod
    def _review_ref(review: dict[str, Any]) -> str | int | None:
        request_id = review.get('request_id')
        if isinstance(request_id, str) and request_id.strip():
            return request_id.strip()
        review_id = review.get('id')
        if isinstance(review_id, int) and not isinstance(review_id, bool) and review_id > 0:
            return review_id
        if isinstance(review_id, str) and review_id.strip():
            return review_id.strip()
        return None

    def _project_dir(self, public_id: str) -> Path | None:
        try:
            if not self.paths.workspace_exists(public_id):
                return None
            workspace_dir = self.paths.workspace_dir(public_id)
        except Exception:
            return None
        project = workspace_dir / 'project'
        try:
            if project.is_symlink() or not project.is_dir():
                return None
        except OSError:
            return None
        return project

    def _make_review_worker(self, client: Any, allowed_root: Path) -> Any:
        if self._review_worker_factory is not None:
            return self._review_worker_factory(client, allowed_root)
        from ._siblings import ensure_sibling_packages

        ensure_sibling_packages()
        from guardian_review_runner.worker import ReviewAnalysisWorker

        return ReviewAnalysisWorker(
            client, allowed_source_root=allowed_root,
        )

    def _review_client(self, public_id: str, token: str) -> Any:
        from ._siblings import ensure_sibling_packages

        ensure_sibling_packages()
        from guardian_review_runner.bridge import SupervisorReviewClient

        return SupervisorReviewClient(
            self.config.server_url, public_id, token,
        )

    def run_review_worker(
        self,
        api_client: Any = None,
        workspace_public_id: str | None = None,
        token: str | None = None,
        *,
        offline: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Analyze a bounded number of pending reviews once per interval."""

        if offline:
            return {'ran': False, 'skipped': 'offline'}
        if not bool(getattr(self.config, 'review_worker_enabled', False)):
            return {'ran': False, 'skipped': 'disabled'}
        try:
            now_value = self._now(now)
            if not self._due(META_REVIEW_LAST_AT, now_value):
                return {'ran': False, 'skipped': 'interval'}
        except Exception as exc:  # noqa: BLE001 - companion boundary
            return {
                'ran': False, 'ok': False, 'error': self._failure_text(exc),
            }

        public_id = workspace_public_id or getattr(
            self.config, 'workspace_public_id', '',
        )
        token_value = token or getattr(self.config, 'token', '')
        processed = 0
        analysis_failed = 0
        errors: list[str] = []
        checked = 0
        try:
            if api_client is None:
                from .api import WorkspaceApiClient

                api_client = WorkspaceApiClient(
                    self.config.server_url, public_id, token_value,
                )
            reviews = api_client.list_reviews()
            if not isinstance(reviews, (list, tuple)):
                raise RuntimeError('review list response was not a list')
            checked = len(reviews)
            processed_ids = self._processed_ids()
            processed_set = set(processed_ids)

            project_dir = self._project_dir(public_id)
            if project_dir is None:
                detail = (
                    'Review worker skipped: workspace project directory is not present.'
                )
                self._audit(
                    'review_worker', 'applied', detail=detail,
                    data={
                        'checked': checked, 'processed': 0, 'failed': 0,
                        'skipped': 'project_missing',
                    },
                )
                self._set_meta(META_REVIEW_LAST_OUTCOME, 'applied')
                return {
                    'ran': True, 'ok': True, 'checked': checked,
                    'processed': 0, 'failed': 0,
                    'skipped': 'project_missing',
                }

            command = tuple(getattr(self.config, 'review_worker_command', ()))
            if len(command) < 2:
                raise RuntimeError('review_worker_command is not configured')
            script_path = project_dir / command[1]
            try:
                script_ok = (
                    not script_path.is_symlink() and script_path.is_file()
                )
            except OSError:
                script_ok = False
            if not script_ok:
                detail = (
                    'Review worker skipped: configured analysis script '
                    f'{command[1]} is not present in the workspace project.'
                )
                self._audit(
                    'review_worker', 'applied', detail=detail,
                    data={
                        'checked': checked, 'processed': 0, 'failed': 0,
                        'skipped': 'script_missing',
                    },
                )
                self._set_meta(META_REVIEW_LAST_OUTCOME, 'applied')
                return {
                    'ran': True, 'ok': True, 'checked': checked,
                    'processed': 0, 'failed': 0,
                    'skipped': 'script_missing',
                }

            candidates: list[tuple[str, dict[str, Any]]] = []
            for review in reviews:
                if not isinstance(review, dict):
                    continue
                if review.get('dynamic_analysis') is not None:
                    continue
                if review.get('status') not in REVIEW_STATUSES:
                    continue
                key = self._review_key(review)
                ref = self._review_ref(review)
                if key is None or ref is None or key in processed_set:
                    continue
                candidates.append((key, review))

            if not candidates:
                detail = 'Review worker found no pending reviews needing analysis.'
                self._audit(
                    'review_worker', 'applied', detail=detail,
                    data={
                        'checked': checked, 'processed': 0, 'failed': 0,
                    },
                )
                self._set_meta(META_REVIEW_LAST_OUTCOME, 'applied')
                return {
                    'ran': True, 'ok': True, 'checked': checked,
                    'processed': 0, 'failed': 0,
                }

            timeout = getattr(self.config, 'review_worker_timeout_seconds', 30)
            age_profile = getattr(
                self.config, 'review_worker_age_profile', 'eight12',
            )
            if not 5 <= int(timeout) <= 120:
                raise RuntimeError(
                    'review_worker_timeout_seconds must be within the review '
                    'runner bounds of 5..120 seconds.',
                )

            client = self._review_client(public_id, token_value)
            worker = self._make_review_worker(client, project_dir.parent)

            for key, review in candidates:
                if processed >= MAX_REVIEWS_PER_TICK:
                    break
                ref = self._review_ref(review)
                if ref is None:
                    continue
                try:
                    result = worker.analyze_review(
                        ref,
                        project_dir,
                        command=command,
                        timeout=timeout,
                        age_profile=age_profile,
                    )
                except Exception as exc:  # noqa: BLE001 - one review failure is isolated
                    errors.append(self._failure_text(exc))
                    continue
                processed += 1
                payload = (
                    result.get('analysis_payload')
                    if isinstance(result, dict) else None
                )
                if isinstance(payload, dict) and payload.get('status') == 'failed':
                    analysis_failed += 1
                if key not in processed_set:
                    processed_ids.append(key)
                    processed_set.add(key)
                self._save_processed_ids(processed_ids)

            if errors:
                detail = (
                    'Review worker completed with failures: '
                    f'processed={processed} failed={len(errors)}. '
                    + errors[-1]
                )
                self._audit(
                    'review_worker', 'failed', detail=detail,
                    data={
                        'checked': checked, 'processed': processed,
                        'failed': len(errors),
                        'analysis_failed': analysis_failed,
                        'error_type': 'ReviewWorkerError',
                    },
                )
                self._set_meta(META_REVIEW_LAST_OUTCOME, 'failed')
                return {
                    'ran': True, 'ok': False, 'checked': checked,
                    'processed': processed, 'failed': len(errors),
                    'analysis_failed': analysis_failed,
                    'error': errors[-1],
                }

            detail = (
                'Review worker applied advisory analysis: '
                f'checked={checked} processed={processed} '
                f'analysis_failed={analysis_failed}.'
            )
            self._audit(
                'review_worker', 'applied', detail=detail,
                data={
                    'checked': checked, 'processed': processed,
                    'failed': 0, 'analysis_failed': analysis_failed,
                },
            )
            self._set_meta(META_REVIEW_LAST_OUTCOME, 'applied')
            return {
                'ran': True, 'ok': True, 'checked': checked,
                'processed': processed, 'failed': 0,
                'analysis_failed': analysis_failed,
            }
        except Exception as exc:  # noqa: BLE001 - companion failure is non-fatal
            message = self._failure_text(exc)
            try:
                self._audit(
                    'review_worker', 'failed', detail=message,
                    data={
                        'checked': checked, 'processed': processed,
                        'failed': len(errors) + 1,
                        'error_type': type(exc).__name__[:80],
                    },
                )
            except Exception:  # noqa: BLE001 - never break lifecycle auditing
                pass
            self._set_meta(META_REVIEW_LAST_OUTCOME, 'failed')
            return {
                'ran': True, 'ok': False, 'checked': checked,
                'processed': processed, 'failed': len(errors) + 1,
                'error': message,
            }
