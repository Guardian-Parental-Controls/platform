"""Local workspace supervisor reconciliation loop."""

from __future__ import annotations

import logging
import time

from .api import WorkspaceApiClient
from .audit import LocalAuditStore
from .errors import (  # noqa: F401  (ApiError used by callers/tests)
    ApiError,
    BoundaryError,
    ConfigError,
    GatewayError,
    RuntimeFailure,
    SupervisorError,
)
from .gateway import (
    GatewayAdminClient,
    build_gateway_policy,
    gateway_event_to_local,
    gateway_policy_changed,
)
from .images import ImageCatalogue
from .runtime import PodmanRuntime, WorkspaceSpec
from .security import (
    isoformat_z,
    key_id_for,
    load_or_create_signing_key,
    parse_iso_datetime,
    public_key_b64,
    utc_now,
)
from .snapshots import SnapshotStore
from .storage import WorkspacePaths, quota_bytes

# The local supervisor independently refuses to run if the control plane's
# declared boundary is weakened. This is deliberately a duplicate of the
# server invariant map, not configuration.
REQUIRED_BOUNDARY = {
    'host_home_mounted': False,
    'host_device_access': False,
    'container_socket': False,
    'lan_access': False,
    'metadata_access': False,
    'direct_registry_egress': False,
    'package_gate_required': True,
    'gpu_access': False,
    'usb_access': False,
    'privilege_escalation': False,
    'raw_sockets': False,
    'nested_virtualization': False,
    'public_network_bypass': False,
}
DESIRED_STATES = ('running', 'paused', 'stopped', 'deleted')
ACTION_LABELS = {
    'launch': 'launch',
    'pause': 'pause',
    'stop': 'stop',
    'reset_tools': 'reset tools',
    'reset_clean': 'clean reset',
    'delete': 'delete',
}
DETAIL_MAX = 255
HEARTBEAT_SECONDS = 60.0
SESSION_STARTED_AT = 'session_started_at'
RESTART_BLOCK_REVISION = 'auto_restart_block_revision'
RESTART_BLOCK_DETAIL = 'auto_restart_block_detail'
SERVICE_ACTIVE = 'service_active'
REGISTERED_KEY_ID = 'registered_key_id'
CRASH_DETAIL = 'Workspace was recovered after an unexpected supervisor exit and left stopped. Use Launch to start it again.'
GATEWAY_AUDIT_LAST_SEQ = 'gateway_audit_last_seq'
GATEWAY_SYNC_STATE = 'gateway_sync_state'


class WorkspaceSupervisor:
    def __init__(self, config, *, api=None, runtime=None, store=None, paths=None,
                 images=None, snapshots=None, gateway=None, clock=None, sleeper=None):
        self.config = config
        self.log = logging.getLogger('guardian_supervisor')
        self.api = api or WorkspaceApiClient(
            config.server_url, config.workspace_public_id, config.token,
        )
        self.runtime = runtime or PodmanRuntime(config.podman_path)
        self.paths = paths or WorkspacePaths(config.workspaces_root)
        self.store = store or LocalAuditStore(config.state_dir / 'supervisor.db')
        self.images = images or ImageCatalogue.load(
            config.images_file, config.image_trusted_keys_file,
        )
        self.snapshots = snapshots or SnapshotStore(config.state_dir)
        if gateway is None and getattr(config, 'gateway_admin_url', ''):
            gateway = GatewayAdminClient(config.gateway_admin_url, config.gateway_admin_token)
        self.gateway = gateway
        self._clock = clock or time.monotonic
        self._sleep = sleeper or time.sleep
        self._key = None
        self._key_id = None
        self._public_key = None
        self._key_registered = False
        self._action_results = {}
        self._failure_key = None
        self._failure_detail = None
        self._last_report = None
        self._last_report_at = None
        self._recovering = False
        self._offline = False
        self.public_id = config.workspace_public_id

    # ------------------------------------------------------------------ key

    def ensure_signing_key(self):
        if self._key is None:
            key_path = self.config.state_dir / 'keys' / 'ed25519.pem'
            self._key = load_or_create_signing_key(key_path)
            self._key_id = key_id_for(self._key)
            self._public_key = public_key_b64(self._key)
            self._key_registered = self.store.get_meta(REGISTERED_KEY_ID) == self._key_id
        if not self._key_registered:
            try:
                result = self.api.register_signing_key(self._key_id, self._public_key)
            except ApiError as exc:
                if not exc.transient or self.store.get_cached_bootstrap() is None:
                    raise
                # Offline after a previous successful sync: keep signing local
                # queued events and register when the control plane returns.
                self.log.warning('Control plane unreachable; using existing workspace signing key offline')
                return self._key
            if (
                not isinstance(result, dict)
                or result.get('key_id') != self._key_id
                or result.get('public_key') != self._public_key
            ):
                raise SupervisorError('The control plane acknowledged a different signing key.')
            self._key_registered = True
            self.store.set_meta(REGISTERED_KEY_ID, self._key_id)
        return self._key

    # -------------------------------------------------------------- boundary

    def validate_bootstrap(self, bootstrap):
        if not isinstance(bootstrap, dict):
            raise BoundaryError('Control plane returned an invalid workspace state.')
        boundary = bootstrap.get('boundary')
        if not isinstance(boundary, dict):
            raise BoundaryError('Control plane did not provide the fixed isolation boundary.')
        for key, expected in REQUIRED_BOUNDARY.items():
            if boundary.get(key) is not expected:
                raise BoundaryError(
                    f'The declared isolation boundary is not acceptable ({key} must be {str(expected).lower()}).',
                )
        policy = bootstrap.get('policy')
        if not isinstance(policy, dict):
            raise BoundaryError('Control plane did not provide workspace policy.')
        revision = bootstrap.get('desired_revision')
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise BoundaryError('Control plane returned an invalid desired revision.')
        workspace = bootstrap.get('workspace')
        if not isinstance(workspace, dict) or workspace.get('public_id') != self.public_id:
            raise BoundaryError('Control plane returned state for a different workspace.')

    # --------------------------------------------------------------- events

    def _append_event(self, action, outcome, *, detail='', bootstrap=None, data=None, event_type='lifecycle'):
        bootstrap = bootstrap or {}
        payload = dict(data or {})
        payload.update({
            'desired_state': bootstrap.get('desired_state'),
            'desired_revision': bootstrap.get('desired_revision'),
            'profile_key': (bootstrap.get('profile') or {}).get('key'),
            'profile_version': (bootstrap.get('profile') or {}).get('profile_version'),
            'detail': (detail or '')[:1000],
        })
        return self.store.append_event(
            event_type=event_type,
            action=f'workspace.{action}',
            actor='supervisor',
            outcome=outcome,
            target=self.public_id,
            rule_id='rootless-podman',
            policy_version=bootstrap.get('policy_version'),
            data=payload,
            occurred_at=utc_now(),
        )

    # ---------------------------------------------------------------- spec

    def _spec_for(self, bootstrap):
        profile = bootstrap.get('profile') or {}
        image_id = self.images.resolve(profile)
        policy = bootstrap.get('policy') or {}
        quotas = policy.get('quotas') if isinstance(policy, dict) else None
        if not isinstance(quotas, dict):
            raise BoundaryError('Workspace policy is missing quota settings.')
        disk_mb = quotas.get('disk_mb')
        if isinstance(disk_mb, bool) or not isinstance(disk_mb, int) or not 512 <= disk_mb <= 51200:
            raise BoundaryError('Workspace disk quota is outside the supported range.')
        quota = quota_bytes(policy)
        layout = self.paths.layout(self.public_id)
        usage = self.paths.usage_bytes(self.public_id)
        if usage > quota:
            raise RuntimeFailure('Workspace storage quota is exceeded; increase the quota or reset the workspace.')
        try:
            spec = WorkspaceSpec(
                public_id=self.public_id,
                image_id=image_id,
                project_dir=str(layout['project']),
                env_dir=str(layout['env']),
                cpu_cores=quotas.get('cpu_cores'),
                memory_mb=quotas.get('memory_mb'),
            )
        except BoundaryError as exc:
            raise BoundaryError(str(exc)) from exc
        return spec, layout, quota

    def _resources(self, bootstrap, extra=None):
        policy = bootstrap.get('policy') or {}
        quotas = policy.get('quotas') if isinstance(policy, dict) else {}
        try:
            usage = self.paths.usage_bytes(self.public_id) if self.paths.workspace_exists(self.public_id) else 0
        except Exception:
            usage = None
        payload = {
            'runtime': 'rootless-podman',
            'runtime_mode': 'rootless',
            'network': self.network_runtime_label,
            'profile_key': (bootstrap.get('profile') or {}).get('key'),
            'policy_version': bootstrap.get('policy_version'),
            'disk_used_bytes': usage,
            'disk_quota_mb': quotas.get('disk_mb') if isinstance(quotas, dict) else None,
        }
        if extra:
            payload.update(extra)
        return payload

    # -------------------------------------------------------------- snapshots

    def _snapshot_project(self, bootstrap, reason, *, required=False):
        import json

        try:
            quota = quota_bytes(bootstrap.get('policy') or {})
            layout = self.paths.layout(self.public_id)
            info = self.snapshots.create(self.public_id, layout['project'], max_bytes=quota)
        except Exception as exc:  # noqa: BLE001
            detail = f'Project snapshot failed: {exc}'
            try:
                self._append_event(
                    'snapshot', 'failed', detail=detail, bootstrap=bootstrap,
                    data={'reason': reason, 'error_type': type(exc).__name__},
                )
            except SupervisorError:
                self.log.exception('Could not audit failed project snapshot')
            if required:
                if isinstance(exc, SupervisorError):
                    raise
                raise RuntimeFailure(detail) from exc
            self.log.warning('Snapshot failed for %s (%s): %s', self.public_id, reason, exc)
            return None
        self.store.set_meta('last_snapshot_json', json.dumps(info, sort_keys=True))
        self._append_event(
            'snapshot', 'applied', bootstrap=bootstrap,
            data={
                'reason': reason,
                'snapshot_sha256': info['sha256'],
                'snapshot_bytes': info['bytes'],
                'source_bytes': info['source_bytes'],
                'files': info['files'],
            },
        )
        return info

    # -------------------------------------------------------------- actions

    def _run_action(self, action, bootstrap):
        desired_state = bootstrap.get('desired_state')
        status = self.runtime.status(self.public_id)
        if action == 'launch':
            if status == 'running':
                return 'running', 'Workspace is already running.'
            if status == 'paused':
                self.runtime.unpause(self.public_id)
                return 'running', 'Workspace resumed.'
            spec, _layout, _quota = self._spec_for(bootstrap)
            self.runtime.launch(spec)
            return 'running', 'Workspace started.'
        if action == 'pause':
            if status == 'paused':
                return 'paused', 'Workspace is already paused.'
            if status in {'running'}:
                self.runtime.pause(self.public_id)
                return 'paused', 'Workspace paused.'
            return 'stopped', 'Workspace is stopped; there is no running process to pause.'
        if action == 'stop':
            if status in {'running', 'paused'}:
                self.runtime.stop(self.public_id)
            self._snapshot_project(bootstrap, 'stop')
            if status in {'running', 'paused'}:
                return 'stopped', 'Workspace stopped.'
            return 'stopped', 'Workspace is already stopped.'
        if action == 'reset_tools':
            if status is not None:
                self.runtime.stop(self.public_id)
                self.runtime.remove(self.public_id, missing_ok=True)
            self.paths.reset_tools(self.public_id)
            if desired_state == 'running':
                spec, _layout, _quota = self._spec_for(bootstrap)
                self.runtime.launch(spec)
                return 'running', 'Workspace tools reset and the workspace restarted.'
            return 'stopped', 'Workspace tools were reset.'
        if action == 'reset_clean':
            if status is not None:
                self.runtime.stop(self.public_id)
                self.runtime.remove(self.public_id, missing_ok=True)
            self._snapshot_project(bootstrap, 'pre_reset_clean', required=True)
            self.paths.reset_clean(self.public_id)
            if desired_state == 'running':
                spec, _layout, _quota = self._spec_for(bootstrap)
                self.runtime.launch(spec)
                return 'running', 'Workspace reset clean and restarted.'
            return 'stopped', 'Workspace was reset clean.'
        if action == 'delete':
            if status is not None:
                self.runtime.remove(self.public_id, missing_ok=True)
            self.paths.delete_workspace(self.public_id)
            return 'deleted', 'Workspace resources were removed.'
        raise BoundaryError('The control plane requested an unsupported workspace action.')

    def _execute_action(self, action, bootstrap, *, ack_revision):
        if action not in ACTION_LABELS:
            raise BoundaryError('The control plane requested an unsupported workspace action.')
        bootstrap_revision = bootstrap.get('desired_revision')
        self._append_event(
            action, 'requested', bootstrap=bootstrap,
            data={'requested_action': action, 'ack_revision': ack_revision},
        )
        try:
            observed, detail = self._run_action(action, bootstrap)
        except Exception as exc:  # noqa: BLE001 - turn local failures into reported state
            if not isinstance(exc, SupervisorError):
                wrapped = RuntimeFailure(str(exc) or 'Workspace action failed.')
                wrapped.__cause__ = exc
                exc = wrapped
            detail = str(exc) or 'Workspace action failed.'
            self._append_event(
                action, 'failed', detail=detail, bootstrap=bootstrap,
                data={'requested_action': action, 'error_type': type(exc).__name__},
            )
            setattr(exc, 'supervisor_audited', True)
            raise exc
        self._append_event(
            action, 'applied', detail=detail, bootstrap=bootstrap,
            data={'requested_action': action, 'observed_state': observed},
        )
        self._clear_restart_block()
        if observed in {'stopped', 'deleted'} or action == 'stop':
            self._clear_session_start()
        elif observed == 'running' and action in {'launch', 'reset_tools', 'reset_clean'}:
            if action != 'launch' or not self.store.get_meta(SESSION_STARTED_AT):
                self.store.set_meta(SESSION_STARTED_AT, isoformat_z(utc_now()))
        result = {
            'state': observed,
            'detail': detail,
            'ack_revision': ack_revision,
            'failure_key': None,
        }
        if ack_revision is not None:
            self._action_results[bootstrap_revision] = {'action': action, **result}
        return result

    # ------------------------------------------------------- local limits

    def _clear_session_start(self):
        self.store.set_meta(SESSION_STARTED_AT, '')

    def _clear_restart_block(self):
        self.store.set_meta(RESTART_BLOCK_REVISION, '')
        self.store.set_meta(RESTART_BLOCK_DETAIL, '')

    def _limits(self, bootstrap):
        policy = bootstrap.get('policy') or {}
        quotas = policy.get('quotas') if isinstance(policy, dict) else None
        if not isinstance(quotas, dict):
            raise BoundaryError('Workspace policy is missing quota settings.')
        disk_mb = quotas.get('disk_mb')
        session_minutes = quotas.get('session_minutes')
        if isinstance(disk_mb, bool) or not isinstance(disk_mb, int) or not 512 <= disk_mb <= 51200:
            raise BoundaryError('Workspace disk quota is outside the supported range.')
        if isinstance(session_minutes, bool) or not isinstance(session_minutes, int) or not 15 <= session_minutes <= 480:
            raise BoundaryError('Workspace session limit is outside the supported range.')
        return disk_mb * 1024 * 1024, session_minutes * 60

    def _limit_stop(self, action, detail, bootstrap):
        self._append_event(action, 'requested', bootstrap=bootstrap, data={'limit': action})
        try:
            self.runtime.stop(self.public_id)
        except Exception as exc:  # noqa: BLE001
            if not isinstance(exc, SupervisorError):
                wrapped = RuntimeFailure(str(exc) or 'Workspace stop failed.')
                wrapped.__cause__ = exc
                exc = wrapped
            self._append_event(
                action, 'failed', detail=str(exc), bootstrap=bootstrap,
                data={'limit': action, 'error_type': type(exc).__name__},
            )
            setattr(exc, 'supervisor_audited', True)
            raise exc
        self._snapshot_project(bootstrap, action)
        self._append_event(action, 'applied', detail=detail, bootstrap=bootstrap, data={'limit': action})
        self.store.set_meta(RESTART_BLOCK_REVISION, str(bootstrap.get('desired_revision') or 0))
        self.store.set_meta(RESTART_BLOCK_DETAIL, detail)
        self._clear_session_start()
        return {'state': 'stopped', 'detail': detail, 'ack_revision': None, 'failure_key': None}

    def _enforce_running_limits(self, bootstrap):
        quota, session_seconds = self._limits(bootstrap)
        started_raw = self.store.get_meta(SESSION_STARTED_AT)
        now = utc_now()
        if not started_raw:
            self.store.set_meta(SESSION_STARTED_AT, isoformat_z(now))
        else:
            try:
                started = parse_iso_datetime(started_raw)
            except (TypeError, ValueError):
                started = now
                self.store.set_meta(SESSION_STARTED_AT, isoformat_z(now))
            if (now - started).total_seconds() >= session_seconds:
                return self._limit_stop(
                    'session_limit',
                    'Session time limit reached; the workspace was saved and stopped.',
                    bootstrap,
                )
        usage = self.paths.usage_bytes(self.public_id)
        if usage > quota:
            return self._limit_stop(
                'storage_limit',
                'Workspace storage quota exceeded; the workspace was stopped.',
                bootstrap,
            )
        return None

    def _reconcile(self, bootstrap):
        desired_state = bootstrap.get('desired_state')
        if desired_state not in DESIRED_STATES:
            raise BoundaryError(f'Unsupported desired workspace state: {desired_state}.')
        status = self.runtime.status(self.public_id)
        if desired_state == 'running':
            if status == 'running':
                limited = self._enforce_running_limits(bootstrap)
                if limited is not None:
                    return limited
                return {'state': 'running', 'detail': 'Workspace is running.', 'ack_revision': None, 'failure_key': None}
            blocked_revision = self.store.get_meta(RESTART_BLOCK_REVISION)
            if blocked_revision:
                try:
                    blocked_number = int(blocked_revision)
                except ValueError:
                    blocked_number = -1
                revision = bootstrap.get('desired_revision') or 0
                if blocked_number >= revision:
                    detail = self.store.get_meta(RESTART_BLOCK_DETAIL) or 'Workspace was stopped by a local limit.'
                    return {'state': 'stopped', 'detail': detail, 'ack_revision': None, 'failure_key': None}
                self._clear_restart_block()
            return self._execute_action('launch', bootstrap, ack_revision=None)
        if desired_state == 'paused':
            if status == 'paused':
                return {'state': 'paused', 'detail': 'Workspace is paused.', 'ack_revision': None, 'failure_key': None}
            if status == 'running':
                return self._execute_action('pause', bootstrap, ack_revision=None)
            return {'state': 'stopped', 'detail': 'Workspace is stopped.', 'ack_revision': None, 'failure_key': None}
        if desired_state == 'stopped':
            if status in {'running', 'paused'}:
                return self._execute_action('stop', bootstrap, ack_revision=None)
            return {'state': 'stopped', 'detail': 'Workspace is stopped.', 'ack_revision': None, 'failure_key': None}
        # desired_state == 'deleted'
        exists = status is not None or self.paths.workspace_exists(self.public_id)
        if exists:
            return self._execute_action('delete', bootstrap, ack_revision=bootstrap.get('desired_revision'))
        return {'state': 'deleted', 'detail': 'Workspace resources are deleted.', 'ack_revision': None, 'failure_key': None}

    # ------------------------------------------------------------- reporting

    def _report(self, state, detail, ack_revision, bootstrap, *, force=False):
        if self._offline:
            return False
        detail = (detail or '')[:DETAIL_MAX]
        now = self._clock()
        key = (state, detail, ack_revision)
        if (
            not force
            and self._last_report == key
            and self._last_report_at is not None
            and now - self._last_report_at < HEARTBEAT_SECONDS
        ):
            return False
        resources = self._resources(bootstrap, {'reported_state': state})
        self.api.report_state(
            state=state,
            state_detail=detail,
            desired_revision=ack_revision,
            supervisor_id=self.config.supervisor_id,
            resources=resources,
        )
        self._last_report = key
        self._last_report_at = now
        return True

    # -------------------------------------------------------------- gateway

    def _gateway_must_hold(self, bootstrap):
        if self.gateway is None:
            return False
        if bootstrap.get('desired_state') != 'running':
            return False
        return bootstrap.get('pending_action') not in {'pause', 'stop', 'delete'}

    def _record_gateway_failure(self, bootstrap, detail):
        if self.store.get_meta(GATEWAY_SYNC_STATE) == 'failed':
            return
        self._append_event(
            'gateway_sync', 'failed', detail=(detail or '')[:DETAIL_MAX], bootstrap=bootstrap,
            data={'error': (detail or '')[:500]}, event_type='gateway_sync',
        )
        self.store.set_meta(GATEWAY_SYNC_STATE, 'failed')

    def _stop_for_gateway_failure(self, bootstrap, detail):
        self._record_gateway_failure(bootstrap, detail)
        try:
            status = self.runtime.status(self.public_id)
            if status in {'running', 'paused'}:
                self.runtime.stop(self.public_id)
        except SupervisorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise RuntimeFailure(str(exc) or 'Workspace could not be stopped after a gateway failure.') from exc

    def _poll_gateway_audit(self):
        if self.gateway is None:
            return 0
        raw = self.store.get_meta(GATEWAY_AUDIT_LAST_SEQ) or '0'
        try:
            last = int(raw)
        except (TypeError, ValueError):
            last = 0
        if last < 0:
            last = 0
        forwarded = 0
        for _ in range(20):
            page = self.gateway.get_audit(after=last, limit=500)
            events = page.get('events') if isinstance(page, dict) else None
            if not isinstance(events, list):
                raise GatewayError('Gateway audit response is invalid.')
            if not events:
                break
            advanced = False
            for event in events:
                if not isinstance(event, dict):
                    raise GatewayError('Gateway audit event is invalid.')
                seq = event.get('seq')
                if isinstance(seq, bool) or not isinstance(seq, int) or seq <= last:
                    raise GatewayError('Gateway audit events are out of order.')
                local = gateway_event_to_local(event, self.public_id)
                self.store.append_event(**local)
                last = seq
                forwarded += 1
                self.store.set_meta(GATEWAY_AUDIT_LAST_SEQ, str(last))
                advanced = True
            if len(events) < 500 or not advanced:
                break
        return forwarded

    def _sync_gateway(self, bootstrap):
        if self.gateway is None:
            return False
        existing = self.gateway.get_policy()
        desired = build_gateway_policy(bootstrap, existing)
        changed = gateway_policy_changed(existing, desired)
        if changed:
            self.gateway.replace_policy(desired)
        self._poll_gateway_audit()
        if self.store.get_meta(GATEWAY_SYNC_STATE) == 'failed':
            self.store.set_meta(GATEWAY_SYNC_STATE, '')
            self._append_event(
                'gateway_sync', 'applied',
                detail='Workspace gateway policy synchronized after an outage.',
                bootstrap=bootstrap,
                data={
                    'policy_version': bootstrap.get('policy_version'),
                    'web_enabled': desired['web_enabled'],
                    'active_grants': len(desired['grants']),
                },
                event_type='gateway_sync',
            )
        return changed

    @property
    def network_runtime_label(self):
        return 'gateway-configured' if self.gateway is not None else 'none'

    # -------------------------------------------------------- crash recovery

    def begin_service(self):
        previous = self.store.get_meta(SERVICE_ACTIVE)
        self._recovering = previous == '1'
        self.store.set_meta(SERVICE_ACTIVE, '1')
        return self._recovering

    def end_service(self):
        self.store.set_meta(SERVICE_ACTIVE, '0')

    def _recover_after_crash(self, bootstrap):
        status = self.runtime.status(self.public_id)
        if status in {'running', 'paused'}:
            self.runtime.stop(self.public_id)
        restored = False
        workspace_dir = self.paths.workspace_dir(self.public_id)
        project_path = workspace_dir / 'project'
        if project_path.is_symlink():
            raise BoundaryError('Project directory must not be a symlink.')
        if not project_path.exists():
            latest = self.snapshots.latest(self.public_id)
            if latest is not None:
                self.snapshots.restore(self.public_id, workspace_dir, latest)
                restored = True
        self.paths.layout(self.public_id)
        self._clear_session_start()
        self.store.set_meta(RESTART_BLOCK_REVISION, str(bootstrap.get('desired_revision') or 0))
        self.store.set_meta(RESTART_BLOCK_DETAIL, CRASH_DETAIL)
        self._append_event(
            'crash_recovery', 'applied', detail=CRASH_DETAIL, bootstrap=bootstrap,
            data={
                'previous_runtime_status': status,
                'project_restored_from_snapshot': restored,
            },
        )
        self._recovering = False
        return CRASH_DETAIL

    # ------------------------------------------------------------------ tick

    def tick(self):
        self.ensure_signing_key()
        try:
            bootstrap = self.api.get_state()
        except ApiError as exc:
            if not exc.transient:
                raise
            cached = self.store.get_cached_bootstrap()
            if cached is None:
                raise
            bootstrap = cached
            self._offline = True
            self.log.warning('Control plane unreachable; using cached workspace policy offline')
        else:
            self._offline = False
        self.validate_bootstrap(bootstrap)
        if not self._offline:
            self.store.cache_bootstrap(bootstrap)
        revision = bootstrap.get('desired_revision')
        desired_state = bootstrap.get('desired_state')
        pending_action = bootstrap.get('pending_action')
        recovery_detail = None
        if self._recovering:
            recovery_detail = self._recover_after_crash(bootstrap)
        gateway_failure = None
        if self.gateway is not None:
            try:
                self._sync_gateway(bootstrap)
            except GatewayError as exc:
                detail = str(exc) or 'Workspace gateway policy synchronization failed.'
                if self._gateway_must_hold(bootstrap):
                    self._stop_for_gateway_failure(bootstrap, detail)
                    gateway_failure = (
                        'Network access is held closed because the workspace gateway is unavailable: '
                        + detail
                    )[:DETAIL_MAX]
                else:
                    self.log.warning(
                        'Gateway sync failed while applying a shutdown action for %s: %s',
                        self.public_id, detail,
                    )
        failure_key = (revision, desired_state, pending_action)
        flushed = 0
        try:
            if gateway_failure:
                state = 'error'
                detail = gateway_failure
                ack_revision = None
            elif recovery_detail and pending_action != 'delete' and desired_state != 'deleted':
                state = 'stopped'
                detail = recovery_detail
                ack_revision = revision if pending_action else None
            elif self._failure_key == failure_key:
                state, detail, ack_revision = 'error', self._failure_detail or 'Workspace action failed.', None
            elif pending_action:
                if self._failure_key is not None:
                    self._failure_key = None
                cached = self._action_results.get(revision)
                if cached and cached.get('action') == pending_action:
                    state = cached['state']
                    detail = cached['detail']
                    ack_revision = cached['ack_revision']
                else:
                    if self._failure_key is not None:
                        self._failure_key = None
                    result = self._execute_action(
                        pending_action, bootstrap, ack_revision=revision,
                    )
                    state, detail, ack_revision = result['state'], result['detail'], result['ack_revision']
            else:
                if self._failure_key is not None:
                    self._failure_key = None
                result = self._reconcile(bootstrap)
                state, detail, ack_revision = result['state'], result['detail'], result['ack_revision']
        except SupervisorError as exc:
            detail = (str(exc) or 'Workspace action failed.')[:DETAIL_MAX]
            if not getattr(exc, 'supervisor_audited', False):
                try:
                    self._append_event(
                        pending_action or 'reconcile', 'failed', detail=detail,
                        bootstrap=bootstrap,
                        data={'error_type': type(exc).__name__, 'pending_action': pending_action},
                    )
                except SupervisorError:
                    self.log.exception('Could not append supervisor failure audit event')
            self._failure_key = failure_key
            self._failure_detail = detail
            state, detail, ack_revision = 'error', detail, None
        reported = self._report(state, detail, ack_revision, bootstrap)
        flushed = 0 if self._offline else self.flush_audit()
        return {
            'state': state,
            'detail': detail,
            'ack_revision': ack_revision,
            'reported': reported,
            'flushed_events': flushed,
        }

    def flush_audit(self):
        self.ensure_signing_key()
        total = 0
        for _ in range(20):
            batch = self.store.next_batch(self.public_id, self._key, self._key_id)
            if batch is None:
                break
            payload, events = batch
            response = self.api.submit_audit_batch(payload)
            server_batch = response.get('batch') if isinstance(response, dict) else None
            self.store.mark_batch_submitted(events, server_batch)
            total += len(events)
        return total

    def run_forever(self, *, max_ticks=None, stop_event=None):
        ticks = 0
        consecutive_errors = 0
        self.begin_service()
        try:
            while (max_ticks is None or ticks < max_ticks) and not (stop_event and stop_event.is_set()):
                ticks += 1
                try:
                    result = self.tick()
                    consecutive_errors = 0
                    self.log.info(
                        'Workspace %s observed=%s reported=%s flushed=%s',
                        self.public_id, result['state'], result['reported'], result['flushed_events'],
                    )
                except Exception as exc:  # noqa: BLE001 - long-running service boundary
                    consecutive_errors += 1
                    self.log.error('Supervisor cycle failed (%s): %s', type(exc).__name__, exc)
                if max_ticks is not None and ticks >= max_ticks:
                    break
                delay = min(self.config.poll_interval * (2 ** min(consecutive_errors, 5)), 60.0)
                if stop_event:
                    stop_event.wait(delay)
                else:
                    self._sleep(delay)
        finally:
            self.end_service()
