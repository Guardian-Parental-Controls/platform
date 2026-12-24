"""Local workspace supervisor reconciliation loop."""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import replace
from pathlib import Path

from ._siblings import ensure_sibling_packages
from .api import WorkspaceApiClient
from .audit import LocalAuditStore
from .companions import CompanionWorkers, sanitize_companion_text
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
from .runtime import PIDS_LIMIT, PodmanRuntime, WorkspaceSpec, validate_network_namespace
from .security import canonical_json, load_control_trusted_keys, verify_signature
from .security import (
    isoformat_z,
    key_id_for,
    load_or_create_signing_key,
    parse_iso_datetime,
    public_key_b64,
    utc_now,
)
from .snapshots import SnapshotError, SnapshotStore
from .storage import WorkspacePaths, quota_bytes
from .vm_images import VMImageCatalogue, VM_PROFILES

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
HOST_GUARD_EXPIRED_DETAIL = 'Host guard cgroup/systemd scope expired or became inactive; the workspace was stopped.'
GATEWAY_AUDIT_LAST_SEQ = 'gateway_audit_last_seq'
GATEWAY_SYNC_STATE = 'gateway_sync_state'
LAST_SCHEDULED_SNAPSHOT_AT = 'last_scheduled_snapshot_at'
LAST_SCHEDULED_SNAPSHOT_CLOCK = 'last_scheduled_snapshot_clock'
PENDING_SCHEDULED_SNAPSHOT_JSON = 'pending_scheduled_snapshot_json'
BACKUP_ACTION_RESULT_PREFIX = 'backup_action_result:'
BACKUP_ACTIONS_DONE = 'backup_actions_done'
DEFAULT_BACKUP_POLICY = {'enabled': False, 'interval_minutes': 60, 'keep': 3}


def _verify_host_process_identity(pid, identity, *, host_uid=None, host_gid=None):
    """Verify a runtime PID's host-visible IDs through guardian_host_guard."""

    ensure_sibling_packages()
    from guardian_host_guard import verify_process_identity
    return verify_process_identity(
        pid, identity, host_uid=host_uid, host_gid=host_gid,
    )


def _identity_mapping_layout(identity, *, host_uid=None, host_gid=None):
    ensure_sibling_packages()
    from guardian_host_guard import mapping_layout
    return mapping_layout(identity, host_uid=host_uid, host_gid=host_gid)


class _RuntimeAdapter:
    """Normalize VM/network runtime failures into supervisor error types."""

    def __init__(self, runtime, kind):
        self._runtime = runtime
        self.kind = kind

    def _call(self, method, *args, **kwargs):
        try:
            return getattr(self._runtime, method)(*args, **kwargs)
        except SupervisorError:
            raise
        except Exception as exc:  # noqa: BLE001 - localized runtime boundary
            message = str(exc) or f'{self.kind} operation failed.'
            if type(exc).__name__ == 'BoundaryError':
                raise BoundaryError(message) from exc
            raise RuntimeFailure(message) from exc

    def status(self, public_id):
        return self._call('status', public_id)

    def pid(self, public_id):
        method = getattr(self._runtime, 'pid', None)
        if not callable(method):
            return None
        return self._call('pid', public_id)

    def launch(self, spec):
        return self._call('launch', spec)

    def pause(self, public_id):
        return self._call('pause', public_id)

    def unpause(self, public_id):
        return self._call('unpause', public_id)

    def stop(self, public_id):
        return self._call('stop', public_id)

    def remove(self, public_id, *, missing_ok=False):
        return self._call('remove', public_id, missing_ok=missing_ok)


class WorkspaceSupervisor:
    def __init__(self, config, *, api=None, runtime=None, store=None, paths=None,
                 images=None, snapshots=None, gateway=None, clock=None, sleeper=None,
                 vm_runtime=None, vm_images=None, net_enforcer=None, host_guard=None,
                 companions=None):
        self.config = config
        self.log = logging.getLogger('guardian_supervisor')
        self.api = api or WorkspaceApiClient(
            config.server_url, config.workspace_public_id, config.token,
        )
        self.runtime = runtime or PodmanRuntime(
            config.podman_path,
            runtime_root=config.state_dir / 'podman_runtime',
        )
        self.paths = paths or WorkspacePaths(config.workspaces_root)
        self.store = store or LocalAuditStore(config.state_dir / 'supervisor.db')
        self.images = images or ImageCatalogue.load(
            config.images_file, config.image_trusted_keys_file,
        )
        if vm_images is not None:
            self.vm_images = vm_images
        elif config.vm_images_file is not None:
            self.vm_images = VMImageCatalogue.load(
                config.vm_images_file, config.vm_image_trusted_keys_file,
            )
        else:
            self.vm_images = VMImageCatalogue({})
        self.vm_runtime = vm_runtime
        self._vm_runtime_error = None
        if vm_runtime is None and config.vm_images_file is not None:
            try:
                ensure_sibling_packages()
                from guardian_vm_runtime import VMRuntime
                self.vm_runtime = VMRuntime(
                    qemu_path=config.qemu_path,
                    qemu_img_path=config.qemu_img_path,
                    state_dir=config.state_dir / 'vm_runtime',
                )
            except Exception as exc:  # noqa: BLE001 - held until a VM profile is requested
                self._vm_runtime_error = str(exc) or type(exc).__name__
        self.net_enforcer = net_enforcer
        self._net_enforcer_error = None
        if net_enforcer is None and getattr(config, 'net_enforce_enabled', False):
            try:
                ensure_sibling_packages()
                from guardian_net_enforce import NetEnforceConfig, NetworkEnforcer
                net_state_dir = config.net_enforce_state_dir or (config.state_dir / 'net_enforce')
                self.net_enforcer = NetworkEnforcer(NetEnforceConfig(
                    state_dir=net_state_dir,
                    gateway_ports=config.net_gateway_ports,
                    gateway_host=config.net_gateway_host,
                    dns_servers=config.net_dns_servers,
                ))
            except Exception as exc:  # noqa: BLE001 - fail closed when a launch is attempted
                self._net_enforcer_error = str(exc) or type(exc).__name__
        self.host_guard = host_guard
        self._host_guard_error = None
        if host_guard is None and getattr(config, 'host_guard_enabled', False):
            try:
                ensure_sibling_packages()
                from guardian_host_guard import HostGuard, HostGuardConfig
                host_guard_state_dir = (
                    config.host_guard_state_dir or (config.state_dir / 'host_guard')
                )
                self.host_guard = HostGuard(HostGuardConfig(
                    state_dir=host_guard_state_dir,
                    range_size=config.host_guard_range_size,
                    backend=config.host_guard_cgroup_backend,
                ))
            except Exception as exc:  # noqa: BLE001 - held until a launch is attempted
                self._host_guard_error = str(exc) or type(exc).__name__
        self.snapshots = snapshots or SnapshotStore(config.state_dir)
        if gateway is None and getattr(config, 'gateway_admin_url', ''):
            gateway = GatewayAdminClient(config.gateway_admin_url, config.gateway_admin_token)
        self.gateway = gateway
        self.control_trusted_keys = load_control_trusted_keys(config.control_trusted_keys_file) if config.control_trusted_keys_file else None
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
        self._verified_identity_mapping = None
        self.companions = companions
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

    def _verify_bootstrap_trust(self, bootstrap):
        if self.control_trusted_keys is None:
            return
        if not isinstance(bootstrap, dict):
            raise BoundaryError('Control-plane bootstrap is invalid.')
        sig = bootstrap.get('control_signature')
        if not isinstance(sig, dict):
            raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
        if sig.get('algorithm') != 'ed25519':
            raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
        key_id = sig.get('key_id')
        if not isinstance(key_id, str) or key_id not in self.control_trusted_keys:
            raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
        trusted = self.control_trusted_keys[key_id]
        public_key = sig.get('public_key')
        if public_key is not None and public_key != trusted:
            raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
        signature = sig.get('signature')
        if not isinstance(signature, str):
            raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')
        payload = canonical_json({k: v for k, v in bootstrap.items() if k != 'control_signature'}).encode('utf-8')
        if not verify_signature(trusted, payload, signature):
            raise BoundaryError('Control-plane bootstrap signature is missing or invalid.')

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
        self._validate_profile_runtime(bootstrap)
        self._backup_policy(bootstrap)
        self._backup_actions(bootstrap)

    def _backup_policy(self, bootstrap):
        policy = bootstrap.get('policy')
        if not isinstance(policy, dict):
            raise BoundaryError('Control plane did not provide workspace policy.')
        raw = policy.get('backups')
        if raw is None:
            return dict(DEFAULT_BACKUP_POLICY)
        if not isinstance(raw, dict):
            raise BoundaryError('Workspace backup policy is invalid.')
        enabled = raw.get('enabled')
        interval = raw.get('interval_minutes')
        keep = raw.get('keep')
        if not isinstance(enabled, bool):
            raise BoundaryError('Workspace backup policy enabled flag is invalid.')
        if isinstance(interval, bool) or not isinstance(interval, int) or not 15 <= interval <= 1440:
            raise BoundaryError('Workspace backup interval is outside the supported range.')
        if isinstance(keep, bool) or not isinstance(keep, int) or not 1 <= keep <= 10:
            raise BoundaryError('Workspace backup retention is outside the supported range.')
        return {'enabled': enabled, 'interval_minutes': interval, 'keep': keep}

    def _backup_actions(self, bootstrap):
        raw = bootstrap.get('backup_actions')
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise BoundaryError('Control plane returned invalid backup actions.')
        actions = []
        seen = set()
        for item in raw:
            if not isinstance(item, dict):
                raise BoundaryError('Control plane returned an invalid backup action.')
            action_id = item.get('id')
            if isinstance(action_id, bool) or not isinstance(action_id, int):
                raise BoundaryError('Backup action id is invalid.')
            request_id = item.get('request_id')
            if (
                not isinstance(request_id, str)
                or not request_id.strip()
                or request_id != request_id.strip()
                or len(request_id) > 120
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in request_id)
            ):
                raise BoundaryError('Backup action request id is invalid.')
            if request_id in seen:
                raise BoundaryError('Backup action request ids must be unique.')
            seen.add(request_id)
            kind = item.get('kind')
            if kind not in {'backup', 'restore'}:
                raise BoundaryError('Backup action kind is invalid.')
            snapshot_file = item.get('snapshot_file')
            if snapshot_file is not None and not isinstance(snapshot_file, str):
                raise BoundaryError('Backup action snapshot file is invalid.')
            note = item.get('note', '')
            if not isinstance(note, str):
                raise BoundaryError('Backup action note is invalid.')
            actions.append({
                'id': action_id,
                'request_id': request_id,
                'kind': kind,
                'snapshot_file': snapshot_file,
                'note': note,
            })
        return actions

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
            rule_id='kvm-vm' if self._profile_is_vm(bootstrap.get('profile') or {}) else 'rootless-podman',
            policy_version=bootstrap.get('policy_version'),
            data=payload,
            occurred_at=utc_now(),
        )

    # -------------------------------------------------------------- profiles

    @staticmethod
    def _profile_is_vm(profile):
        if not isinstance(profile, dict):
            return False
        if profile.get('requires_vm') is True:
            return True
        if profile.get('runtime') == 'kvm-vm':
            return True
        return profile.get('key') in VM_PROFILES

    def _runtime_for(self, bootstrap):
        profile = bootstrap.get('profile') if isinstance(bootstrap, dict) else {}
        if self._profile_is_vm(profile):
            if self.vm_runtime is None:
                detail = 'This profile requires a VM runtime, but no VM runtime is configured.'
                if self._vm_runtime_error:
                    detail += f' {self._vm_runtime_error}'
                raise BoundaryError(detail)
            return _RuntimeAdapter(self.vm_runtime, 'VM runtime')
        return _RuntimeAdapter(self.runtime, 'Workspace runtime')

    def _validate_profile_runtime(self, bootstrap):
        profile = bootstrap.get('profile')
        if profile is None:
            return
        if not isinstance(profile, dict):
            raise BoundaryError('Control plane returned an invalid workspace profile.')
        requires_vm = profile.get('requires_vm')
        if requires_vm is not None and not isinstance(requires_vm, bool):
            raise BoundaryError('Workspace profile requires_vm flag is invalid.')
        key = profile.get('key')
        runtime = profile.get('runtime')
        if key in VM_PROFILES:
            if runtime not in (None, 'kvm-vm') or requires_vm is False:
                raise BoundaryError('The security-lab profile must use the kvm-vm runtime and requires_vm=true.')
        elif requires_vm is True or runtime == 'kvm-vm':
            raise BoundaryError('A non-VM workspace profile cannot require the kvm-vm runtime.')

    def _network_enforcement_enabled(self):
        return bool(getattr(self.config, 'net_enforce_enabled', False)) or self.net_enforcer is not None

    def _prepare_network_namespace(self, bootstrap):
        profile = bootstrap.get('profile') or {}
        if self._profile_is_vm(profile):
            return None
        if not self._network_enforcement_enabled():
            return None
        if self.net_enforcer is None:
            detail = self._net_enforcer_error or 'network enforcer was not initialized'
            raise RuntimeFailure(f'Network enforcement is enabled but unavailable: {detail}')
        try:
            result = self.net_enforcer.prepare(self.public_id)
        except SupervisorError:
            raise
        except Exception as exc:  # noqa: BLE001 - conversion to audited supervisor failure
            raise RuntimeFailure(f'Workspace network enforcement failed: {exc}') from exc
        if not isinstance(result, dict):
            raise RuntimeFailure('Workspace network enforcer returned an invalid result.')
        namespace = result.get('namespace_path')
        try:
            return validate_network_namespace(namespace)
        except BoundaryError as exc:
            raise RuntimeFailure(
                f'Workspace network enforcer returned an unsafe namespace path: {exc}',
            ) from exc

    def _cleanup_network(self, bootstrap):
        profile = bootstrap.get('profile') or {}
        if self._profile_is_vm(profile):
            return False
        if not self._network_enforcement_enabled():
            return False
        if self.net_enforcer is None:
            detail = self._net_enforcer_error or 'network enforcer was not initialized'
            raise RuntimeFailure(f'Network enforcement is enabled but unavailable: {detail}')
        try:
            return bool(self.net_enforcer.cleanup(self.public_id))
        except SupervisorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise RuntimeFailure(f'Workspace network cleanup failed: {exc}') from exc

    # ------------------------------------------------------------ host guard

    def _host_guard_enabled(self):
        return (
            bool(getattr(self.config, 'host_guard_enabled', False))
            or self.host_guard is not None
        )

    def _host_guard_unavailable_detail(self):
        return self._host_guard_error or 'host guard was not initialized'

    def _host_guard_mapping_enabled(self):
        return bool(getattr(self.config, 'host_guard_identity_mapping', False))

    def _mapping_identity_from_prepared(self, prepared):
        data = prepared.get('identity') if isinstance(prepared, dict) else None
        if not isinstance(data, dict):
            raise RuntimeFailure(
                'Workspace host guard did not return an allocated subordinate identity.'
            )
        try:
            ensure_sibling_packages()
            from guardian_host_guard import WorkspaceIdentity
            identity = WorkspaceIdentity.from_dict(data)
        except Exception as exc:  # noqa: BLE001 - fail closed on invalid identity
            raise RuntimeFailure(
                f'Workspace host guard returned an invalid subordinate identity: {exc}'
            ) from exc
        if identity.public_id != self.public_id or identity.state != 'active':
            raise RuntimeFailure(
                'Workspace host guard identity is not active for this workspace.'
            )
        if identity.subuid_start <= os.geteuid() < identity.subuid_end:
            raise RuntimeFailure(
                'Allocated subordinate UID range overlaps the supervisor UID.'
            )
        if identity.subgid_start <= os.getegid() < identity.subgid_end:
            raise RuntimeFailure(
                'Allocated subordinate GID range overlaps the supervisor GID.'
            )
        return identity

    def _verify_runtime_identity(self, identity, pid):
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            raise RuntimeFailure('Workspace runtime returned an invalid PID for identity verification.')
        try:
            observed = _verify_host_process_identity(
                pid, identity, host_uid=os.geteuid(), host_gid=os.getegid(),
            )
            layout = _identity_mapping_layout(
                identity, host_uid=os.geteuid(), host_gid=os.getegid(),
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on unverified mapping
            raise RuntimeFailure(
                f'Workspace host identity verification failed for process {pid}: {exc}'
            ) from exc
        self._verified_identity_mapping = {
            'public_id': identity.public_id,
            'subuid_start': identity.subuid_start,
            'subuid_count': identity.subuid_count,
            'subgid_start': identity.subgid_start,
            'subgid_count': identity.subgid_count,
            'process_pid': pid,
            'process_host_uid': observed.effective_uid,
            'process_host_gid': observed.effective_gid,
            'process_host_uids': list(observed.uids),
            'process_host_gids': list(observed.gids),
            'mapping_layout': layout,
        }
        return observed

    @staticmethod
    def _identity_mapping_matches(saved, identity):
        if not isinstance(saved, dict) or not isinstance(identity, dict):
            return False
        return (
            saved.get('public_id') == identity.get('public_id')
            and saved.get('subuid_start') == identity.get('subuid_start')
            and saved.get('subuid_count') == identity.get('subuid_count')
            and saved.get('subgid_start') == identity.get('subgid_start')
            and saved.get('subgid_count') == identity.get('subgid_count')
        )

    def _verify_running_mapping(self, runtime, bootstrap):
        if not self._host_guard_mapping_enabled():
            return None
        status = self._host_guard_status()
        if not isinstance(status, dict) or status.get('state') != 'active':
            raise RuntimeFailure('Workspace host guard is not active; cannot verify identity mapping.')
        identity_data = status.get('identity')
        if not isinstance(identity_data, dict):
            raise RuntimeFailure('Workspace host guard status has no allocated identity.')
        try:
            ensure_sibling_packages()
            from guardian_host_guard import WorkspaceIdentity
            identity = WorkspaceIdentity.from_dict(identity_data)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeFailure(
                f'Workspace host guard returned an invalid active identity: {exc}'
            ) from exc
        saved = self._verified_identity_mapping
        identity_dict = identity.to_dict()
        if self._identity_mapping_matches(saved, identity_dict):
            return saved
        pid = self._runtime_pid(runtime, bootstrap)
        if pid is None:
            raise RuntimeFailure(
                'Could not determine the running workspace process PID to verify its identity mapping.'
            )
        self._verify_runtime_identity(identity, pid)
        return self._verified_identity_mapping

    def _host_guard_policy(self, bootstrap):
        policy = bootstrap.get('policy') or {}
        quotas = policy.get('quotas') if isinstance(policy, dict) else None
        if not isinstance(quotas, dict):
            raise BoundaryError('Workspace policy is missing quota settings.')
        session_minutes = quotas.get('session_minutes')
        if (
            isinstance(session_minutes, bool)
            or not isinstance(session_minutes, int)
            or not 15 <= session_minutes <= 480
        ):
            raise BoundaryError('Workspace session limit is outside the supported range.')
        return {
            'cpu_cores': quotas.get('cpu_cores'),
            'memory_mb': quotas.get('memory_mb'),
            'pids': PIDS_LIMIT,
            'session_minutes': session_minutes,
        }

    def _prepare_host_guard(self, bootstrap):
        if not self._host_guard_enabled():
            return None
        if self.host_guard is None:
            raise RuntimeFailure(
                'Host guard is enabled but unavailable: ' + self._host_guard_unavailable_detail()
            )
        policy = self._host_guard_policy(bootstrap)
        range_size = getattr(self.config, 'host_guard_range_size', 65536)
        try:
            result = self.host_guard.prepare(
                self.public_id, policy, range_size=range_size,
            )
        except SupervisorError:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed on host guard errors
            raise RuntimeFailure(f'Workspace host guard prepare failed: {exc}') from exc
        if not isinstance(result, dict) or not isinstance(result.get('identity'), dict):
            raise RuntimeFailure('Workspace host guard returned an invalid preparation result.')
        scope = result.get('scope')
        if isinstance(scope, dict) and scope.get('active') is False:
            raise RuntimeFailure('Workspace host guard scope did not become active.')
        return result

    def _cleanup_host_guard(self, bootstrap=None, *, suppress=False):
        if not self._host_guard_enabled():
            return False
        if self.host_guard is None:
            if suppress:
                return False
            raise RuntimeFailure(
                'Host guard is enabled but unavailable: ' + self._host_guard_unavailable_detail()
            )
        self._verified_identity_mapping = None
        try:
            return self.host_guard.cleanup(self.public_id)
        except Exception as exc:  # noqa: BLE001 - converted to audited supervisor failure
            if suppress:
                self.log.warning(
                    'Host guard cleanup failed for %s: %s', self.public_id, exc,
                )
                return False
            if isinstance(exc, SupervisorError):
                raise
            raise RuntimeFailure(f'Workspace host guard cleanup failed: {exc}') from exc

    def _runtime_pid(self, runtime, bootstrap):
        getter = getattr(runtime, 'pid', None)
        pid = None
        if callable(getter):
            try:
                pid = getter(self.public_id)
            except SupervisorError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise RuntimeFailure(f'Could not query the workspace runtime PID: {exc}') from exc
        if pid is not None:
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
                raise RuntimeFailure('The workspace runtime returned an invalid process PID.')
            return pid
        profile = bootstrap.get('profile') or {}
        if self._profile_is_vm(profile):
            underlying = getattr(runtime, '_runtime', None)
            if underlying is None:
                underlying = self.vm_runtime
            inspect = getattr(underlying, '_inspect_vm', None)
            if callable(inspect):
                try:
                    _vm_dir, exists, raw_pid = inspect(self.public_id)
                except SupervisorError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise RuntimeFailure(f'Could not query the VM process PID: {exc}') from exc
                if exists and isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 1:
                    return raw_pid
        return None

    def _attach_host_guard(self, bootstrap, runtime):
        if not self._host_guard_enabled():
            return None
        if self.host_guard is None:
            raise RuntimeFailure(
                'Host guard is enabled but unavailable: ' + self._host_guard_unavailable_detail()
            )
        pid = self._runtime_pid(runtime, bootstrap)
        if pid is None:
            raise RuntimeFailure(
                'Workspace host guard could not determine the runtime process PID to attach; '
                'refusing to run the workspace without an enforced cgroup scope.',
            )
        try:
            attach = getattr(self.host_guard, 'attach', None)
            if callable(attach):
                attach(self.public_id, pid)
            else:
                cgroup_guard = getattr(self.host_guard, 'cgroup_guard', None)
                cgroup_attach = getattr(cgroup_guard, 'attach', None)
                if not callable(cgroup_attach):
                    raise RuntimeFailure(
                        'Workspace host guard does not support attaching a runtime process PID.',
                    )
                cgroup_attach(self.public_id, pid)
        except SupervisorError:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed when attachment fails
            raise RuntimeFailure(
                f'Workspace host guard could not attach runtime process {pid}: {exc}',
            ) from exc
        return pid

    def _launch_runtime(self, runtime, bootstrap, spec):
        if not self._host_guard_enabled():
            return runtime.launch(spec)
        if self._host_guard_mapping_enabled():
            profile = bootstrap.get('profile') or {}
            if self._profile_is_vm(profile):
                raise BoundaryError(
                    'Host guard identity mapping is only supported for rootless Podman workspace containers.'
                )
        launched = False
        try:
            prepared = self._prepare_host_guard(bootstrap)
            identity = None
            self._verified_identity_mapping = None
            if self._host_guard_mapping_enabled():
                identity = self._mapping_identity_from_prepared(prepared)
                spec = replace(
                    spec,
                    subuid_start=identity.subuid_start,
                    subuid_count=identity.subuid_count,
                    subgid_start=identity.subgid_start,
                    subgid_count=identity.subgid_count,
                )
            result = runtime.launch(spec)
            launched = True
            pid = self._attach_host_guard(bootstrap, runtime)
            if identity is not None:
                self._verify_runtime_identity(identity, pid)
            return result
        except Exception:
            try:
                status = runtime.status(self.public_id)
                if status in {'running', 'paused'}:
                    runtime.stop(self.public_id)
            except Exception:  # noqa: BLE001 - best-effort teardown before re-raising
                self.log.warning(
                    'Could not stop workspace runtime after host guard failure for %s',
                    self.public_id, exc_info=True,
                )
            if launched:
                try:
                    runtime.remove(self.public_id, missing_ok=True)
                except Exception:  # noqa: BLE001
                    self.log.warning(
                        'Could not remove workspace runtime after host guard failure for %s',
                        self.public_id, exc_info=True,
                    )
            self._cleanup_host_guard(bootstrap, suppress=True)
            try:
                self._cleanup_network(bootstrap)
            except Exception:  # noqa: BLE001 - preserve the original fail-closed error
                self.log.warning(
                    'Could not clean up network enforcement after host guard failure for %s',
                    self.public_id, exc_info=True,
                )
            raise

    def _host_guard_status(self):
        if not self._host_guard_enabled():
            return None
        if self.host_guard is None:
            raise RuntimeFailure(
                'Host guard is enabled but unavailable: ' + self._host_guard_unavailable_detail()
            )
        method = getattr(self.host_guard, 'status', None)
        if not callable(method):
            return {'state': 'absent'}
        try:
            status = method(self.public_id)
        except SupervisorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise RuntimeFailure(f'Workspace host guard status failed: {exc}') from exc
        if not isinstance(status, dict):
            raise RuntimeFailure('Workspace host guard returned an invalid status.')
        return status

    @staticmethod
    def _host_guard_expired(status):
        if not isinstance(status, dict):
            return False
        state = status.get('state')
        if state == 'stale':
            return True
        scope = status.get('scope')
        if state == 'active' and isinstance(scope, dict) and scope.get('active') is False:
            return True
        return False

    def _host_guard_report(self):
        if not self._host_guard_enabled():
            return None
        mapping_requested = self._host_guard_mapping_enabled()
        report = {
            'enabled': True,
            'available': self.host_guard is not None,
            'configured_backend': getattr(self.config, 'host_guard_cgroup_backend', 'auto'),
            'range_size': getattr(self.config, 'host_guard_range_size', 65536),
            'identity_mapping_requested': mapping_requested,
            'runtime_uidmap_applied': False,
        }
        state_dir = getattr(self.config, 'host_guard_state_dir', None)
        if state_dir is not None:
            report['state_dir'] = str(state_dir)
        if self.host_guard is None:
            report.update({
                'status': 'unavailable',
                'error': self._host_guard_unavailable_detail(),
            })
            return report
        status_method = getattr(self.host_guard, 'status', None)
        if not callable(status_method):
            report.update({
                'status': 'unknown',
                'note': 'Host guard object did not expose status().',
            })
            return report
        try:
            status = status_method(self.public_id)
        except Exception as exc:  # noqa: BLE001 - reporting must not crash the tick
            report.update({
                'status': 'error',
                'error': str(exc) or type(exc).__name__,
            })
            return report
        if not isinstance(status, dict):
            report.update({'status': 'error', 'error': 'invalid host guard status'})
            return report
        identity = status.get('identity') if isinstance(status.get('identity'), dict) else {}
        scope = status.get('scope') if isinstance(status.get('scope'), dict) else {}
        raw_limits = status.get('limits')
        if not isinstance(raw_limits, dict):
            raw_limits = scope.get('limits') if isinstance(scope.get('limits'), dict) else None
        applied = (
            mapping_requested
            and status.get('state') == 'active'
            and bool(scope.get('active'))
            and self._identity_mapping_matches(self._verified_identity_mapping, identity)
        )
        if mapping_requested:
            if applied:
                identity_note = (
                    'Subordinate UID/GID range is mapped into the workspace container user '
                    'namespace; the verified host workspace process runs as the allocated '
                    'subordinate UID/GID, not the supervisor UID/GID. Bind mounts use POSIX '
                    'ACLs granting only the supervisor and workspace IDs (no rootless '
                    'idmapped mounts).'
                )
            else:
                identity_note = (
                    'Subordinate UID/GID mapping was requested but has not been verified '
                    'for an active workspace process; refusing to claim it applied.'
                )
        else:
            identity_note = (
                'Subordinate UID/GID range is reserved for this workspace; runtime user '
                'namespace uidmap/gidmap is not applied, so bind-mounted host files remain '
                'owned by the host user.'
            )
        report.update({
            'status': status.get('state'),
            'public_id': status.get('public_id') or self.public_id,
            'host_user': identity.get('host_user'),
            'subuid_start': identity.get('subuid_start'),
            'subuid_count': identity.get('subuid_count'),
            'subgid_start': identity.get('subgid_start'),
            'subgid_count': identity.get('subgid_count'),
            'identity_state': identity.get('state'),
            'backend': status.get('backend') or scope.get('backend'),
            'unit': scope.get('unit'),
            'cgroup_path': scope.get('cgroup_path'),
            'scope_active': scope.get('active'),
            'timer_enforced': scope.get('timer_enforced'),
            'limits': raw_limits,
            'identity': identity or None,
            'scope': scope or None,
            'runtime_uidmap_applied': bool(applied),
            'identity_note': identity_note,
        })
        if applied:
            saved = self._verified_identity_mapping
            report['runtime_process'] = {
                'pid': saved.get('process_pid'),
                'host_uid': saved.get('process_host_uid'),
                'host_gid': saved.get('process_host_gid'),
                'host_uids': saved.get('process_host_uids'),
                'host_gids': saved.get('process_host_gids'),
            }
            if isinstance(saved.get('mapping_layout'), dict):
                report['mapping_layout'] = saved['mapping_layout']
        return report

    # ---------------------------------------------------------------- spec

    def _spec_for(self, bootstrap):
        profile = bootstrap.get('profile') or {}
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
        if self._profile_is_vm(profile):
            if self.vm_runtime is None:
                detail = 'This profile requires a VM runtime, but no VM runtime is configured.'
                if self._vm_runtime_error:
                    detail += f' {self._vm_runtime_error}'
                raise BoundaryError(detail)
            entry = self.vm_images.resolve(profile)
            try:
                ensure_sibling_packages()
                from guardian_vm_runtime import VMSpec
                spec = VMSpec(
                    public_id=self.public_id,
                    image_path=Path(entry['base_image_path']),
                    project_dir=layout['project'],
                    env_dir=layout['env'],
                    cpu_cores=quotas.get('cpu_cores'),
                    memory_mb=quotas.get('memory_mb'),
                    base_sha256=entry['sha256'],
                    display_port=self.config.vm_display_port,
                )
            except SupervisorError:
                raise
            except Exception as exc:  # noqa: BLE001
                message = str(exc) or 'VM launch specification is invalid.'
                if type(exc).__name__ == 'BoundaryError':
                    raise BoundaryError(message) from exc
                raise RuntimeFailure(message) from exc
            return spec, layout, quota
        image_id = self.images.resolve(profile)
        namespace = self._prepare_network_namespace(bootstrap)
        try:
            spec = WorkspaceSpec(
                public_id=self.public_id,
                image_id=image_id,
                project_dir=str(layout['project']),
                env_dir=str(layout['env']),
                cpu_cores=quotas.get('cpu_cores'),
                memory_mb=quotas.get('memory_mb'),
                network_namespace=namespace,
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
        profile = bootstrap.get('profile') or {}
        kind = 'kvm-vm' if self._profile_is_vm(profile) else 'rootless-podman'
        payload = {
            'runtime': kind,
            'runtime_kind': kind,
            'runtime_mode': 'rootless',
            'network': self._network_label(bootstrap),
            'profile_key': profile.get('key'),
            'policy_version': bootstrap.get('policy_version'),
            'disk_used_bytes': usage,
            'disk_quota_mb': quotas.get('disk_mb') if isinstance(quotas, dict) else None,
        }
        if self._host_guard_enabled():
            payload['host_guard'] = self._host_guard_report()
        if extra:
            payload.update(extra)
        return payload

    def _network_label(self, bootstrap):
        profile = bootstrap.get('profile') or {}
        if self._profile_is_vm(profile):
            # QEMU VMs run with -nic none; security-lab stays isolated.
            return 'none'
        if self._network_enforcement_enabled():
            if self.net_enforcer is None:
                return 'none'
            try:
                active = self.net_enforcer.namespace_for(self.public_id)
            except Exception:  # noqa: BLE001 - label must not fail reporting
                active = None
            return 'gateway-enforced' if active else 'none'
        return 'gateway-configured' if self.gateway is not None else 'none'

    # -------------------------------------------------------------- snapshots

    def _snapshot_project(self, bootstrap, reason, *, required=False, keep=3):
        try:
            quota = quota_bytes(bootstrap.get('policy') or {})
            layout = self.paths.layout(self.public_id)
            info = self.snapshots.create(
                self.public_id, layout['project'], max_bytes=quota, keep=keep,
            )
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

    # ---------------------------------------------------- scheduled snapshots

    def _mark_scheduled_snapshot_checked(self):
        self.store.set_meta(LAST_SCHEDULED_SNAPSHOT_AT, isoformat_z(utc_now()))
        try:
            clock_value = self._clock()
        except Exception:  # noqa: BLE001 - clock failures must not break snapshots
            clock_value = None
        self.store.set_meta(
            LAST_SCHEDULED_SNAPSHOT_CLOCK,
            '' if clock_value is None else str(clock_value),
        )

    def _scheduled_elapsed_seconds(self):
        raw = self.store.get_meta(LAST_SCHEDULED_SNAPSHOT_AT)
        if raw is None or not raw.strip():
            return None
        raw = raw.strip()
        wall_elapsed = None
        clock_elapsed = None
        raw_is_valid = False
        try:
            last = parse_iso_datetime(raw)
            wall_elapsed = (utc_now() - last).total_seconds()
            raw_is_valid = True
        except (TypeError, ValueError):
            try:
                last_clock = float(raw)
                clock_elapsed = self._clock() - last_clock
                raw_is_valid = True
            except (TypeError, ValueError):
                raw_is_valid = False
        if not raw_is_valid:
            return None
        companion = self.store.get_meta(LAST_SCHEDULED_SNAPSHOT_CLOCK)
        if companion:
            try:
                last_clock = float(companion)
                companion_elapsed = self._clock() - last_clock
            except (TypeError, ValueError):
                companion_elapsed = None
            if companion_elapsed is not None:
                if clock_elapsed is None:
                    clock_elapsed = companion_elapsed
                else:
                    clock_elapsed = max(clock_elapsed, companion_elapsed)
        candidates = [value for value in (wall_elapsed, clock_elapsed) if value is not None]
        if not candidates:
            return None
        return max(candidates)

    def _report_scheduled_snapshot(self, payload):
        try:
            response = self.api.report_snapshot(payload)
        except ApiError as exc:
            if exc.transient:
                self.log.warning(
                    'Could not report scheduled snapshot for %s; will retry: %s',
                    self.public_id, exc,
                )
                return False
            self.log.warning(
                'Control plane rejected scheduled snapshot for %s: %s',
                self.public_id, exc,
            )
            return True
        if not isinstance(response, dict) or response.get('success') is False:
            self.log.warning(
                'Control plane returned an invalid snapshot response for %s; will retry',
                self.public_id,
            )
            return False
        return True

    def _maybe_scheduled_snapshot(self, bootstrap):
        if self._offline:
            return None
        policy = self._backup_policy(bootstrap)
        if not policy['enabled']:
            return None
        pending_raw = self.store.get_meta(PENDING_SCHEDULED_SNAPSHOT_JSON)
        pending = None
        if pending_raw:
            try:
                candidate = json.loads(pending_raw)
            except (TypeError, ValueError):
                candidate = None
            if (
                isinstance(candidate, dict)
                and candidate.get('reason') == 'scheduled'
                and isinstance(candidate.get('snapshot'), dict)
            ):
                pending = candidate
            else:
                self.store.set_meta(PENDING_SCHEDULED_SNAPSHOT_JSON, '')
        if pending is not None:
            if self._report_scheduled_snapshot(pending):
                self.store.set_meta(PENDING_SCHEDULED_SNAPSHOT_JSON, '')
                self._mark_scheduled_snapshot_checked()
                return pending.get('snapshot')
            return None
        elapsed = self._scheduled_elapsed_seconds()
        if elapsed is None:
            self._mark_scheduled_snapshot_checked()
            return None
        interval_seconds = policy['interval_minutes'] * 60
        if elapsed < interval_seconds:
            return None
        info = self._snapshot_project(bootstrap, 'scheduled', keep=policy['keep'])
        if info is None:
            # The failure is already audited locally; wait for the next interval
            # instead of retrying a failing snapshot on every poll.
            self._mark_scheduled_snapshot_checked()
            return None
        payload = {'reason': 'scheduled', 'snapshot': info}
        self.store.set_meta(
            PENDING_SCHEDULED_SNAPSHOT_JSON,
            json.dumps(payload, sort_keys=True),
        )
        if self._report_scheduled_snapshot(payload):
            self.store.set_meta(PENDING_SCHEDULED_SNAPSHOT_JSON, '')
            self._mark_scheduled_snapshot_checked()
        return info

    # ------------------------------------------------------ backup actions

    def _backup_result_key(self, request_id):
        return f'{BACKUP_ACTION_RESULT_PREFIX}{request_id}'

    def _load_backup_action_result(self, request_id):
        raw = self.store.get_meta(self._backup_result_key(request_id))
        if not raw:
            return None
        try:
            result = json.loads(raw)
        except (TypeError, ValueError):
            result = None
        if (
            not isinstance(result, dict)
            or result.get('status') not in {'applied', 'failed'}
            or not isinstance(result.get('detail', ''), str)
        ):
            self.store.set_meta(self._backup_result_key(request_id), '')
            return None
        return result

    def _load_done_backup_actions(self):
        raw = self.store.get_meta(BACKUP_ACTIONS_DONE)
        if not raw:
            return []
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            return []
        if not isinstance(parsed, list):
            return []
        return [item for item in parsed if isinstance(item, str)]

    def _save_done_backup_actions(self, done):
        if done:
            self.store.set_meta(BACKUP_ACTIONS_DONE, json.dumps(sorted(set(done))))
        else:
            self.store.set_meta(BACKUP_ACTIONS_DONE, '')

    def _complete_backup_action(self, request_id, result):
        payload = {
            'status': result['status'],
            'detail': result.get('detail') or '',
        }
        if isinstance(result.get('snapshot'), dict):
            payload['snapshot'] = result['snapshot']
        try:
            response = self.api.complete_backup_action(request_id, payload)
        except ApiError as exc:
            if exc.status == 409:
                self.log.info(
                    'Backup action %s was already completed: %s', request_id, exc,
                )
                self.store.set_meta(self._backup_result_key(request_id), '')
                return 'done'
            if exc.transient:
                self.log.warning(
                    'Could not report result for backup action %s; will retry: %s',
                    request_id, exc,
                )
                return 'retry'
            self.log.warning(
                'Control plane rejected result for backup action %s: %s',
                request_id, exc,
            )
            return 'retry'
        if not isinstance(response, dict) or response.get('success') is False:
            self.log.warning(
                'Control plane returned an invalid response for backup action %s; will retry',
                request_id,
            )
            return 'retry'
        self.store.set_meta(self._backup_result_key(request_id), '')
        return 'done'

    def _execute_backup_action(self, action, bootstrap, policy):
        if action['kind'] == 'backup':
            info = self._snapshot_project(bootstrap, 'manual', keep=policy['keep'])
            if info is None:
                return {'status': 'failed', 'detail': 'Backup snapshot could not be created.'}
            return {
                'status': 'applied',
                'detail': 'Backup snapshot created.',
                'snapshot': info,
            }
        snapshot_file = action.get('snapshot_file')
        try:
            if not isinstance(snapshot_file, str) or not snapshot_file:
                raise SnapshotError('Restore snapshot filename is invalid.')
            path = self.snapshots.find(self.public_id, snapshot_file)
            runtime = self._runtime_for(bootstrap)
            status = runtime.status(self.public_id)
            if status in {'running', 'paused'}:
                runtime.stop(self.public_id)
            self._cleanup_network(bootstrap)
            self._cleanup_host_guard(bootstrap)
            workspace_dir = self.paths.workspace_dir(self.public_id)
            restored = self.snapshots.restore(
                self.public_id, workspace_dir, snapshot_path=path,
            )
        except Exception as exc:  # noqa: BLE001 - report failure instead of crashing tick
            detail = f'Project restore failed: {exc}'
            try:
                self._append_event(
                    'restore', 'failed', detail=detail, bootstrap=bootstrap,
                    data={
                        'reason': 'manual_restore',
                        'snapshot_file': snapshot_file if isinstance(snapshot_file, str) else None,
                        'request_id': action['request_id'],
                        'error_type': type(exc).__name__,
                    },
                    event_type='snapshot',
                )
            except SupervisorError:
                self.log.exception('Could not audit failed project restore')
            return {'status': 'failed', 'detail': detail[:500]}
        self._clear_restart_block()
        self._clear_session_start()
        detail = 'Project files restored from snapshot.'
        try:
            self._append_event(
                'restore', 'applied', detail=detail, bootstrap=bootstrap,
                data={
                    'reason': 'manual_restore',
                    'snapshot_file': restored.get('snapshot') or snapshot_file,
                    'files': restored.get('files'),
                    'bytes': restored.get('bytes'),
                    'request_id': action['request_id'],
                },
                event_type='snapshot',
            )
        except SupervisorError:
            self.log.exception('Could not audit applied project restore')
        return {'status': 'applied', 'detail': detail}

    def _process_backup_actions(self, bootstrap):
        actions = self._backup_actions(bootstrap)
        done = self._load_done_backup_actions()
        if not actions:
            if done:
                self._save_done_backup_actions([])
            return 0
        active_ids = {action['request_id'] for action in actions}
        pruned_done = [request_id for request_id in done if request_id in active_ids]
        if pruned_done != done:
            done = pruned_done
            self._save_done_backup_actions(done)
        policy = self._backup_policy(bootstrap)
        processed = 0
        for action in actions:
            request_id = action['request_id']
            if request_id in done:
                continue
            result = self._load_backup_action_result(request_id)
            if result is None:
                result = self._execute_backup_action(action, bootstrap, policy)
                self.store.set_meta(
                    self._backup_result_key(request_id),
                    json.dumps(result, sort_keys=True),
                )
            outcome = self._complete_backup_action(request_id, result)
            if outcome == 'done':
                if request_id not in done:
                    done.append(request_id)
                    self._save_done_backup_actions(done)
                processed += 1
        return processed

    # -------------------------------------------------------------- actions

    def _run_action(self, action, bootstrap):
        desired_state = bootstrap.get('desired_state')
        runtime = self._runtime_for(bootstrap)
        status = runtime.status(self.public_id)
        if action == 'launch':
            if status == 'running':
                if self._host_guard_enabled():
                    if self._host_guard_expired(self._host_guard_status()):
                        raise RuntimeFailure(
                            'Workspace host guard scope is not active; refusing to report '
                            'running without an enforced cgroup scope.',
                        )
                if self._host_guard_mapping_enabled():
                    try:
                        self._verify_running_mapping(runtime, bootstrap)
                    except Exception as exc:  # noqa: BLE001 - fail closed on unverified identity
                        try:
                            runtime.stop(self.public_id)
                        except Exception:  # noqa: BLE001
                            pass
                        self._cleanup_network(bootstrap)
                        self._cleanup_host_guard(bootstrap, suppress=True)
                        raise RuntimeFailure(
                            f'Workspace host identity mapping could not be verified: {exc}'
                        ) from exc
                return 'running', 'Workspace is already running.'
            if status == 'paused':
                runtime.unpause(self.public_id)
                return 'running', 'Workspace resumed.'
            spec, _layout, _quota = self._spec_for(bootstrap)
            self._launch_runtime(runtime, bootstrap, spec)
            return 'running', 'Workspace started.'
        if action == 'pause':
            if status == 'paused':
                return 'paused', 'Workspace is already paused.'
            if status in {'running'}:
                runtime.pause(self.public_id)
                return 'paused', 'Workspace paused.'
            return 'stopped', 'Workspace is stopped; there is no running process to pause.'
        if action == 'stop':
            if status in {'running', 'paused'}:
                runtime.stop(self.public_id)
            self._cleanup_network(bootstrap)
            self._cleanup_host_guard(bootstrap)
            self._snapshot_project(bootstrap, 'stop')
            if status in {'running', 'paused'}:
                return 'stopped', 'Workspace stopped.'
            return 'stopped', 'Workspace is already stopped.'
        if action == 'reset_tools':
            if status is not None:
                runtime.stop(self.public_id)
                runtime.remove(self.public_id, missing_ok=True)
            self._cleanup_network(bootstrap)
            self._cleanup_host_guard(bootstrap)
            self.paths.reset_tools(self.public_id)
            if desired_state == 'running':
                spec, _layout, _quota = self._spec_for(bootstrap)
                self._launch_runtime(runtime, bootstrap, spec)
                return 'running', 'Workspace tools reset and the workspace restarted.'
            return 'stopped', 'Workspace tools were reset.'
        if action == 'reset_clean':
            if status is not None:
                runtime.stop(self.public_id)
                runtime.remove(self.public_id, missing_ok=True)
            self._cleanup_network(bootstrap)
            self._cleanup_host_guard(bootstrap)
            self._snapshot_project(bootstrap, 'pre_reset_clean', required=True)
            self.paths.reset_clean(self.public_id)
            if desired_state == 'running':
                spec, _layout, _quota = self._spec_for(bootstrap)
                self._launch_runtime(runtime, bootstrap, spec)
                return 'running', 'Workspace reset clean and restarted.'
            return 'stopped', 'Workspace was reset clean.'
        if action == 'delete':
            if status is not None:
                runtime.remove(self.public_id, missing_ok=True)
            self._cleanup_network(bootstrap)
            self._cleanup_host_guard(bootstrap)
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
            runtime = self._runtime_for(bootstrap)
            runtime.stop(self.public_id)
            self._cleanup_network(bootstrap)
            self._cleanup_host_guard(bootstrap)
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
        runtime = self._runtime_for(bootstrap)
        status = runtime.status(self.public_id)
        if desired_state == 'running':
            if status == 'running':
                if self._host_guard_enabled():
                    if self._host_guard_expired(self._host_guard_status()):
                        return self._limit_stop(
                            'host_guard_expired', HOST_GUARD_EXPIRED_DETAIL, bootstrap,
                        )
                if self._host_guard_mapping_enabled():
                    try:
                        self._verify_running_mapping(runtime, bootstrap)
                    except Exception as exc:  # noqa: BLE001 - fail closed on unverified identity
                        detail = (
                            'Workspace host identity mapping could not be verified; '
                            f'the workspace was stopped: {exc}'
                        )
                        return self._limit_stop('host_guard_identity', detail, bootstrap)
                limited = self._enforce_running_limits(bootstrap)
                if limited is not None:
                    return limited
                self._maybe_scheduled_snapshot(bootstrap)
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
            elif self._host_guard_enabled():
                if self._host_guard_expired(self._host_guard_status()):
                    return self._limit_stop(
                        'host_guard_expired', HOST_GUARD_EXPIRED_DETAIL, bootstrap,
                    )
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
            if self._host_guard_enabled():
                host_status = self._host_guard_status()
                if isinstance(host_status, dict) and host_status.get('state') not in {None, 'absent', 'released'}:
                    self._cleanup_host_guard(bootstrap)
            return {'state': 'stopped', 'detail': 'Workspace is stopped.', 'ack_revision': None, 'failure_key': None}
        # desired_state == 'deleted'
        exists = status is not None or self.paths.workspace_exists(self.public_id)
        if exists:
            return self._execute_action('delete', bootstrap, ack_revision=bootstrap.get('desired_revision'))
        if self._host_guard_enabled():
            host_status = self._host_guard_status()
            if isinstance(host_status, dict) and host_status.get('state') not in {None, 'absent', 'released'}:
                self._cleanup_host_guard(bootstrap)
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
            runtime = self._runtime_for(bootstrap)
            status = runtime.status(self.public_id)
            if status in {'running', 'paused'}:
                runtime.stop(self.public_id)
            self._cleanup_network(bootstrap)
            self._cleanup_host_guard(bootstrap)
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
        runtime = self._runtime_for(bootstrap)
        status = runtime.status(self.public_id)
        if status in {'running', 'paused'}:
            runtime.stop(self.public_id)
        self._cleanup_network(bootstrap)
        self._cleanup_host_guard(bootstrap)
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
        self._verify_bootstrap_trust(bootstrap)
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
        if (
            not self._offline
            and pending_action != 'delete'
            and desired_state != 'deleted'
        ):
            self._process_backup_actions(bootstrap)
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
        self._run_companions()
        flushed = 0 if self._offline else self.flush_audit()
        return {
            'state': state,
            'detail': detail,
            'ack_revision': ack_revision,
            'reported': reported,
            'flushed_events': flushed,
        }

    def _companion_enabled(self):
        return bool(
            getattr(self.config, 'package_reporting_enabled', False)
            or getattr(self.config, 'review_worker_enabled', False)
        )

    def _record_companion_failure(self, action, exc):
        message = sanitize_companion_text(
            self.config, f'{type(exc).__name__}: {exc}', limit=500,
        )
        try:
            self.store.append_event(
                event_type='companion',
                action=action,
                actor='supervisor',
                outcome='failed',
                target=self.public_id,
                data={
                    'detail': message,
                    'error_type': type(exc).__name__[:80],
                },
                occurred_at=utc_now(),
            )
        except Exception:  # noqa: BLE001 - companion failures stay non-fatal
            self.log.exception('Could not append companion failure audit event')

    def _run_companions(self):
        """Run optional companion services without affecting workspace state."""
        if not self._companion_enabled() or self._offline:
            return
        package_enabled = bool(
            getattr(self.config, 'package_reporting_enabled', False)
        )
        review_enabled = bool(
            getattr(self.config, 'review_worker_enabled', False)
        )
        if self.companions is None:
            try:
                self.companions = CompanionWorkers(
                    self.config, self.store, self.paths,
                )
            except Exception as exc:  # noqa: BLE001 - companion init boundary
                self.log.warning('Companion services could not be initialized: %s', exc)
                if package_enabled:
                    self._record_companion_failure('package_reporting', exc)
                if review_enabled:
                    self._record_companion_failure('review_worker', exc)
                return
        if package_enabled:
            runner = getattr(self.companions, 'run_package_reporting', None)
            if callable(runner):
                try:
                    runner(self.api, self.public_id, self.config.token)
                except Exception as exc:  # noqa: BLE001 - companion non-fatal
                    self.log.warning('Package reporting companion failed: %s', exc)
                    self._record_companion_failure('package_reporting', exc)
            else:
                self._record_companion_failure(
                    'package_reporting', RuntimeError('companion missing package reporting'),
                )
        if review_enabled:
            runner = getattr(self.companions, 'run_review_worker', None)
            if callable(runner):
                try:
                    runner(self.api, self.public_id, self.config.token)
                except Exception as exc:  # noqa: BLE001 - companion non-fatal
                    self.log.warning('Review worker companion failed: %s', exc)
                    self._record_companion_failure('review_worker', exc)
            else:
                self._record_companion_failure(
                    'review_worker', RuntimeError('companion missing review worker'),
                )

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
