"""Opt-in host preflight checks for the local workspace supervisor.

Preflight never starts a workspace container and never executes project code.
It inspects host prerequisites, directory permissions, the signed image
catalogue and (when configured) gateway reachability. A failed check means the
host is not ready; it is not a claim that a passing host makes workspaces
"safe".
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

from ._siblings import ensure_sibling_packages
from .config import SupervisorConfig
from .errors import ConfigError, GatewayError, SupervisorError
from .security import load_control_trusted_keys
from .gateway import GatewayAdminClient
from .images import ImageCatalogue, load_trusted_keys
from .vm_images import VMImageCatalogue

CGROUP_V2_CONTROLLERS = Path('/sys/fs/cgroup/cgroup.controllers')
USERNS_CLONE_SYSCTL = Path('/proc/sys/kernel/unprivileged_userns_clone')
MAX_NAMESPACES_SYSCTL = Path('/proc/sys/user/max_user_namespaces')
KVM_DEVICE = Path('/dev/kvm')
NET_ENFORCE_TOOLS = ('unshare', 'nsenter', 'nft', 'pasta', 'ip')
IDENTITY_MAPPING_TOOLS = ('newuidmap', 'newgidmap', 'setfacl')


def _tool_path(name):
    for candidate in (Path('/usr/bin') / name, Path('/bin') / name):
        try:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        except OSError:
            continue
    found = shutil.which(name)
    return found if found and os.path.isabs(found) else None


def _executable_ok(path):
    return (
        isinstance(path, str)
        and path.startswith('/')
        and os.path.isfile(path)
        and os.access(path, os.X_OK)
    )


def _check(name, ok, detail, *, status=None):
    if status is None:
        status = 'pass' if ok else 'fail'
    return {'name': name, 'status': status, 'detail': detail}


def _probe_podman(podman_path):
    """Return rootless Podman host information using a fixed argv."""
    if not os.path.isfile(podman_path) or not os.access(podman_path, os.X_OK):
        raise RuntimeError('Podman executable is not installed or is not executable.')
    env = {
        key: value for key, value in os.environ.items()
        if key in {'HOME', 'USER', 'LOGNAME', 'PATH', 'LANG', 'LC_ALL', 'TMPDIR',
                   'XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME',
                   'DBUS_SESSION_BUS_ADDRESS', 'SYSTEMD_USER_UNIT'}
    }
    try:
        result = subprocess.run(
            [podman_path, 'info', '--format', 'json'],
            capture_output=True, text=True, timeout=15, check=False, env=env,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError('Podman host information could not be queried.') from exc
    if result.returncode != 0:
        lines = (result.stderr or result.stdout or '').strip().splitlines()
        detail = lines[-1][:240] if lines else 'no error detail'
        raise RuntimeError(f'Podman host information failed: {detail}')
    try:
        parsed = json.loads(result.stdout)
    except ValueError as exc:
        raise RuntimeError('Podman returned invalid host information JSON.') from exc
    if not isinstance(parsed, dict):
        raise RuntimeError('Podman returned invalid host information.')
    security = (parsed.get('host') or {}).get('security') or {}
    rootless = security.get('rootless')
    if not isinstance(rootless, bool):
        raise RuntimeError('Podman host information did not report rootless mode.')
    version = (parsed.get('version') or {}).get('Version') or ''
    return {
        'rootless': rootless,
        'version': str(version),
        'seccomp_enabled': security.get('seccompEnabled') if isinstance(security.get('seccompEnabled'), bool) else None,
    }


def _check_directory(label, path, *, private, euid):
    path = Path(path)
    if not os.path.lexists(path):
        parent = path.parent
        if not parent.exists():
            return _check(label, False, 'Directory does not exist and its parent is missing.')
        if not os.access(parent, os.W_OK | os.X_OK):
            return _check(label, False, 'Parent directory is not writable by this user.')
        return _check(label, True, 'Directory does not exist yet and can be created by this user.')
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        return _check(label, False, 'Directory path must not be a symlink.')
    if not stat.S_ISDIR(info.st_mode):
        return _check(label, False, 'Path must be a directory.')
    if info.st_uid != euid:
        return _check(label, False, 'Directory must be owned by the supervisor user.')
    mode = info.st_mode & 0o777
    forbidden = 0o077 if private else 0o027
    if mode & forbidden:
        expected = '0700' if private else '0750 or stricter without group write'
        return _check(label, False, f'Directory permissions {mode:04o} are too open; use {expected}.')
    return _check(label, True, f'Directory is owned by this user with mode {mode:04o}.')


def _read_sysctl(path):
    try:
        return path.read_text(encoding='ascii').strip()
    except (OSError, UnicodeError):
        return None


def _default_host_guard_probe(config):
    ensure_sibling_packages()
    from guardian_host_guard import HostGuard, HostGuardConfig
    state_dir = config.host_guard_state_dir or (config.state_dir / 'host_guard')
    guard = HostGuard(HostGuardConfig(
        state_dir=state_dir,
        range_size=config.host_guard_range_size,
        backend=config.host_guard_cgroup_backend,
    ))
    return guard.preflight()


def _probe_package_reporting(config):
    data_dir = config.package_gate_data_dir
    if data_dir is None:
        raise RuntimeError('Package gate data directory is not configured.')
    path = Path(data_dir)
    try:
        info = path.lstat()
    except OSError as exc:
        raise RuntimeError('Package gate data directory is not accessible.') from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError('Package gate data directory must be a real directory.')
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        raise RuntimeError('Package gate data directory is not readable/writable.')
    db_path = path / 'gate.sqlite3'
    if not os.path.lexists(db_path):
        return (
            'Package gate data directory is writable; gate.sqlite3 is not '
            'present yet and will be created on first sync.'
        )
    try:
        db_info = db_path.lstat()
    except OSError as exc:
        raise RuntimeError('Package gate SQLite database is not accessible.') from exc
    if stat.S_ISLNK(db_info.st_mode) or not stat.S_ISREG(db_info.st_mode):
        raise RuntimeError('Package gate SQLite database must be a regular file.')
    if not os.access(db_path, os.R_OK | os.W_OK):
        raise RuntimeError('Package gate SQLite database is not readable/writable.')
    try:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        try:
            conn.execute('SELECT name FROM sqlite_master LIMIT 1').fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise RuntimeError(f'Package gate SQLite database is not usable: {exc}') from exc
    return 'Package gate data directory and SQLite database are readable/writable.'


def _probe_review_worker_package(config):
    try:
        ensure_sibling_packages()
        import guardian_review_runner.worker  # noqa: F401
    except Exception as exc:  # noqa: BLE001 - optional companion preflight probe
        raise RuntimeError(
            f'Review worker package is not importable: {type(exc).__name__}: {exc}'
        ) from exc
    command = ' '.join(config.review_worker_command)
    return (
        'Review worker package is importable; configured argv-only command '
        f'is {command!r} (timeout {config.review_worker_timeout_seconds}s, '
        f'age profile {config.review_worker_age_profile}).'
    )


def run_preflight(
    config: SupervisorConfig,
    *,
    euid=None,
    platform_name=None,
    podman_probe=None,
    gateway_client=None,
    cgroup_controllers=None,
    userns_clone=None,
    max_user_namespaces=None,
    host_guard_probe=None,
):
    if not isinstance(config, SupervisorConfig):
        raise ConfigError('A validated supervisor configuration is required for preflight.')
    euid = os.geteuid() if euid is None else euid
    platform_name = sys.platform if platform_name is None else platform_name
    probe = _probe_podman if podman_probe is None else podman_probe
    checks = []

    checks.append(_check(
        'linux', platform_name.startswith('linux'),
        'Linux host detected.' if platform_name.startswith('linux') else 'The local supervisor currently supports Linux only.',
    ))
    checks.append(_check(
        'dedicated_non_root_user', euid != 0,
        'Supervisor is running as a non-root user.' if euid != 0 else 'The supervisor refuses to run as root.',
    ))

    podman = None
    try:
        podman = probe(config.podman_path)
        if not isinstance(podman, dict) or not isinstance(podman.get('rootless'), bool):
            raise RuntimeError('Podman probe returned an invalid result.')
        checks.append(_check(
            'podman_rootless', podman['rootless'],
            f"Podman {podman.get('version') or '(unknown version)'} rootless mode is active."
            if podman['rootless'] else 'Podman is not running rootless.',
        ))
    except RuntimeError as exc:
        checks.append(_check('podman_rootless', False, str(exc)))

    seccomp_enabled = podman.get('seccomp_enabled') if isinstance(podman, dict) else None
    checks.append(_check(
        'podman_seccomp', seccomp_enabled is True,
        'Podman seccomp support is enabled.' if seccomp_enabled is True
        else 'Podman seccomp support is not enabled or was not reported.',
    ))

    controllers_path = CGROUP_V2_CONTROLLERS if cgroup_controllers is None else Path(cgroup_controllers)
    controllers = _read_sysctl(controllers_path)
    checks.append(_check(
        'cgroup_v2', bool(controllers),
        'cgroup v2 controllers are exposed.' if controllers else 'cgroup v2 is not mounted or readable.',
    ))

    clone_path = USERNS_CLONE_SYSCTL if userns_clone is None else Path(userns_clone)
    clone = _read_sysctl(clone_path)
    if clone is None:
        checks.append(_check(
            'unprivileged_userns', bool(controllers),
            'No unprivileged_userns_clone sysctl is present; relying on kernel defaults.',
            status='warn',
        ))
    else:
        checks.append(_check(
            'unprivileged_userns', clone == '1',
            'Unprivileged user namespaces are enabled.' if clone == '1'
            else 'Unprivileged user namespaces are disabled by sysctl.',
        ))

    namespaces_path = MAX_NAMESPACES_SYSCTL if max_user_namespaces is None else Path(max_user_namespaces)
    raw_namespaces = _read_sysctl(namespaces_path)
    try:
        namespace_budget = int(raw_namespaces) if raw_namespaces is not None else 0
    except ValueError:
        namespace_budget = 0
    checks.append(_check(
        'user_namespace_budget', namespace_budget > 0,
        f'User namespace limit is {namespace_budget}.' if namespace_budget > 0
        else 'User namespace limit is unavailable or zero.',
    ))

    checks.append(_check_directory('state_directory', config.state_dir, private=True, euid=euid))
    checks.append(_check_directory('workspaces_root', config.workspaces_root, private=False, euid=euid))

    try:
        catalogue = ImageCatalogue.load(config.images_file, config.image_trusted_keys_file)
        entries = catalogue.entries
        checks.append(_check(
            'signed_image_catalogue', bool(entries),
            f'Signed catalogue verified with {len(entries)} image reference(s).' if entries
            else 'No signed local image references are installed.',
        ))
    except (ConfigError, SupervisorError) as exc:
        checks.append(_check('signed_image_catalogue', False, str(exc)))

    vm_configured = config.vm_images_file is not None
    try:
        if vm_configured:
            vm_catalogue = VMImageCatalogue.load(
                config.vm_images_file, config.vm_image_trusted_keys_file,
            )
            vm_entries = vm_catalogue.entries
            checks.append(_check(
                'vm_image_catalogue', bool(vm_entries),
                f'Signed VM catalogue verified with {len(vm_entries)} VM base image reference(s).'
                if vm_entries else 'No signed local VM base image references are installed.',
            ))
        else:
            checks.append(_check(
                'vm_image_catalogue', True,
                'No signed VM image catalogue is configured; security-lab VM profiles are disabled.',
                status='warn',
            ))
    except (ConfigError, SupervisorError, OSError) as exc:
        checks.append(_check('vm_image_catalogue', False, str(exc)))

    if config.vm_image_trusted_keys_file is not None:
        try:
            vm_keys = load_trusted_keys(config.vm_image_trusted_keys_file)
            checks.append(_check(
                'vm_image_trusted_keys', True,
                f'VM image trusted keys loaded with {len(vm_keys)} key(s).',
            ))
        except ConfigError as exc:
            checks.append(_check('vm_image_trusted_keys', False, str(exc)))
    elif vm_configured:
        checks.append(_check(
            'vm_image_trusted_keys', False,
            'A trusted VM image catalogue key file is required when a VM catalogue is configured.',
        ))
    else:
        checks.append(_check(
            'vm_image_trusted_keys', True,
            'No VM image trusted key file is configured; VM profiles are disabled.',
            status='warn',
        ))

    qemu_ok = _executable_ok(config.qemu_path)
    qemu_fail = 'fail' if vm_configured else 'warn'
    checks.append(_check(
        'qemu',
        qemu_ok,
        f'QEMU executable is present at {config.qemu_path}.' if qemu_ok
        else f'QEMU executable is missing or not executable at {config.qemu_path}.',
        status=None if qemu_ok else qemu_fail,
    ))
    qemu_img_ok = _executable_ok(config.qemu_img_path)
    checks.append(_check(
        'qemu_img',
        qemu_img_ok,
        f'qemu-img executable is present at {config.qemu_img_path}.' if qemu_img_ok
        else f'qemu-img executable is missing or not executable at {config.qemu_img_path}.',
        status=None if qemu_img_ok else qemu_fail,
    ))
    kvm_ok = (
        platform_name.startswith('linux')
        and KVM_DEVICE.exists()
        and os.access(KVM_DEVICE, os.R_OK | os.W_OK)
    )
    checks.append(_check(
        'kvm',
        kvm_ok,
        'KVM is available at /dev/kvm and readable/writable by this user.' if kvm_ok
        else 'KVM is unavailable (Linux /dev/kvm must exist and be readable/writable).',
        status=None if kvm_ok else qemu_fail,
    ))

    if config.net_enforce_enabled:
        net_tools_missing = []
        for tool in NET_ENFORCE_TOOLS:
            path = _tool_path(tool)
            if path is None:
                net_tools_missing.append(tool)
                checks.append(_check(
                    f'net_enforce_{tool}', False,
                    f'Required network enforcement tool is missing or not executable: {tool}.',
                ))
            else:
                checks.append(_check(
                    f'net_enforce_{tool}', True,
                    f'Network enforcement tool {tool} found at {path}.',
                ))
        checks.append(_check(
            'network_enforcement', not net_tools_missing,
            'Network enforcement tools are available.'
            if not net_tools_missing
            else 'Network enforcement is enabled but required tools are missing: '
                 + ', '.join(net_tools_missing) + '.',
        ))
        checks.append(_check_directory(
            'net_enforce_state_directory', config.net_enforce_state_dir,
            private=True, euid=euid,
        ))
    else:
        checks.append(_check(
            'network_enforcement', True,
            'Network enforcement is disabled; containers launch with --network=none.',
            status='warn',
        ))

    if config.host_guard_enabled:
        host_guard_state_dir = config.host_guard_state_dir or (config.state_dir / 'host_guard')
        state_check = _check_directory(
            'host_guard_state_directory', host_guard_state_dir,
            private=True, euid=euid,
        )
        checks.append(state_check)
        if state_check['status'] != 'pass':
            checks.append(_check(
                'host_guard', False,
                'Host guard is enabled but its private state directory is not usable: '
                + state_check['detail'],
            ))
        else:
            probe_fn = _default_host_guard_probe if host_guard_probe is None else host_guard_probe
            try:
                data = probe_fn(config)
                if not isinstance(data, dict):
                    raise RuntimeError('Host guard probe returned an invalid result.')
            except Exception as exc:  # noqa: BLE001 - host prerequisite probe boundary
                detail = str(exc) or type(exc).__name__
                checks.append(_check('host_guard_subuid', False, f'Host guard probe failed: {detail}'))
                checks.append(_check('host_guard_subgid', False, f'Host guard probe failed: {detail}'))
                checks.append(_check('host_guard_backend', False, f'Host guard probe failed: {detail}'))
                checks.append(_check('host_guard', False, f'Host guard is unavailable: {detail}'))
            else:
                range_size = data.get('range_size', config.host_guard_range_size)
                host_user = data.get('host_user') or '(unknown)'
                subuid_ok = bool(data.get('subuid_available'))
                subgid_ok = bool(data.get('subgid_available'))
                backend_ok = bool(data.get('backend')) and not data.get('backend_error')
                if subuid_ok:
                    subuid_detail = (
                        f'Subordinate UID range of {range_size} IDs is available for '
                        f'{host_user} starting at {data.get("subuid_start")}.'
                    )
                else:
                    subuid_detail = (
                        'No subordinate UID range of '
                        f'{range_size} IDs is available for {host_user}: '
                        f'{data.get("subuid_error") or "unavailable"}.'
                    )
                if subgid_ok:
                    subgid_detail = (
                        f'Subordinate GID range of {range_size} IDs is available for '
                        f'{host_user} starting at {data.get("subgid_start")}.'
                    )
                else:
                    subgid_detail = (
                        'No subordinate GID range of '
                        f'{range_size} IDs is available for {host_user}: '
                        f'{data.get("subgid_error") or "unavailable"}.'
                    )
                checks.append(_check('host_guard_subuid', subuid_ok, subuid_detail))
                checks.append(_check('host_guard_subgid', subgid_ok, subgid_detail))
                if backend_ok:
                    backend_detail = (
                        f'Host guard cgroup backend resolved to {data.get("backend")}.'
                    )
                else:
                    backend_detail = (
                        'Host guard cgroup backend is unavailable: '
                        f'{data.get("backend_error") or "no usable backend"}.'
                    )
                checks.append(_check('host_guard_backend', backend_ok, backend_detail))
                all_ok = bool(data.get('ok', True)) and subuid_ok and subgid_ok and backend_ok
                if all_ok:
                    aggregate_detail = (
                        f'Host guard is ready for {host_user} with range size {range_size} '
                        f'and backend {data.get("backend")}.'
                    )
                else:
                    problems = []
                    if not subuid_ok:
                        problems.append('subordinate UIDs unavailable')
                    if not subgid_ok:
                        problems.append('subordinate GIDs unavailable')
                    if not backend_ok:
                        problems.append('cgroup backend unavailable')
                    if not problems and not data.get('ok', True):
                        problems.append(str(data.get('error') or 'probe failed'))
                    aggregate_detail = 'Host guard is unavailable: ' + '; '.join(problems) + '.'
                checks.append(_check('host_guard', all_ok, aggregate_detail))
    else:
        checks.append(_check(
            'host_guard', True,
            'Host guard identity and cgroup integration is disabled.',
            status='warn',
        ))

    if config.host_guard_identity_mapping:
        identity_missing = []
        for tool in IDENTITY_MAPPING_TOOLS:
            path = _tool_path(tool)
            if path is None:
                identity_missing.append(tool)
                checks.append(_check(
                    f'host_guard_identity_{tool}', False,
                    f'Required rootless identity mapping tool is missing or not executable: {tool}.',
                ))
            else:
                checks.append(_check(
                    f'host_guard_identity_{tool}', True,
                    f'Rootless identity mapping tool {tool} found at {path}.',
                ))
        checks.append(_check(
            'host_guard_identity_mapping', not identity_missing,
            'Host guard identity mapping tools are available.'
            if not identity_missing
            else 'Host guard identity mapping is enabled but tools are missing: '
                 + ', '.join(identity_missing) + '.',
        ))
    else:
        checks.append(_check(
            'host_guard_identity_mapping', True,
            'Host guard subordinate identity mapping is disabled; containers use keep-id.',
            status='warn',
        ))

    if config.control_trusted_keys_file is None:
        checks.append(_check(
            'control_policy_signature', True,
            'No control-plane signing trust file is configured; signed local policy cache verification is disabled.',
            status='warn',
        ))
    else:
        try:
            keys = load_control_trusted_keys(config.control_trusted_keys_file)
            checks.append(_check(
                'control_policy_signature', True,
                f'Signed policy cache trust file loaded with {len(keys)} key(s).',
            ))
        except ConfigError as exc:
            checks.append(_check('control_policy_signature', False, str(exc)))

    if config.gateway_admin_url:
        client = gateway_client or GatewayAdminClient(
            config.gateway_admin_url, config.gateway_admin_token,
        )
        try:
            client.get_policy()
            checks.append(_check('workspace_gateway', True, 'Gateway admin API is reachable and authorized.'))
        except GatewayError as exc:
            checks.append(_check('workspace_gateway', False, str(exc)))
    else:
        checks.append(_check(
            'workspace_gateway', True,
            'No gateway admin URL is configured; gateway policy/audit sync is disabled.',
            status='warn',
        ))

    if config.package_reporting_enabled:
        try:
            detail = _probe_package_reporting(config)
            checks.append(_check('package_reporting', True, detail))
        except RuntimeError as exc:
            checks.append(_check('package_reporting', False, str(exc)))
    else:
        checks.append(_check(
            'package_reporting', True,
            'Package gate reporting companion is disabled.',
            status='warn',
        ))

    if config.review_worker_enabled:
        try:
            detail = _probe_review_worker_package(config)
            checks.append(_check('review_worker', True, detail))
        except RuntimeError as exc:
            checks.append(_check('review_worker', False, str(exc)))
    else:
        checks.append(_check(
            'review_worker', True,
            'Review dynamic-analysis companion is disabled.',
            status='warn',
        ))

    ready = all(check['status'] != 'fail' for check in checks)
    return {'ready': ready, 'checks': checks}
