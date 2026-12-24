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
import stat
import subprocess
import sys
from pathlib import Path

from .config import SupervisorConfig
from .errors import ConfigError, GatewayError, SupervisorError
from .security import load_control_trusted_keys
from .gateway import GatewayAdminClient
from .images import ImageCatalogue

CGROUP_V2_CONTROLLERS = Path('/sys/fs/cgroup/cgroup.controllers')
USERNS_CLONE_SYSCTL = Path('/proc/sys/kernel/unprivileged_userns_clone')
MAX_NAMESPACES_SYSCTL = Path('/proc/sys/user/max_user_namespaces')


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

    ready = all(check['status'] != 'fail' for check in checks)
    return {'ready': ready, 'checks': checks}
