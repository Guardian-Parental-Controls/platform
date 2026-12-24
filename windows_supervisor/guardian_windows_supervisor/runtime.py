"""Windows workspace runtime adapters: hardened WSL2 and isolated Hyper-V.

Only this module constructs runtime command arguments. The control plane
supplies a profile reference and numeric policy limits; it cannot send commands,
environment variables, network switches, host mounts, GPU/USB passthrough or
image URLs.

Both backends build fixed argument arrays (never shell strings) and sanitize the
child environment so the supervisor token and unrelated host secrets are not
forwarded. All runner execution is injectable for Linux unit tests; real Windows
execution is documented as not validated in this test environment.
"""

from __future__ import annotations

import abc
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from .config import DEFAULT_WSL_PODMAN_PATH, WSL_DISTRO_PATTERN
from .errors import BoundaryError, RuntimeFailure
from .pathutil import (
    join_path,
    local_path_or_none,
    normalize_absolute_path,
    path_identity,
    wsl_mount_path,
)
from .security import IMAGE_ID_PATTERN, PUBLIC_ID_PATTERN

PIDS_LIMIT = 256
MAX_LOG_LINE = 300
RUNTIME_ACTIONS = ('status', 'launch', 'pause', 'unpause', 'stop', 'remove')
HYPERV_ACTIONS = ('Status', 'Launch', 'Pause', 'Unpause', 'Stop', 'Remove')
CONTAINER_NAME_PATTERN = re.compile(r'^guardian-ws-ws_[A-Za-z0-9_-]{12,32}$')
POWERSHELL_PATTERN = re.compile(r'^[A-Za-z0-9._/\\: -]{1,260}$')
ALLOWED_VOLUME_TARGETS = ('/workspace/project', '/workspace/env')

# Host environment variables needed to start wsl.exe/powershell.exe or the WSL
# runtime. Everything else is dropped, including GUARDIAN_* tokens/secrets.
_ALLOWED_ENV = {
    'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP',
    'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'LOCALAPPDATA', 'APPDATA',
    'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'COMMONPROGRAMFILES',
    'PSMODULEPATH', 'LANG', 'LC_ALL', 'HOME', 'USER', 'LOGNAME', 'TERM',
}

_FORBIDDEN_FLAGS = {
    '--privileged', '--cap-add', '--device', '--gpus', '--usb', '--mount',
    '--sysctl', '--runtime', '--pid', '--ipc', '--uts', '--publish', '-p',
    '--env', '-e', '--env-file', '--add-host', '--dns', '--dns-search',
    '--volumes-from', '--volume-driver', '--user', '-u', '--group-add',
    '--host', '--link',
}


def sanitize_environment(source=None):
    """Return an allow-listed environment with no supervisor secrets."""
    source = os.environ if source is None else source
    sanitized = {}
    for key, value in source.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        if key.upper() in _ALLOWED_ENV:
            sanitized[key] = value
    return sanitized


def refuse_forbidden_runtime_options(
    *,
    privileged=False,
    host_mounts=None,
    network_switch='',
    gpu=False,
    usb=False,
):
    """Pure contract guard for options outside the fixed Windows boundary."""
    if privileged:
        raise BoundaryError('The Windows supervisor refuses privileged workspaces.')
    if host_mounts:
        if isinstance(host_mounts, str):
            has_mounts = bool(host_mounts)
        else:
            try:
                has_mounts = bool(list(host_mounts))
            except TypeError:
                has_mounts = True
        if has_mounts:
            raise BoundaryError(
                'The Windows supervisor refuses arbitrary host mounts; only managed project/env storage may be shared.',
            )
    if network_switch not in (None, ''):
        if not isinstance(network_switch, str) or network_switch.strip():
            raise BoundaryError(
                'The Windows supervisor refuses a Hyper-V network switch; the fixed boundary has no network adapter.',
            )
    if gpu:
        raise BoundaryError('The Windows supervisor refuses GPU passthrough.')
    if usb:
        raise BoundaryError('The Windows supervisor refuses USB passthrough.')


def validate_no_network_switch(value):
    if value not in (None, ''):
        if not isinstance(value, str) or value.strip():
            raise BoundaryError(
                'The Windows supervisor refuses a Hyper-V network switch; the fixed boundary has no network adapter.',
            )
    return ''


def refuse_forbidden_flags(flags, *, allowed_volume_targets=ALLOWED_VOLUME_TARGETS):
    """Reject unsafe Podman/runtime flags with a fixed allow-list contract."""
    if isinstance(flags, str) or not isinstance(flags, (list, tuple)):
        raise BoundaryError('Runtime arguments must be a fixed argument list.')
    tokens = [str(token) for token in flags]
    i = 0
    while i < len(tokens):
        token = tokens[i]
        flag, has_equals, inline = token.partition('=')
        if flag in {'--network', '--net'}:
            if has_equals:
                value = inline
            else:
                value = tokens[i + 1] if i + 1 < len(tokens) else ''
                i += 1
            if value != 'none':
                raise BoundaryError('The workspace runtime refuses network access other than --network=none.')
        elif flag in {'--volume', '-v'}:
            if has_equals:
                value = inline
            else:
                value = tokens[i + 1] if i + 1 < len(tokens) else ''
                i += 1
            parts = value.split(':')
            if len(parts) < 2:
                raise BoundaryError('Workspace runtime volumes must name an explicit target.')
            source, target = parts[0], parts[1]
            options = parts[2] if len(parts) > 2 else ''
            if target not in allowed_volume_targets:
                raise BoundaryError('Only the managed project and env directories may be shared with a workspace.')
            if options not in {'', 'rw'}:
                raise BoundaryError('Workspace volume options may only be :rw.')
            if not source or source in {'/', '\\', 'C:\\'} or ',' in source or '\x00' in source:
                raise BoundaryError('Workspace volume sources must be managed absolute directories.')
            if re.match(r'^[A-Za-z]:[\\/]?$', source):
                raise BoundaryError('Refusing to share a host drive root with the workspace.')
        elif flag == '--security-opt':
            value = inline if has_equals else (tokens[i + 1] if i + 1 < len(tokens) else '')
            if not has_equals:
                i += 1
            if 'unconfined' in value or 'privileged' in value:
                raise BoundaryError('Workspace security options may not be weakened.')
        elif flag in _FORBIDDEN_FLAGS:
            raise BoundaryError(f'Runtime flag {flag} is forbidden by the fixed isolation boundary.')
        if token.startswith('-p') and not token.startswith('--'):
            raise BoundaryError('Port publishing is forbidden by the fixed isolation boundary.')
        if token.startswith('-u') and not token.startswith('--'):
            raise BoundaryError('Changing the workspace user is forbidden by the fixed isolation boundary.')
        i += 1


def validate_hardened_wsl_run_args(argv):
    """Verify a full WSL/Podman run argv matches the fixed hardening contract."""
    if isinstance(argv, str) or not isinstance(argv, (list, tuple)):
        raise BoundaryError('Runtime arguments must be a fixed argument list.')
    args = [str(item) for item in argv]
    if '--' in args:
        separator = args.index('--')
        podman_args = args[separator + 1:]
    else:
        podman_args = args
    if len(podman_args) < 2 or podman_args[1] != 'run':
        raise BoundaryError('Workspace launch must use the fixed rootless Podman run command.')
    refuse_forbidden_flags(podman_args)
    required_single = {
        '--detach',
        '--pull=never',
        '--restart=no',
        '--userns=keep-id',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--security-opt=seccomp=default',
        '--network=none',
    }
    missing = sorted(item for item in required_single if item not in podman_args)
    if missing:
        raise BoundaryError(f'Workspace launch is missing fixed hardening flags: {", ".join(missing)}.')
    pairs = {
        '--pids-limit': str(PIDS_LIMIT),
        '--workdir': '/workspace/project',
        '--stop-timeout': '10',
    }
    for flag, expected in pairs.items():
        try:
            index = podman_args.index(flag)
        except ValueError as exc:
            raise BoundaryError(f'Workspace launch is missing {flag}.') from exc
        if index + 1 >= len(podman_args) or podman_args[index + 1] != expected:
            raise BoundaryError(f'Workspace launch has an unexpected value for {flag}.')
    if podman_args.count('--tmpfs') != 2:
        raise BoundaryError('Workspace launch must use exactly the fixed tmpfs mounts.')
    volumes = []
    for index, token in enumerate(podman_args):
        if token == '--volume':
            if index + 1 >= len(podman_args):
                raise BoundaryError('Workspace launch has an incomplete volume argument.')
            volumes.append(podman_args[index + 1])
    if len(volumes) != 2:
        raise BoundaryError('Workspace launch must share only the managed project and env directories.')
    targets = set()
    for volume in volumes:
        parts = volume.split(':')
        if len(parts) != 3 or parts[2] != 'rw':
            raise BoundaryError('Workspace volumes must be read/write and name explicit targets.')
        targets.add(parts[1])
    if targets != set(ALLOWED_VOLUME_TARGETS):
        raise BoundaryError('Workspace volumes must target /workspace/project and /workspace/env only.')
    if not IMAGE_ID_PATTERN.match(podman_args[-1]):
        raise BoundaryError('Workspace launch must end with a pinned local sha256 image ID.')
    if sum(1 for token in podman_args if IMAGE_ID_PATTERN.match(token)) != 1:
        raise BoundaryError('Workspace launch may reference exactly one pinned image ID.')
    return True


def workspace_name(public_id):
    if not isinstance(public_id, str) or not PUBLIC_ID_PATTERN.match(public_id):
        raise BoundaryError('Invalid workspace id.')
    name = f'guardian-ws-{public_id}'
    if not CONTAINER_NAME_PATTERN.match(name):
        raise BoundaryError('Workspace id cannot be used as a runtime name.')
    return name


container_name = workspace_name
vm_name = workspace_name


def _validate_cpu_cores(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 4:
        raise BoundaryError('CPU limit must be between 1 and 4 cores.')
    return value


def _validate_memory_mb(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 512 <= value <= 8192:
        raise BoundaryError('Memory limit must be between 512 and 8192 MB.')
    return value


def _validate_spec_path(value, field):
    try:
        normalized = normalize_absolute_path(value, field, error_cls=BoundaryError)
    except BoundaryError:
        raise
    text = str(normalized)
    if ',' in text or any(ch in text for ch in ('\x00', '\n', '\r', '"')):
        raise BoundaryError(f'{field} contains characters that cannot be passed safely to the runtime.')
    identity = path_identity(normalized)
    if identity == '/' or re.match(r'^[a-z]:[\\/]?$', identity):
        raise BoundaryError(f'{field} must not be a filesystem root.')
    return text


@dataclass(frozen=True)
class WorkspaceSpec:
    public_id: str
    project_dir: str
    env_dir: str
    cpu_cores: int
    memory_mb: int
    image_id: str | None = None

    def __post_init__(self):
        if not isinstance(self.public_id, str) or not PUBLIC_ID_PATTERN.match(self.public_id):
            raise BoundaryError('Invalid workspace id.')
        project = _validate_spec_path(self.project_dir, 'project_dir')
        env = _validate_spec_path(self.env_dir, 'env_dir')
        if path_identity(project) == path_identity(env):
            raise BoundaryError('project_dir and env_dir must be different directories.')
        object.__setattr__(self, 'project_dir', project)
        object.__setattr__(self, 'env_dir', env)
        object.__setattr__(self, 'cpu_cores', _validate_cpu_cores(self.cpu_cores))
        object.__setattr__(self, 'memory_mb', _validate_memory_mb(self.memory_mb))
        if self.image_id is not None:
            if not isinstance(self.image_id, str) or not IMAGE_ID_PATTERN.match(self.image_id):
                raise BoundaryError('Workspace image must be a pinned local sha256 image ID.')
        workspace_name(self.public_id)


class WindowsRuntime(abc.ABC):
    """Fixed lifecycle interface implemented by WSL2 and Hyper-V backends."""

    @abc.abstractmethod
    def status(self, public_id):
        raise NotImplementedError

    @abc.abstractmethod
    def launch(self, spec):
        raise NotImplementedError

    @abc.abstractmethod
    def pause(self, public_id):
        raise NotImplementedError

    @abc.abstractmethod
    def unpause(self, public_id):
        raise NotImplementedError

    @abc.abstractmethod
    def stop(self, public_id):
        raise NotImplementedError

    @abc.abstractmethod
    def remove(self, public_id, *, missing_ok=False):
        raise NotImplementedError


def _default_runner(argv, *, env, timeout):
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
        shell=False,
    )


def _last_detail(result):
    combined = (getattr(result, 'stderr', '') or getattr(result, 'stdout', '') or '').strip()
    lines = combined.splitlines()
    return lines[-1][:MAX_LOG_LINE] if lines else 'no error detail'


def _validate_powershell(value):
    if not isinstance(value, str) or not value.strip():
        raise BoundaryError('PowerShell executable path is invalid.')
    if any(ch in value for ch in ('\x00', '\n', '\r', '"')) or value.startswith('-'):
        raise BoundaryError('PowerShell executable path is invalid.')
    if not POWERSHELL_PATTERN.match(value):
        raise BoundaryError('PowerShell executable path is invalid.')
    return value


# --------------------------------------------------------------------- WSL2


def _wsl_argv(wsl_exe, distro, podman_args):
    return [wsl_exe, '-d', distro, '--', *podman_args]


def build_wsl_podman_run_args(spec, *, podman_path=DEFAULT_WSL_PODMAN_PATH):
    if not isinstance(spec, WorkspaceSpec):
        raise BoundaryError('A validated workspace specification is required.')
    if spec.image_id is None:
        raise BoundaryError('WSL2 workspace launch requires a pinned local image ID.')
    name = container_name(spec.public_id)
    try:
        project = wsl_mount_path(spec.project_dir)
        env_dir = wsl_mount_path(spec.env_dir)
    except ValueError as exc:
        raise BoundaryError(str(exc)) from exc
    if project == env_dir:
        raise BoundaryError('project_dir and env_dir must be different directories.')
    args = [
        podman_path, 'run', '--detach',
        '--name', name,
        '--pull=never',
        '--restart=no',
        '--label', f'guardian.workspace={spec.public_id}',
        '--label', 'guardian.managed=true',
        '--userns=keep-id',
        '--read-only',
        '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m',
        '--tmpfs', '/run:rw,nosuid,nodev,size=64m',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--security-opt=seccomp=default',
        '--pids-limit', str(PIDS_LIMIT),
        '--memory', f'{spec.memory_mb}m',
        '--memory-swap', f'{spec.memory_mb}m',
        '--cpus', str(spec.cpu_cores),
        '--network=none',
        '--volume', f'{project}:/workspace/project:rw',
        '--volume', f'{env_dir}:/workspace/env:rw',
        '--workdir', '/workspace/project',
        '--stop-timeout', '10',
        spec.image_id,
    ]
    refuse_forbidden_flags(args)
    return args


def build_wsl_run_argv(
    spec,
    *,
    wsl_distro,
    podman_path=DEFAULT_WSL_PODMAN_PATH,
    wsl_exe='wsl.exe',
):
    if not isinstance(wsl_distro, str) or not WSL_DISTRO_PATTERN.match(wsl_distro):
        raise BoundaryError('Invalid WSL distribution name.')
    podman_args = build_wsl_podman_run_args(spec, podman_path=podman_path)
    argv = _wsl_argv(wsl_exe, wsl_distro, podman_args)
    validate_hardened_wsl_run_args(argv)
    return argv


def _wsl_podman_lifecycle(distro, podman_path, wsl_exe, args):
    return _wsl_argv(wsl_exe, distro, [podman_path, *args])


class Wsl2Runtime(WindowsRuntime):
    def __init__(
        self,
        wsl_distro,
        *,
        podman_path=DEFAULT_WSL_PODMAN_PATH,
        wsl_exe='wsl.exe',
        runner=None,
        env=None,
    ):
        if not isinstance(wsl_distro, str) or not WSL_DISTRO_PATTERN.match(wsl_distro):
            raise BoundaryError('Invalid WSL distribution name.')
        if not isinstance(podman_path, str) or not podman_path.startswith('/'):
            raise RuntimeFailure('WSL Podman path must be an absolute POSIX path.')
        if any(ord(ch) < 33 or ord(ch) > 126 or ch in ',:' for ch in podman_path):
            raise RuntimeFailure('WSL Podman path contains invalid characters.')
        if not isinstance(wsl_exe, str) or not wsl_exe or any(ch in wsl_exe for ch in ('\x00', '\n', '\r', '"')):
            raise RuntimeFailure('WSL executable name is invalid.')
        self.wsl_distro = wsl_distro
        self.podman_path = podman_path
        self.wsl_exe = wsl_exe
        self._runner = runner or _default_runner
        self._env_source = env

    def _environment(self):
        source = os.environ if self._env_source is None else self._env_source
        env = sanitize_environment(source)
        env['WSL_UTF8'] = '1'
        return env

    def _run(self, argv, *, timeout=30):
        if isinstance(argv, str) or not isinstance(argv, (list, tuple)):
            raise RuntimeFailure('Runtime command must be an argument list.')
        try:
            result = self._runner(list(argv), env=self._environment(), timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeFailure('The WSL2 runtime did not respond in time.') from exc
        except OSError as exc:
            raise RuntimeFailure('Could not start wsl.exe.') from exc
        return result

    def _check(self, argv, *, timeout=30):
        return self._run(argv, timeout=timeout)

    def _invoke(self, argv, *, timeout=30):
        result = self._run(argv, timeout=timeout)
        if getattr(result, 'returncode', 1) != 0:
            raise RuntimeFailure(f'WSL2 Podman operation failed: {_last_detail(result)}')
        return (getattr(result, 'stdout', '') or '').strip()

    def _lifecycle_argv(self, args):
        return _wsl_podman_lifecycle(self.wsl_distro, self.podman_path, self.wsl_exe, args)

    def build_run_args(self, spec):
        return build_wsl_run_argv(
            spec,
            wsl_distro=self.wsl_distro,
            podman_path=self.podman_path,
            wsl_exe=self.wsl_exe,
        )

    def build_podman_run_args(self, spec):
        return build_wsl_podman_run_args(spec, podman_path=self.podman_path)

    def build_exists_args(self, public_id):
        return self._lifecycle_argv(['container', 'exists', container_name(public_id)])

    def build_inspect_args(self, public_id):
        return self._lifecycle_argv(
            ['inspect', '--format', '{{.State.Status}}', container_name(public_id)],
        )

    def build_pause_args(self, public_id):
        return self._lifecycle_argv(['pause', container_name(public_id)])

    def build_unpause_args(self, public_id):
        return self._lifecycle_argv(['unpause', container_name(public_id)])

    def build_stop_args(self, public_id):
        return self._lifecycle_argv(['stop', '--time', '10', container_name(public_id)])

    def build_remove_args(self, public_id):
        return self._lifecycle_argv(['rm', '--force', container_name(public_id)])

    def status(self, public_id):
        container_name(public_id)
        exists = self._check(self.build_exists_args(public_id))
        if getattr(exists, 'returncode', 1) != 0:
            return None
        inspected = self._check(self.build_inspect_args(public_id))
        if getattr(inspected, 'returncode', 1) != 0:
            return None
        raw = (getattr(inspected, 'stdout', '') or '').strip().lower()
        if raw == 'running':
            return 'running'
        if raw == 'paused':
            return 'paused'
        if raw in {'exited', 'stopped', 'created', 'configured', 'stopping', 'removing'} or raw:
            return 'stopped'
        return 'stopped'

    def launch(self, spec):
        if not isinstance(spec, WorkspaceSpec):
            raise BoundaryError('A validated workspace specification is required.')
        if spec.image_id is None:
            raise BoundaryError('WSL2 workspace launch requires a pinned local image ID.')
        name = container_name(spec.public_id)
        self.remove(spec.public_id, missing_ok=True)
        argv = self.build_run_args(spec)
        output = self._invoke(argv, timeout=120)
        return output.splitlines()[-1].strip() if output else name

    def pause(self, public_id):
        self._invoke(self.build_pause_args(public_id))

    def unpause(self, public_id):
        self._invoke(self.build_unpause_args(public_id))

    def stop(self, public_id):
        name = container_name(public_id)
        current = self.status(public_id)
        if current is None:
            return
        if current == 'paused':
            self._invoke(self._lifecycle_argv(['unpause', name]))
        self._invoke(self._lifecycle_argv(['stop', '--time', '10', name]))

    def remove(self, public_id, *, missing_ok=False):
        container_name(public_id)
        result = self._check(self.build_remove_args(public_id))
        if getattr(result, 'returncode', 1) == 0:
            return True
        if missing_ok:
            return False
        raise RuntimeFailure(f'WSL2 Podman could not remove the workspace container: {_last_detail(result)}')


# -------------------------------------------------------------------- Hyper-V


def _validate_vhdx_arg(value, field):
    if value is None or (isinstance(value, str) and not value.strip()):
        raise BoundaryError(f'{field} is required for this Hyper-V action.')
    normalized = normalize_absolute_path(value, field, error_cls=BoundaryError)
    text = str(normalized)
    if not text.lower().endswith('.vhdx'):
        raise BoundaryError(f'{field} must be a .vhdx virtual disk path.')
    if any(ch in text for ch in ('\x00', '\n', '\r', '"')):
        raise BoundaryError(f'{field} contains invalid characters.')
    return normalized


def build_hyperv_command(
    action,
    *,
    vm_name,
    script_path,
    powershell='powershell.exe',
    base_image_path=None,
    diff_disk_path=None,
    cpu_cores=None,
    memory_mb=None,
):
    """Build the fixed PowerShell ``-File`` argv for one Hyper-V action."""
    if action not in HYPERV_ACTIONS:
        raise BoundaryError('The control plane requested an unsupported Hyper-V action.')
    name = vm_name
    if not isinstance(name, str) or not CONTAINER_NAME_PATTERN.match(name):
        raise BoundaryError('Invalid Hyper-V VM name.')
    powershell = _validate_powershell(powershell)
    if not isinstance(script_path, (str, os.PathLike)):
        raise BoundaryError('PowerShell control script path is invalid.')
    script_text = os.fspath(script_path)
    if not script_text or any(ch in script_text for ch in ('\x00', '\n', '\r', '"')):
        raise BoundaryError('PowerShell control script path is invalid.')
    argv = [
        powershell,
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        script_text,
        '-Action',
        action,
        '-VmName',
        name,
    ]
    if action in {'Launch', 'Remove'}:
        base = _validate_vhdx_arg(base_image_path, 'base_image_path')
        diff = _validate_vhdx_arg(diff_disk_path, 'diff_disk_path')
        if path_identity(base) == path_identity(diff):
            raise BoundaryError('Refusing to use the base workspace image as the differencing disk.')
        argv.extend(['-BaseImagePath', str(base), '-DiffDiskPath', str(diff)])
        if action == 'Launch':
            argv.extend([
                '-CpuCores', str(_validate_cpu_cores(cpu_cores)),
                '-MemoryMb', str(_validate_memory_mb(memory_mb)),
            ])
    return argv


class HyperVRuntime(WindowsRuntime):
    def __init__(
        self,
        base_image_path,
        workspaces_root,
        *,
        hyperv_switch='',
        powershell='powershell.exe',
        script_path=None,
        runner=None,
        env=None,
        gpu=False,
        usb=False,
        privileged=False,
        host_mounts=(),
    ):
        refuse_forbidden_runtime_options(
            privileged=privileged,
            host_mounts=host_mounts,
            network_switch=hyperv_switch,
            gpu=gpu,
            usb=usb,
        )
        validate_no_network_switch(hyperv_switch)
        self.base_image_path = _validate_vhdx_arg(base_image_path, 'vm_image_path')
        root = normalize_absolute_path(workspaces_root, 'workspaces_root', error_cls=BoundaryError)
        self.workspaces_root = root
        self.powershell = _validate_powershell(powershell)
        if script_path is None:
            script_path = Path(__file__).resolve().parent / 'scripts' / 'hyperv_control.ps1'
        self.script_path = Path(script_path).resolve()
        if not self.script_path.is_file():
            raise RuntimeFailure('Hyper-V control script is missing from the supervisor package.')
        self._runner = runner or _default_runner
        self._env_source = env
        self._validate_local_base_image()

    def _validate_local_base_image(self):
        local = local_path_or_none(self.base_image_path)
        if local is None:
            return
        if local.is_symlink():
            raise BoundaryError('The Hyper-V base image must not be a symlink.')
        if not local.is_file():
            raise RuntimeFailure('The Hyper-V base image .vhdx file does not exist.')

    def _environment(self):
        source = os.environ if self._env_source is None else self._env_source
        return sanitize_environment(source)

    def _run(self, argv, *, timeout=60):
        if isinstance(argv, str) or not isinstance(argv, (list, tuple)):
            raise RuntimeFailure('Runtime command must be an argument list.')
        try:
            result = self._runner(list(argv), env=self._environment(), timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeFailure('The Hyper-V operation did not respond in time.') from exc
        except OSError as exc:
            raise RuntimeFailure('Could not start PowerShell for the Hyper-V operation.') from exc
        return result

    def _invoke(self, argv, *, timeout=60):
        result = self._run(argv, timeout=timeout)
        if getattr(result, 'returncode', 1) != 0:
            raise RuntimeFailure(f'Hyper-V operation failed: {_last_detail(result)}')
        return (getattr(result, 'stdout', '') or '').strip()

    def _workspace_dir(self, public_id):
        workspace_name(public_id)
        return join_path(self.workspaces_root, public_id)

    def _diff_disk_path(self, public_id):
        return join_path(self._workspace_dir(public_id), 'hyperv', f'{vm_name(public_id)}.vhdx')

    def _ensure_diff_parent(self, diff_path):
        local = local_path_or_none(diff_path)
        if local is None:
            raise RuntimeFailure('Hyper-V differencing disk paths must be local host paths.')
        hyperv_dir = local.parent
        workspace_dir = hyperv_dir.parent
        if workspace_dir.is_symlink() or hyperv_dir.is_symlink():
            raise BoundaryError('Hyper-V workspace directories must not be symlinks or junctions.')
        hyperv_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if local.exists() or local.is_symlink():
            if local.is_symlink():
                raise BoundaryError('Hyper-V differencing disk path must not be a symlink.')
            if not local.is_file():
                raise BoundaryError('Hyper-V differencing disk path must be a file.')

    def _cleanup_diff_disk(self, diff_path):
        local = local_path_or_none(diff_path)
        if local is None:
            return
        if local.is_symlink():
            raise BoundaryError('Refusing to clean up a symlinked Hyper-V differencing disk.')
        if local.exists() and local.is_file():
            try:
                local.unlink()
            except OSError:
                pass
        try:
            local.parent.rmdir()
        except OSError:
            pass

    def build_status_args(self, public_id):
        return build_hyperv_command(
            'Status',
            vm_name=vm_name(public_id),
            script_path=self.script_path,
            powershell=self.powershell,
        )

    def build_launch_args(self, spec, diff_disk_path=None):
        if not isinstance(spec, WorkspaceSpec):
            raise BoundaryError('A validated workspace specification is required.')
        diff = diff_disk_path if diff_disk_path is not None else self._diff_disk_path(spec.public_id)
        return build_hyperv_command(
            'Launch',
            vm_name=vm_name(spec.public_id),
            script_path=self.script_path,
            powershell=self.powershell,
            base_image_path=self.base_image_path,
            diff_disk_path=diff,
            cpu_cores=spec.cpu_cores,
            memory_mb=spec.memory_mb,
        )

    def build_action_args(self, action, public_id, diff_disk_path=None):
        if action not in {'Pause', 'Unpause', 'Stop', 'Remove'}:
            raise BoundaryError('Unsupported Hyper-V lifecycle action.')
        diff = diff_disk_path if diff_disk_path is not None else self._diff_disk_path(public_id)
        return build_hyperv_command(
            action,
            vm_name=vm_name(public_id),
            script_path=self.script_path,
            powershell=self.powershell,
            base_image_path=self.base_image_path,
            diff_disk_path=diff,
        )

    def build_pause_args(self, public_id):
        return self.build_action_args('Pause', public_id)

    def build_unpause_args(self, public_id):
        return self.build_action_args('Unpause', public_id)

    def build_stop_args(self, public_id):
        return self.build_action_args('Stop', public_id)

    def build_remove_args(self, public_id):
        return self.build_action_args('Remove', public_id)

    def status(self, public_id):
        result = self._run(self.build_status_args(public_id))
        if getattr(result, 'returncode', 1) != 0:
            raise RuntimeFailure(f'Could not query the Hyper-V VM: {_last_detail(result)}')
        raw = (getattr(result, 'stdout', '') or '').strip().splitlines()
        value = raw[-1].strip().lower() if raw else ''
        if value in {'missing', 'not found', 'notfound'}:
            return None
        if value == 'running':
            return 'running'
        if value == 'paused':
            return 'paused'
        if value in {'stopped', 'off', 'saved'}:
            return 'stopped'
        raise RuntimeFailure('Hyper-V returned an unexpected VM state.')

    def launch(self, spec):
        if not isinstance(spec, WorkspaceSpec):
            raise BoundaryError('A validated workspace specification is required.')
        self._validate_local_base_image()
        diff = self._diff_disk_path(spec.public_id)
        self._ensure_diff_parent(diff)
        argv = self.build_launch_args(spec, diff_disk_path=diff)
        output = self._invoke(argv, timeout=120)
        return output.splitlines()[-1].strip() if output else vm_name(spec.public_id)

    def pause(self, public_id):
        self._invoke(self.build_action_args('Pause', public_id))

    def unpause(self, public_id):
        self._invoke(self.build_action_args('Unpause', public_id))

    def stop(self, public_id):
        current = self.status(public_id)
        if current is None or current == 'stopped':
            return
        self._invoke(self.build_action_args('Stop', public_id))

    def remove(self, public_id, *, missing_ok=False):
        existing = self.status(public_id)
        diff = self._diff_disk_path(public_id)
        result = self._run(self.build_remove_args(public_id))
        if getattr(result, 'returncode', 1) != 0:
            if missing_ok:
                return False
            raise RuntimeFailure(f'Hyper-V could not remove the workspace VM: {_last_detail(result)}')
        self._cleanup_diff_disk(diff)
        return existing is not None


# Friendly aliases for external callers/tests that use the pure builders.
build_wsl_run_args = build_wsl_run_argv
build_hyperv_args = build_hyperv_command

