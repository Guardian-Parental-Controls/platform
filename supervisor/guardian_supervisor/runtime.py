"""Fixed rootless Podman runtime adapter.

Only this module constructs runtime command arguments. The control plane cannot
send commands, environment variables, mounts or image URLs; it supplies a
profile reference and numeric limits that are validated here.

When network enforcement supplies a verified workspace network namespace, this
adapter does not ask rootless Podman to join a sibling user+network namespace
directly (which fails with ``faccessat ... permission denied`` on rootless
Podman 6.2.1). Instead it starts a fixed wrapper:

    nsenter --target <pid> --user --net --preserve-credentials \
      unshare --mount --propagation private \
      podman ... --network=host ...

The wrapper enters the workspace user+network namespace first, creates a
private mount namespace inside it, and only then starts Podman. Podman is told
it is already inside a rootless user namespace (the same internal environment
Podman itself sets when re-executing for rootless mode), and keeps using the
service user's rootless image storage while runtime state is isolated under the
supervisor state directory. Failures never fall back to host networking.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import BoundaryError, RuntimeFailure
from .security import IMAGE_ID_PATTERN

CONTAINER_NAME_PATTERN = re.compile(r'^guardian-ws-ws_[A-Za-z0-9_-]{12,32}$')
NETWORK_NAMESPACE_PATTERN = re.compile(r'^/proc/[1-9][0-9]{0,9}/ns/net$')
PIDS_LIMIT = 256
DEFAULT_NSENTER_PATH = '/usr/bin/nsenter'
DEFAULT_UNSHARE_PATH = '/usr/bin/unshare'
DEFAULT_SECCOMP_PROFILES = (
    '/usr/share/containers/seccomp.json',
    '/etc/containers/seccomp.json',
)

# Variables Podman needs in a normal rootless session. Supervisor secrets and
# unrelated parent environment are deliberately not forwarded.
_ALLOWED_ENV = {
    'HOME', 'USER', 'LOGNAME', 'PATH', 'LANG', 'LC_ALL', 'TMPDIR',
    'XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME',
    'DBUS_SESSION_BUS_ADDRESS', 'SYSTEMD_USER_UNIT',
}


def validate_network_namespace(value):
    if not isinstance(value, str) or not NETWORK_NAMESPACE_PATTERN.match(value):
        raise BoundaryError('Network namespace must be a /proc/<pid>/ns/net path.')
    return value


def _absolute_path_string(value, field):
    if not isinstance(value, str) or not value.startswith('/') or any(ch in value for ch in ('\x00', '\n', '\r')):
        raise RuntimeFailure(f'{field} must be an absolute path.')
    return value


def _namespace_pid(namespace):
    return int(namespace.split('/')[2])


@dataclass(frozen=True)
class WorkspaceSpec:
    public_id: str
    image_id: str
    project_dir: str
    env_dir: str
    cpu_cores: int
    memory_mb: int
    network_namespace: str | None = None

    def __post_init__(self):
        if not IMAGE_ID_PATTERN.match(self.image_id):
            raise BoundaryError('Workspace image must be a pinned local sha256 image ID.')
        for path in (self.project_dir, self.env_dir):
            if not isinstance(path, str) or not path.startswith('/') or ':' in path or ',' in path:
                raise BoundaryError('Workspace volume paths must be absolute and must not contain separators.')
        if isinstance(self.cpu_cores, bool) or not isinstance(self.cpu_cores, int) or not 1 <= self.cpu_cores <= 4:
            raise BoundaryError('CPU limit must be between 1 and 4 cores.')
        if isinstance(self.memory_mb, bool) or not isinstance(self.memory_mb, int) or not 512 <= self.memory_mb <= 8192:
            raise BoundaryError('Memory limit must be between 512 and 8192 MB.')
        if self.network_namespace is not None:
            validate_network_namespace(self.network_namespace)


def container_name(public_id):
    if not isinstance(public_id, str) or not public_id.startswith('ws_'):
        raise BoundaryError('Invalid workspace id.')
    name = f'guardian-ws-{public_id}'
    if not CONTAINER_NAME_PATTERN.match(name):
        raise BoundaryError('Workspace id cannot be used as a container name.')
    return name


class PodmanRuntime:
    def __init__(
        self,
        podman_path='/usr/bin/podman',
        *,
        runtime_root=None,
        nsenter_path=DEFAULT_NSENTER_PATH,
        unshare_path=DEFAULT_UNSHARE_PATH,
        seccomp_profiles=DEFAULT_SECCOMP_PROFILES,
    ):
        self.podman_path = _absolute_path_string(podman_path, 'Podman path')
        self.nsenter_path = _absolute_path_string(nsenter_path, 'nsenter path')
        self.unshare_path = _absolute_path_string(unshare_path, 'unshare path')
        if runtime_root is None:
            state_home = os.environ.get('XDG_STATE_HOME')
            if state_home and state_home.startswith('/'):
                base = Path(state_home)
            else:
                try:
                    base = Path.home() / '.local' / 'state'
                except RuntimeError as exc:
                    raise RuntimeFailure('Could not determine a private runtime state directory.') from exc
            runtime_root = base / 'guardian-workspace-supervisor' / 'podman_runtime'
        if not isinstance(runtime_root, (str, os.PathLike)):
            raise RuntimeFailure('Podman runtime state directory must be an absolute path.')
        runtime_root = Path(runtime_root)
        if not runtime_root.is_absolute() or '\x00' in str(runtime_root) or '\n' in str(runtime_root):
            raise RuntimeFailure('Podman runtime state directory must be an absolute path.')
        self.runtime_root = runtime_root
        self.seccomp_profiles = tuple(_absolute_path_string(item, 'seccomp profile path') for item in seccomp_profiles)

    # ------------------------------------------------------------- privates

    def _ensure_private_dir(self, path):
        path = Path(path)
        try:
            info = path.lstat()
        except FileNotFoundError:
            try:
                path.mkdir(mode=0o700, parents=True, exist_ok=False)
            except FileExistsError:
                pass
            except OSError as exc:
                raise RuntimeFailure(f'Could not create private runtime directory {path.name}: {exc}') from exc
            try:
                info = path.lstat()
            except OSError as exc:
                raise RuntimeFailure(f'Could not inspect private runtime directory {path.name}: {exc}') from exc
        except OSError as exc:
            raise RuntimeFailure(f'Could not inspect private runtime directory {path.name}: {exc}') from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RuntimeFailure(f'Private runtime path must be a real directory: {path.name}')
        if info.st_uid != os.geteuid():
            raise RuntimeFailure(f'Private runtime directory must be owned by the current user: {path.name}')
        if info.st_mode & 0o077:
            raise RuntimeFailure(f'Private runtime directory must not be group/other accessible: {path.name}')
        return path

    def _workspace_runtime_dirs(self, public_id):
        container_name(public_id)  # validates the id before using it in a path
        root = self._ensure_private_dir(self.runtime_root)
        workspace = self._ensure_private_dir(root / public_id)
        run_dir = self._ensure_private_dir(workspace / 'run')
        tmp_dir = self._ensure_private_dir(workspace / 'tmp')
        return run_dir, tmp_dir

    def _require_podman(self):
        if not os.path.isfile(self.podman_path) or not os.access(self.podman_path, os.X_OK):
            raise RuntimeFailure('Podman executable is not installed or is not executable.')
        if os.geteuid() == 0:
            raise BoundaryError('The workspace runtime refuses to run as root; start the supervisor as a dedicated rootless user.')

    def _require_wrapper_tool(self, path, label):
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise RuntimeFailure(f'{label} executable is not installed or is not executable.')

    def _environment(self, public_id=None, *, wrapper=False):
        env = {key: value for key, value in os.environ.items() if key in _ALLOWED_ENV}
        if public_id is not None:
            run_dir, tmp_dir = self._workspace_runtime_dirs(public_id)
            env['XDG_RUNTIME_DIR'] = str(run_dir)
            env['TMPDIR'] = str(tmp_dir)
        if wrapper:
            # These are the internal variables rootless Podman sets for its
            # re-executed child. The wrapper has already created the matching
            # rootless user namespace and mapping; setting them makes Podman
            # use that namespace instead of re-executing into a sibling one.
            env['_CONTAINERS_USERNS_CONFIGURED'] = 'done'
            env['_CONTAINERS_ROOTLESS_UID'] = str(os.geteuid())
            env['_CONTAINERS_ROOTLESS_GID'] = str(os.getegid())
        return env

    def _run_podman(self, args, *, timeout, public_id=None):
        self._require_podman()
        try:
            result = subprocess.run(
                [self.podman_path, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=self._environment(public_id),
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeFailure('Podman did not respond in time.') from exc
        except OSError as exc:
            raise RuntimeFailure('Could not start Podman.') from exc
        return result

    def _invoke(self, args, *, timeout=30, public_id=None):
        result = self._run_podman(args, timeout=timeout, public_id=public_id)
        if result.returncode != 0:
            message = (result.stderr or result.stdout or '').strip().splitlines()
            detail = message[-1][:300] if message else 'no error detail'
            raise RuntimeFailure(f'Podman operation failed: {detail}')
        return result.stdout.strip()

    def _check(self, args, *, timeout=30, public_id=None):
        self._require_podman()
        try:
            return self._run_podman(args, timeout=timeout, public_id=public_id)
        except RuntimeFailure as exc:
            if str(exc) in {'Podman did not respond in time.', 'Could not start Podman.'}:
                raise RuntimeFailure('Could not query the workspace runtime.') from exc
            raise

    # --------------------------------------------------------- namespaced run

    @staticmethod
    def _check_namespace_not_host(namespace):
        pid = _namespace_pid(namespace)
        try:
            host_netns = os.readlink('/proc/self/ns/net')
            target_netns = os.readlink(namespace)
        except OSError:
            return
        if target_netns == host_netns:
            raise BoundaryError('Refusing to run a container in the supervisor host network namespace.')
        try:
            host_userns = os.readlink('/proc/self/ns/user')
            target_userns = os.readlink(f'/proc/{pid}/ns/user')
        except OSError:
            return
        if target_userns == host_userns:
            raise BoundaryError('Refusing to run a container in the supervisor user namespace.')

    def _default_seccomp_option(self):
        # Podman 6.2.1 on the tested host treats ``seccomp=default`` as a file
        # name. Point at the same default profile explicitly when it is present;
        # otherwise keep the original keyword so older Podman can resolve it.
        for candidate in self.seccomp_profiles:
            try:
                if os.path.isfile(candidate) and os.access(candidate, os.R_OK):
                    return f'--security-opt=seccomp={candidate}'
            except OSError:
                continue
        return '--security-opt=seccomp=default'

    def _translate_run_args_for_netns(self, args, namespace):
        translated = []
        network_seen = False
        for arg in args:
            if arg == f'--network=ns:{namespace}':
                if network_seen:
                    raise BoundaryError('Workspace container has duplicate network arguments.')
                translated.append('--network=host')
                network_seen = True
            elif arg.startswith('--network='):
                raise BoundaryError('Unexpected network argument for a namespaced workspace container.')
            elif arg == '--security-opt=seccomp=default':
                translated.append(self._default_seccomp_option())
            else:
                translated.append(arg)
        if not network_seen:
            raise BoundaryError('Namespaced workspace container is missing its network namespace argument.')
        return translated

    def build_namespaced_run_argv(self, spec):
        """Return the fixed argv that runs Podman inside the workspace netns."""
        if spec.network_namespace is None:
            raise BoundaryError('A workspace network namespace is required.')
        namespace = validate_network_namespace(spec.network_namespace)
        self._check_namespace_not_host(namespace)
        pid = _namespace_pid(namespace)
        podman_args = self._translate_run_args_for_netns(
            self.build_run_args(spec),
            namespace,
        )
        return [
            self.nsenter_path,
            '--target', str(pid),
            '--user',
            '--net',
            '--preserve-credentials',
            self.unshare_path,
            '--mount',
            '--propagation', 'private',
            self.podman_path,
            *podman_args,
        ]

    def build_namespaced_run_env(self, public_id):
        """Return the sanitized wrapper environment with private runtime dirs."""
        return self._environment(public_id, wrapper=True)

    # ------------------------------------------------------------------ api

    def build_run_args(self, spec):
        name = container_name(spec.public_id)
        if spec.network_namespace is None:
            network_arg = '--network=none'
        else:
            namespace = validate_network_namespace(spec.network_namespace)
            network_arg = f'--network=ns:{namespace}'
        return [
            'run', '--detach',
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
            '--cpus', f'{spec.cpu_cores}',
            network_arg,
            '--volume', f'{spec.project_dir}:/workspace/project:rw,Z',
            '--volume', f'{spec.env_dir}:/workspace/env:rw,Z',
            '--workdir', '/workspace/project',
            '--stop-timeout', '10',
            spec.image_id,
        ]

    def pid(self, public_id):
        """Return the container init PID on the host, or None when not running."""
        name = container_name(public_id)
        result = self._check(['inspect', '--format', '{{.State.Pid}}', name], public_id=public_id)
        if result.returncode != 0:
            return None
        raw = (result.stdout or '').strip()
        if not raw.isdigit():
            return None
        pid = int(raw)
        return pid if pid > 1 else None

    def status(self, public_id):
        name = container_name(public_id)
        exists = self._check(['container', 'exists', name], public_id=public_id)
        if exists.returncode != 0:
            return None
        inspected = self._check(['inspect', '--format', '{{.State.Status}}', name], public_id=public_id)
        if inspected.returncode != 0:
            return None
        raw = (inspected.stdout or '').strip().lower()
        if raw == 'running':
            return 'running'
        if raw == 'paused':
            return 'paused'
        if raw in {'exited', 'stopped', 'created', 'configured', 'stopping', 'removing'}:
            return 'stopped'
        return 'stopped'

    def launch(self, spec):
        name = container_name(spec.public_id)
        try:
            if spec.network_namespace is not None:
                # Build and validate the wrapper before removing any old
                # container, and never fall back to a direct host Podman run.
                argv = self.build_namespaced_run_argv(spec)
                env = self.build_namespaced_run_env(spec.public_id)
                self.remove(spec.public_id, missing_ok=True)
                self._require_podman()
                self._require_wrapper_tool(self.nsenter_path, 'nsenter')
                self._require_wrapper_tool(self.unshare_path, 'unshare')
                try:
                    result = subprocess.run(
                        argv,
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                        env=env,
                        shell=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeFailure('Podman did not respond in time.') from exc
                except OSError as exc:
                    raise RuntimeFailure('Could not start the namespace wrapper.') from exc
                if result.returncode != 0:
                    message = (result.stderr or result.stdout or '').strip().splitlines()
                    detail = message[-1][:300] if message else 'no error detail'
                    raise RuntimeFailure(f'Podman operation failed: {detail}')
                output = result.stdout.strip()
            else:
                self.remove(spec.public_id, missing_ok=True)
                output = self._invoke(self.build_run_args(spec), timeout=60, public_id=spec.public_id)
        except RuntimeFailure as exc:
            if spec.network_namespace is not None:
                raise RuntimeFailure(
                    f'{exc} Rootless Podman namespace wrapper failed; '
                    'refusing to fall back to host networking.',
                ) from exc
            raise
        return output.splitlines()[-1] if output else name

    def pause(self, public_id):
        self._invoke(['pause', container_name(public_id)], public_id=public_id)

    def unpause(self, public_id):
        self._invoke(['unpause', container_name(public_id)], public_id=public_id)

    def stop(self, public_id):
        name = container_name(public_id)
        status = self.status(public_id)
        if status is None:
            return
        if status == 'paused':
            self._invoke(['unpause', name], timeout=30, public_id=public_id)
        self._invoke(['stop', '--time', '10', name], timeout=30, public_id=public_id)

    def remove(self, public_id, *, missing_ok=False):
        name = container_name(public_id)
        result = self._check(['rm', '--force', name], public_id=public_id)
        if result.returncode == 0:
            return True
        if missing_ok:
            return False
        detail = (result.stderr or '').strip().splitlines()
        raise RuntimeFailure('Podman could not remove the workspace container: ' + (detail[-1][:300] if detail else 'unknown error'))
