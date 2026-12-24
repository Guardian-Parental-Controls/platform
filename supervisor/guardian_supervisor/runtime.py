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

When a ``WorkspaceSpec`` carries a HostGuard subordinate identity range,
Podman runs with explicit rootless ``--uidmap 0:@<subuid_start>:<count>`` /
``--gidmap 0:@<subgid_start>:<count>`` and ``--user 0:0`` instead of
``--userns=keep-id``.  ``@`` host IDs resolve through Podman's rootless
intermediate namespace to the allocated host IDs.  The container init process
then has host UID/GID inside the subordinate range rather than the supervisor
UID/GID.  Because unprivileged idmapped mounts are unavailable on Linux,
project/env bind-mount POSIX ACLs are synchronized with ``setfacl`` before
launch so both the supervisor and workspace UID keep access.  Containers
launched through the namespace wrapper persist their wrapper namespace state
privately so stop/pause/remove can re-enter the same user+net namespace; host
Podman cannot signal a subordinate-UID process directly in all cases.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import BoundaryError, RuntimeFailure
from .mount_acl import MountAclError, sync_mount_acls
from .security import IMAGE_ID_PATTERN

CONTAINER_NAME_PATTERN = re.compile(r'^guardian-ws-ws_[A-Za-z0-9_-]{12,32}$')
NETWORK_NAMESPACE_PATTERN = re.compile(r'^/proc/[1-9][0-9]{0,9}/ns/net$')
PIDS_LIMIT = 256
DEFAULT_NSENTER_PATH = '/usr/bin/nsenter'
DEFAULT_UNSHARE_PATH = '/usr/bin/unshare'
DEFAULT_SETFACL_PATH = '/usr/bin/setfacl'
MAX_ID = 2 ** 32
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
    subuid_start: int | None = None
    subuid_count: int | None = None
    subgid_start: int | None = None
    subgid_count: int | None = None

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
        mapping_fields = (
            ('subuid_start', self.subuid_start),
            ('subuid_count', self.subuid_count),
            ('subgid_start', self.subgid_start),
            ('subgid_count', self.subgid_count),
        )
        provided = [value is not None for _name, value in mapping_fields]
        if any(provided):
            if not all(provided):
                raise BoundaryError(
                    'Workspace identity mapping requires subordinate UID and GID start/count values.'
                )
            for name, value in mapping_fields:
                if isinstance(value, bool) or not isinstance(value, int):
                    raise BoundaryError(f'Workspace {name} must be an integer.')
            if not 1 <= self.subuid_start < MAX_ID or not 1 <= self.subgid_start < MAX_ID:
                raise BoundaryError('Workspace subordinate UID/GID starts must be at least 1.')
            if not 1 <= self.subuid_count <= MAX_ID or not 1 <= self.subgid_count <= MAX_ID:
                raise BoundaryError('Workspace subordinate UID/GID counts must be at least 1.')
            if self.subuid_start + self.subuid_count > MAX_ID:
                raise BoundaryError('Workspace subordinate UID range exceeds the 32-bit ID space.')
            if self.subgid_start + self.subgid_count > MAX_ID:
                raise BoundaryError('Workspace subordinate GID range exceeds the 32-bit ID space.')

    @property
    def identity_mapping(self):
        return self.subuid_start is not None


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
        setfacl_path=DEFAULT_SETFACL_PATH,
    ):
        self.podman_path = _absolute_path_string(podman_path, 'Podman path')
        self.nsenter_path = _absolute_path_string(nsenter_path, 'nsenter path')
        self.unshare_path = _absolute_path_string(unshare_path, 'unshare path')
        self.setfacl_path = _absolute_path_string(setfacl_path, 'setfacl path')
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

    def _environment(self, public_id=None, *, wrapper=False, identity_mapping=False):
        env = {key: value for key, value in os.environ.items() if key in _ALLOWED_ENV}
        if public_id is not None:
            run_dir, tmp_dir = self._workspace_runtime_dirs(public_id)
            env['XDG_RUNTIME_DIR'] = str(run_dir)
            if identity_mapping:
                # crun creates intermediate bind-mount mountpoints in TMPDIR
                # after entering the workspace user namespace (host subordinate
                # UID), which cannot traverse the private 0700 runtime tree.
                # Keep Podman's normal host temp directory instead.
                env['TMPDIR'] = '/tmp' if os.path.isdir('/tmp') else str(tmp_dir)
            else:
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

    def _run_podman(self, args, *, timeout, public_id=None, identity_mapping=False):
        self._require_podman()
        try:
            result = subprocess.run(
                [self.podman_path, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=self._environment(public_id, identity_mapping=identity_mapping),
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeFailure('Podman did not respond in time.') from exc
        except OSError as exc:
            raise RuntimeFailure('Could not start Podman.') from exc
        return result

    def _invoke(self, args, *, timeout=30, public_id=None, identity_mapping=False):
        result = self._run_podman(
            args, timeout=timeout, public_id=public_id,
            identity_mapping=identity_mapping,
        )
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

    def _wrapped_podman_argv(self, namespace, podman_args):
        namespace = validate_network_namespace(namespace)
        self._check_namespace_not_host(namespace)
        pid = _namespace_pid(namespace)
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

    def build_namespaced_run_argv(self, spec):
        """Return the fixed argv that runs Podman inside the workspace netns."""
        if spec.network_namespace is None:
            raise BoundaryError('A workspace network namespace is required.')
        namespace = validate_network_namespace(spec.network_namespace)
        podman_args = self._translate_run_args_for_netns(
            self.build_run_args(spec),
            namespace,
        )
        return self._wrapped_podman_argv(namespace, podman_args)

    def build_namespaced_run_env(self, public_id, *, identity_mapping=False):
        """Return the sanitized wrapper environment with private runtime dirs."""
        return self._environment(
            public_id, wrapper=True, identity_mapping=identity_mapping,
        )

    def _run_wrapped_podman(
        self, public_id, namespace, identity_mapping, podman_args, *, timeout=60,
    ):
        self._require_podman()
        self._require_wrapper_tool(self.nsenter_path, 'nsenter')
        self._require_wrapper_tool(self.unshare_path, 'unshare')
        argv = self._wrapped_podman_argv(namespace, podman_args)
        env = self.build_namespaced_run_env(
            public_id, identity_mapping=identity_mapping,
        )
        try:
            return subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=env,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeFailure('Podman did not respond in time.') from exc
        except OSError as exc:
            raise RuntimeFailure('Could not start the namespace wrapper.') from exc

    # Per-container wrapper namespace state lets later stop/pause/remove
    # operations re-enter the same workspace user+network namespace.  Rootless
    # Podman on the host cannot signal a mapped subordinate-UID container
    # launched inside that namespace directly.

    def _wrapper_state_path(self, public_id):
        container_name(public_id)
        return Path(self.runtime_root) / public_id / 'wrapper_state.json'

    def _write_wrapper_state(self, public_id, namespace, identity_mapping):
        namespace = validate_network_namespace(namespace)
        self._check_namespace_not_host(namespace)
        self._workspace_runtime_dirs(public_id)
        path = self._wrapper_state_path(public_id)
        payload = json.dumps(
            {
                'version': 1,
                'network_namespace': namespace,
                'identity_mapping': bool(identity_mapping),
            },
            sort_keys=True,
        ) + '\n'
        tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        fd = -1
        try:
            fd = os.open(tmp, flags, 0o600)
            os.fchmod(fd, 0o600)
            os.write(fd, payload.encode('utf-8'))
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp, path)
        except OSError as exc:
            raise RuntimeFailure(
                f'Could not record workspace namespace wrapper state: {exc}'
            ) from exc
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                tmp.unlink()
            except OSError:
                pass

    def _read_wrapper_state(self, public_id):
        path = self._wrapper_state_path(public_id)
        workspace_dir = path.parent
        if not os.path.lexists(workspace_dir):
            return None
        self._ensure_private_dir(self.runtime_root)
        self._ensure_private_dir(workspace_dir)
        flags = os.O_RDONLY
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RuntimeFailure(
                f'Could not read workspace namespace wrapper state: {exc}'
            ) from exc
        try:
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise RuntimeFailure('Workspace namespace wrapper state must be a regular file.')
                if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise RuntimeFailure('Workspace namespace wrapper state is not private.')
                raw = os.read(fd, 4096)
            except OSError as exc:
                raise RuntimeFailure(
                    f'Could not inspect workspace namespace wrapper state: {exc}'
                ) from exc
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            data = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError) as exc:
            raise RuntimeFailure('Workspace namespace wrapper state is invalid JSON.') from exc
        if not isinstance(data, dict) or data.get('version') != 1:
            raise RuntimeFailure('Workspace namespace wrapper state has an unsupported format.')
        namespace = data.get('network_namespace')
        try:
            namespace = validate_network_namespace(namespace)
        except BoundaryError as exc:
            raise RuntimeFailure('Workspace namespace wrapper state has an invalid namespace.') from exc
        if not isinstance(data.get('identity_mapping'), bool):
            raise RuntimeFailure('Workspace namespace wrapper state is missing identity mapping.')
        return {
            'network_namespace': namespace,
            'identity_mapping': data['identity_mapping'],
        }

    def _clear_wrapper_state(self, public_id):
        try:
            self._wrapper_state_path(public_id).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass

    def _run_container_command(self, args, *, timeout=30, public_id):
        state = self._read_wrapper_state(public_id)
        if state is not None:
            namespace = state['network_namespace']
            pid = _namespace_pid(namespace)
            if os.path.exists(f'/proc/{pid}/ns/net'):
                return self._run_wrapped_podman(
                    public_id,
                    namespace,
                    state['identity_mapping'],
                    args,
                    timeout=timeout,
                )
            # A stopped container can still be removed by host Podman after
            # its namespace holder exits; fall through to direct Podman.
        return self._run_podman(args, timeout=timeout, public_id=public_id)

    def _invoke_container(self, args, *, timeout=30, public_id):
        result = self._run_container_command(args, timeout=timeout, public_id=public_id)
        if result.returncode != 0:
            message = (result.stderr or result.stdout or '').strip().splitlines()
            detail = message[-1][:300] if message else 'no error detail'
            raise RuntimeFailure(f'Podman operation failed: {detail}')
        return result.stdout.strip()

    # ------------------------------------------------------------------ api

    def _identity_userns_args(self, spec):
        if not spec.identity_mapping:
            return ['--userns=keep-id']
        supervisor_uid = os.geteuid()
        supervisor_gid = os.getegid()
        if spec.subuid_start <= supervisor_uid < spec.subuid_start + spec.subuid_count:
            raise BoundaryError('Workspace subordinate UID range overlaps the supervisor UID.')
        if spec.subgid_start <= supervisor_gid < spec.subgid_start + spec.subgid_count:
            raise BoundaryError('Workspace subordinate GID range overlaps the supervisor GID.')
        # Rootless Podman inserts an intermediate user namespace; ``@`` host
        # IDs resolve through it to the HostGuard-allocated subordinate range.
        # ``--user 0:0`` forces the container init process to run as container
        # UID/GID 0, i.e. the allocated host subordinate UID/GID, regardless of
        # an image USER directive.
        return [
            '--uidmap', f'0:@{spec.subuid_start}:{spec.subuid_count}',
            '--gidmap', f'0:@{spec.subgid_start}:{spec.subgid_count}',
            '--user', '0:0',
        ]

    def _sync_identity_mounts(self, spec):
        if not spec.identity_mapping:
            return None
        try:
            return sync_mount_acls(
                (spec.project_dir, spec.env_dir),
                workspace_uid=spec.subuid_start,
                supervisor_uid=os.geteuid(),
                setfacl_path=self.setfacl_path,
            )
        except MountAclError as exc:
            raise RuntimeFailure(
                f'Could not prepare identity-mapped workspace mounts: {exc}'
            ) from exc

    def build_run_args(self, spec):
        name = container_name(spec.public_id)
        if spec.network_namespace is None:
            network_arg = '--network=none'
        else:
            namespace = validate_network_namespace(spec.network_namespace)
            network_arg = f'--network=ns:{namespace}'
        seccomp_option = (
            self._default_seccomp_option()
            if spec.identity_mapping
            else '--security-opt=seccomp=default'
        )
        return [
            'run', '--detach',
            '--name', name,
            '--pull=never',
            '--restart=no',
            '--label', f'guardian.workspace={spec.public_id}',
            '--label', 'guardian.managed=true',
            *self._identity_userns_args(spec),
            '--read-only',
            '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m',
            '--tmpfs', '/run:rw,nosuid,nodev,size=64m',
            '--cap-drop=ALL',
            '--security-opt=no-new-privileges',
            seccomp_option,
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
        self._sync_identity_mounts(spec)
        try:
            if spec.network_namespace is not None:
                # Build and validate the wrapper before removing any old
                # container, and never fall back to a direct host Podman run.
                argv = self.build_namespaced_run_argv(spec)
                env = self.build_namespaced_run_env(
                    spec.public_id, identity_mapping=spec.identity_mapping,
                )
                namespace = validate_network_namespace(spec.network_namespace)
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
                try:
                    self._write_wrapper_state(
                        spec.public_id, namespace, spec.identity_mapping,
                    )
                except RuntimeFailure:
                    try:
                        self._run_wrapped_podman(
                            spec.public_id, namespace, spec.identity_mapping,
                            ['rm', '--force', name], timeout=30,
                        )
                    except Exception:  # noqa: BLE001 - preserve original error
                        pass
                    self._clear_wrapper_state(spec.public_id)
                    raise
            else:
                self.remove(spec.public_id, missing_ok=True)
                output = self._invoke(
                    self.build_run_args(spec), timeout=60, public_id=spec.public_id,
                    identity_mapping=spec.identity_mapping,
                )
        except RuntimeFailure as exc:
            if spec.network_namespace is not None:
                raise RuntimeFailure(
                    f'{exc} Rootless Podman namespace wrapper failed; '
                    'refusing to fall back to host networking.',
                ) from exc
            raise
        return output.splitlines()[-1] if output else name

    def pause(self, public_id):
        self._invoke_container(
            ['pause', container_name(public_id)], public_id=public_id,
        )

    def unpause(self, public_id):
        self._invoke_container(
            ['unpause', container_name(public_id)], public_id=public_id,
        )

    def stop(self, public_id):
        name = container_name(public_id)
        status = self.status(public_id)
        if status is None:
            self._clear_wrapper_state(public_id)
            return
        if status == 'paused':
            self._invoke_container(
                ['unpause', name], timeout=30, public_id=public_id,
            )
        self._invoke_container(
            ['stop', '--time', '10', name], timeout=30, public_id=public_id,
        )
        self._clear_wrapper_state(public_id)

    def remove(self, public_id, *, missing_ok=False):
        name = container_name(public_id)
        result = self._run_container_command(
            ['rm', '--force', name], timeout=30, public_id=public_id,
        )
        if result.returncode == 0:
            self._clear_wrapper_state(public_id)
            return True
        if missing_ok:
            detail = ((result.stderr or '') + '\n' + (result.stdout or '')).lower()
            if 'no such container' in detail or 'does not exist' in detail:
                self._clear_wrapper_state(public_id)
            return False
        detail = (result.stderr or '').strip().splitlines()
        raise RuntimeFailure('Podman could not remove the workspace container: ' + (detail[-1][:300] if detail else 'unknown error'))
