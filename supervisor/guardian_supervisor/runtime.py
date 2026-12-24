"""Fixed rootless Podman runtime adapter.

Only this module constructs runtime command arguments. The control plane cannot
send commands, environment variables, mounts or image URLs; it supplies a
profile reference and numeric limits that are validated here.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass

from .errors import BoundaryError, RuntimeFailure
from .security import IMAGE_ID_PATTERN

CONTAINER_NAME_PATTERN = re.compile(r'^guardian-ws-ws_[A-Za-z0-9_-]{12,32}$')
NETWORK_NAMESPACE_PATTERN = re.compile(r'^/proc/[1-9][0-9]{0,9}/ns/net$')
PIDS_LIMIT = 256


def validate_network_namespace(value):
    if not isinstance(value, str) or not NETWORK_NAMESPACE_PATTERN.match(value):
        raise BoundaryError('Network namespace must be a /proc/<pid>/ns/net path.')
    return value

# Variables Podman needs in a normal rootless session. Supervisor secrets and
# unrelated parent environment are deliberately not forwarded.
_ALLOWED_ENV = {
    'HOME', 'USER', 'LOGNAME', 'PATH', 'LANG', 'LC_ALL', 'TMPDIR',
    'XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME',
    'DBUS_SESSION_BUS_ADDRESS', 'SYSTEMD_USER_UNIT',
}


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
    def __init__(self, podman_path='/usr/bin/podman'):
        if not isinstance(podman_path, str) or not podman_path.startswith('/'):
            raise RuntimeFailure('Podman path must be absolute.')
        self.podman_path = podman_path

    def _environment(self):
        return {key: value for key, value in os.environ.items() if key in _ALLOWED_ENV}

    def _invoke(self, args, *, timeout=30):
        if not os.path.isfile(self.podman_path) or not os.access(self.podman_path, os.X_OK):
            raise RuntimeFailure('Podman executable is not installed or is not executable.')
        if os.geteuid() == 0:
            raise BoundaryError('The workspace runtime refuses to run as root; start the supervisor as a dedicated rootless user.')
        try:
            result = subprocess.run(
                [self.podman_path, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=self._environment(),
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeFailure('Podman did not respond in time.') from exc
        except OSError as exc:
            raise RuntimeFailure('Could not start Podman.') from exc
        if result.returncode != 0:
            message = (result.stderr or result.stdout or '').strip().splitlines()
            detail = message[-1][:300] if message else 'no error detail'
            raise RuntimeFailure(f'Podman operation failed: {detail}')
        return result.stdout.strip()

    def _check(self, args, *, timeout=30):
        if not os.path.isfile(self.podman_path) or not os.access(self.podman_path, os.X_OK):
            raise RuntimeFailure('Podman executable is not installed or is not executable.')
        if os.geteuid() == 0:
            raise BoundaryError('The workspace runtime refuses to run as root; start the supervisor as a dedicated rootless user.')
        try:
            result = subprocess.run(
                [self.podman_path, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=self._environment(),
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise RuntimeFailure('Could not query the workspace runtime.') from exc
        return result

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

    def status(self, public_id):
        name = container_name(public_id)
        exists = self._check(['container', 'exists', name])
        if exists.returncode != 0:
            return None
        inspected = self._check(['inspect', '--format', '{{.State.Status}}', name])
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
        self.remove(spec.public_id, missing_ok=True)
        try:
            output = self._invoke(self.build_run_args(spec), timeout=60)
        except RuntimeFailure as exc:
            detail = str(exc).lower()
            if spec.network_namespace and (
                'namespace' in detail or 'permission denied' in detail or 'faccessat' in detail
            ):
                raise RuntimeFailure(
                    f'{exc} Rootless Podman could not join the workspace network namespace; '
                    'refusing to fall back to host networking.',
                ) from exc
            raise
        return output.splitlines()[-1] if output else name

    def pause(self, public_id):
        self._invoke(['pause', container_name(public_id)])

    def unpause(self, public_id):
        self._invoke(['unpause', container_name(public_id)])

    def stop(self, public_id):
        name = container_name(public_id)
        status = self.status(public_id)
        if status is None:
            return
        if status == 'paused':
            self._invoke(['unpause', name], timeout=30)
        self._invoke(['stop', '--time', '10', name], timeout=30)

    def remove(self, public_id, *, missing_ok=False):
        name = container_name(public_id)
        result = self._check(['rm', '--force', name])
        if result.returncode == 0:
            return True
        if missing_ok:
            return False
        detail = (result.stderr or '').strip().splitlines()
        raise RuntimeFailure('Podman could not remove the workspace container: ' + (detail[-1][:300] if detail else 'unknown error'))
