"""Windows supervisor configuration loading and validation."""

from __future__ import annotations

import os
import re
import socket
import stat
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from urllib.parse import urlsplit

from .errors import ConfigError
from .pathutil import (
    join_path,
    local_path_or_none,
    normalize_absolute_path,
    paths_overlap,
    path_style,
)
from .security import PUBLIC_ID_PATTERN

TOKEN_PREFIX = 'gws_sup_'
SUPERVISOR_ID_PATTERN = re.compile(r'^[A-Za-z0-9._-]{1,80}$')
WSL_DISTRO_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
BACKENDS = ('hyperv', 'wsl2')
DEFAULT_POLL_INTERVAL = 2.0
DEFAULT_WSL_PODMAN_PATH = '/usr/bin/podman'

_PREFIX = 'GUARDIAN_WINDOWS_SUPERVISOR_'
_ALIAS = 'GUARDIAN_SUPERVISOR_'


def _env(env, *names):
    for name in names:
        value = env.get(name)
        if value not in (None, ''):
            return value
    return None


def _validate_server_url(value):
    if not isinstance(value, str) or not value.strip():
        raise ConfigError('A Guardian server URL is required.')
    value = value.strip().rstrip('/')
    parsed = urlsplit(value)
    if parsed.scheme not in {'https', 'http'} or not parsed.netloc or parsed.username or parsed.password:
        raise ConfigError('Server URL must be an https URL without embedded credentials.')
    if parsed.query or parsed.fragment:
        raise ConfigError('Server URL must not contain a query or fragment.')
    hostname = (parsed.hostname or '').lower()
    if parsed.scheme == 'http' and hostname not in {'127.0.0.1', 'localhost', '::1'}:
        raise ConfigError('Plain http is allowed only for loopback development servers; use https.')
    return value


def _validate_token(value):
    if not isinstance(value, str) or not value.strip():
        raise ConfigError('A workspace supervisor token is required.')
    token = value.strip()
    if not token.startswith(TOKEN_PREFIX) or len(token) < len(TOKEN_PREFIX) + 16 or len(token) > 256:
        raise ConfigError('The workspace supervisor token has an unexpected format.')
    return token


def _check_existing_directory(path, field, *, private):
    local = local_path_or_none(path)
    if local is None:
        return
    if local.is_symlink():
        raise ConfigError(f'{field} must not be a symlink.')
    if not local.exists():
        return
    if not local.is_dir():
        raise ConfigError(f'{field} must be a directory.')
    if os.name == 'nt':
        return
    mode = stat.S_IMODE(local.stat().st_mode)
    if private:
        if mode & 0o077:
            raise ConfigError(f'{field} must be private (mode 0700).')
    else:
        if mode & 0o022:
            raise ConfigError(f'{field} must not be writable by group or others.')


def _check_regular_file_if_present(path, field):
    local = local_path_or_none(path)
    if local is None:
        return
    if local.is_symlink():
        raise ConfigError(f'{field} must be a regular file, not a symlink.')
    if local.exists() and not local.is_file():
        raise ConfigError(f'{field} must be a regular file.')


def read_token_file(path):
    token_path = normalize_absolute_path(path, 'token_file')
    local = local_path_or_none(token_path)
    if local is None:
        raise ConfigError('The supervisor token file must be readable on this host.')
    try:
        info = local.lstat()
    except OSError as exc:
        raise ConfigError('Could not read the supervisor token file.') from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ConfigError('The supervisor token file must be a regular file, not a symlink.')
    if os.name != 'nt' and info.st_mode & 0o077:
        raise ConfigError('The supervisor token file must be private (mode 0600).')
    try:
        token = local.read_text(encoding='utf-8').strip()
    except OSError as exc:
        raise ConfigError('Could not read the supervisor token file.') from exc
    if not token or len(token) > 256:
        raise ConfigError('The supervisor token file is empty or too large.')
    return token


def _validate_wsl_podman_path(value):
    if not isinstance(value, str) or not value.startswith('/'):
        raise ConfigError('wsl_podman_path must be an absolute POSIX path inside the WSL distribution.')
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value) or ',' in value or ':' in value:
        raise ConfigError('wsl_podman_path contains invalid characters.')
    if '..' in value.split('/'):
        raise ConfigError('wsl_podman_path must not contain relative path segments.')
    return value


@dataclass(frozen=True)
class WindowsSupervisorConfig:
    server_url: str
    workspace_public_id: str
    token: str
    state_dir: Path | PureWindowsPath
    workspaces_root: Path | PureWindowsPath
    backend: str = 'wsl2'
    wsl_distro: str = ''
    hyperv_switch: str = ''
    vm_image_path: Path | PureWindowsPath | None = None
    poll_interval: float = DEFAULT_POLL_INTERVAL
    supervisor_id: str = ''
    log_level: str = 'INFO'
    images_file: Path | PureWindowsPath | None = None
    image_trusted_keys_file: Path | PureWindowsPath | None = None
    control_trusted_keys_file: Path | PureWindowsPath | None = None
    wsl_podman_path: str = DEFAULT_WSL_PODMAN_PATH

    def __post_init__(self):
        if not isinstance(self.workspace_public_id, str) or not PUBLIC_ID_PATTERN.match(self.workspace_public_id):
            raise ConfigError('Workspace public id must look like ws_<id>.')
        object.__setattr__(self, 'server_url', _validate_server_url(self.server_url))
        object.__setattr__(self, 'token', _validate_token(self.token))

        if not isinstance(self.backend, str) or self.backend not in BACKENDS:
            raise ConfigError('backend must be one of: hyperv, wsl2.')

        if not isinstance(self.hyperv_switch, str) or self.hyperv_switch.strip():
            raise ConfigError(
                'hyperv_switch must be empty; the fixed Windows boundary never connects a Hyper-V network switch.',
            )
        object.__setattr__(self, 'hyperv_switch', '')

        state_dir = normalize_absolute_path(self.state_dir, 'state_dir')
        workspaces_root = normalize_absolute_path(self.workspaces_root, 'workspaces_root')
        if path_style(state_dir) != path_style(workspaces_root):
            raise ConfigError('state_dir and workspaces_root must both be local paths of the same platform style.')
        try:
            overlap = paths_overlap(state_dir, workspaces_root)
        except ValueError as exc:
            raise ConfigError('state_dir and workspaces_root must use the same path style.') from exc
        if overlap:
            raise ConfigError('state_dir and workspaces_root must not contain one another.')
        _check_existing_directory(state_dir, 'state_dir', private=True)
        _check_existing_directory(workspaces_root, 'workspaces_root', private=False)
        object.__setattr__(self, 'state_dir', state_dir)
        object.__setattr__(self, 'workspaces_root', workspaces_root)

        wsl_distro = '' if self.wsl_distro is None else self.wsl_distro
        if not isinstance(wsl_distro, str):
            raise ConfigError('wsl_distro must be text.')
        if self.backend == 'wsl2':
            wsl_distro = wsl_distro.strip()
            if not WSL_DISTRO_PATTERN.match(wsl_distro):
                raise ConfigError('wsl_distro is required for the wsl2 backend and must be a valid distribution name.')
        elif wsl_distro.strip():
            raise ConfigError('wsl_distro is only valid with the wsl2 backend.')
        else:
            wsl_distro = ''
        object.__setattr__(self, 'wsl_distro', wsl_distro)
        object.__setattr__(self, 'wsl_podman_path', _validate_wsl_podman_path(self.wsl_podman_path))

        vm_image_raw = self.vm_image_path
        if self.backend == 'hyperv':
            if vm_image_raw is None or (isinstance(vm_image_raw, str) and not vm_image_raw.strip()):
                raise ConfigError('vm_image_path is required for the hyperv backend.')
            vm_image = normalize_absolute_path(vm_image_raw, 'vm_image_path')
            if not str(vm_image).lower().endswith('.vhdx'):
                raise ConfigError('vm_image_path must be a .vhdx virtual disk image.')
            local_image = local_path_or_none(vm_image)
            if local_image is not None:
                try:
                    info = local_image.lstat()
                except OSError as exc:
                    raise ConfigError('vm_image_path must be an existing .vhdx regular file.') from exc
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    raise ConfigError('vm_image_path must be an existing .vhdx regular file, not a symlink.')
            object.__setattr__(self, 'vm_image_path', vm_image)
        else:
            if vm_image_raw not in (None, '') and not (
                isinstance(vm_image_raw, str) and not vm_image_raw.strip()
            ):
                raise ConfigError('vm_image_path is only valid with the hyperv backend.')
            object.__setattr__(self, 'vm_image_path', None)

        images_file_raw = self.images_file
        if images_file_raw is None or (isinstance(images_file_raw, str) and not images_file_raw.strip()):
            images_file_raw = join_path(state_dir, 'images.json')
        images_file = normalize_absolute_path(images_file_raw, 'images_file')
        _check_regular_file_if_present(images_file, 'images_file')
        object.__setattr__(self, 'images_file', images_file)

        trusted_images_raw = self.image_trusted_keys_file
        if trusted_images_raw is None or (
            isinstance(trusted_images_raw, str) and not trusted_images_raw.strip()
        ):
            trusted_images_raw = join_path(state_dir, 'image_trusted_keys.json')
        trusted_images = normalize_absolute_path(trusted_images_raw, 'image_trusted_keys_file')
        _check_regular_file_if_present(trusted_images, 'image_trusted_keys_file')
        object.__setattr__(self, 'image_trusted_keys_file', trusted_images)

        control_keys_raw = self.control_trusted_keys_file
        if control_keys_raw is None or (isinstance(control_keys_raw, str) and not control_keys_raw.strip()):
            control_keys = None
        else:
            control_keys = normalize_absolute_path(control_keys_raw, 'control_trusted_keys_file')
            _check_regular_file_if_present(control_keys, 'control_trusted_keys_file')
        object.__setattr__(self, 'control_trusted_keys_file', control_keys)

        try:
            interval = float(self.poll_interval)
        except (TypeError, ValueError) as exc:
            raise ConfigError('poll_interval must be a number of seconds.') from exc
        if interval < 0.2 or interval > 3600:
            raise ConfigError('poll_interval must be between 0.2 and 3600 seconds.')
        object.__setattr__(self, 'poll_interval', interval)

        supervisor_id = (self.supervisor_id or socket.gethostname() or 'guardian-supervisor').strip()
        if not SUPERVISOR_ID_PATTERN.match(supervisor_id):
            raise ConfigError('supervisor_id may contain letters, numbers, dots, underscores and hyphens only.')
        object.__setattr__(self, 'supervisor_id', supervisor_id)

        level = (self.log_level or 'INFO').upper()
        if level not in {'DEBUG', 'INFO', 'WARNING', 'ERROR'}:
            raise ConfigError('log_level must be DEBUG, INFO, WARNING or ERROR.')
        object.__setattr__(self, 'log_level', level)

    @classmethod
    def from_values(
        cls,
        *,
        server_url=None,
        workspace_public_id=None,
        workspace=None,
        token=None,
        token_file=None,
        state_dir=None,
        workspaces_root=None,
        backend=None,
        wsl_distro=None,
        hyperv_switch=None,
        vm_image_path=None,
        images_file=None,
        image_trusted_keys_file=None,
        control_trusted_keys_file=None,
        wsl_podman_path=None,
        poll_interval=None,
        supervisor_id=None,
        log_level=None,
        env=None,
    ):
        env = os.environ if env is None else env

        server_url = server_url or _env(env, _PREFIX + 'SERVER_URL', _ALIAS + 'SERVER_URL')
        workspace_public_id = (
            workspace_public_id
            or workspace
            or _env(
                env,
                _PREFIX + 'WORKSPACE',
                _PREFIX + 'WORKSPACE_ID',
                _ALIAS + 'WORKSPACE_ID',
                'GUARDIAN_WORKSPACE_ID',
            )
        )

        token_file = token_file or _env(
            env,
            _PREFIX + 'TOKEN_FILE',
            _ALIAS + 'TOKEN_FILE',
            'GUARDIAN_WORKSPACE_TOKEN_FILE',
        )
        if token is None:
            if token_file:
                token = read_token_file(token_file)
            else:
                token = _env(
                    env,
                    _PREFIX + 'TOKEN',
                    _ALIAS + 'TOKEN',
                    'GUARDIAN_WORKSPACE_TOKEN',
                )

        state_dir = state_dir or _env(env, _PREFIX + 'STATE_DIR', _ALIAS + 'STATE_DIR')
        if state_dir is None:
            state_dir = '~/.local/state/guardian-windows-supervisor'
        workspaces_root = workspaces_root or _env(env, _PREFIX + 'WORKSPACES_ROOT', _ALIAS + 'WORKSPACES_ROOT')
        if workspaces_root is None:
            workspaces_root = '~/.local/share/guardian-workspaces'

        backend = backend or _env(env, _PREFIX + 'BACKEND', _ALIAS + 'BACKEND') or 'wsl2'
        wsl_distro = wsl_distro if wsl_distro is not None else _env(
            env, _PREFIX + 'WSL_DISTRO', _ALIAS + 'WSL_DISTRO',
        )
        hyperv_switch = (
            hyperv_switch
            if hyperv_switch is not None
            else _env(env, _PREFIX + 'HYPERV_SWITCH', _ALIAS + 'HYPERV_SWITCH') or ''
        )
        vm_image_path = vm_image_path or _env(
            env,
            _PREFIX + 'VM_IMAGE',
            _PREFIX + 'VM_IMAGE_PATH',
            _ALIAS + 'VM_IMAGE',
            _ALIAS + 'VM_IMAGE_PATH',
        )
        images_file = images_file or _env(env, _PREFIX + 'IMAGES_FILE', _ALIAS + 'IMAGES_FILE')
        if images_file is None:
            images_file = join_path(state_dir, 'images.json')
        image_trusted_keys_file = image_trusted_keys_file or _env(
            env, _PREFIX + 'IMAGE_TRUSTED_KEYS', _ALIAS + 'IMAGE_TRUSTED_KEYS',
        )
        if image_trusted_keys_file is None:
            image_trusted_keys_file = join_path(state_dir, 'image_trusted_keys.json')
        control_trusted_keys_file = control_trusted_keys_file or _env(
            env,
            _PREFIX + 'CONTROL_TRUSTED_KEYS',
            _ALIAS + 'CONTROL_TRUSTED_KEYS',
        )
        wsl_podman_path = wsl_podman_path or _env(
            env, _PREFIX + 'WSL_PODMAN', _ALIAS + 'WSL_PODMAN',
        ) or DEFAULT_WSL_PODMAN_PATH
        poll_interval = (
            poll_interval
            if poll_interval is not None
            else _env(env, _PREFIX + 'POLL_INTERVAL', _ALIAS + 'POLL_INTERVAL') or DEFAULT_POLL_INTERVAL
        )
        supervisor_id = supervisor_id if supervisor_id is not None else _env(
            env, _PREFIX + 'SUPERVISOR_ID', _ALIAS + 'SUPERVISOR_ID',
        ) or ''
        log_level = log_level if log_level is not None else _env(
            env, _PREFIX + 'LOG_LEVEL', _ALIAS + 'LOG_LEVEL',
        ) or 'INFO'

        return cls(
            server_url=server_url or '',
            workspace_public_id=workspace_public_id or '',
            token=token or '',
            state_dir=state_dir,
            workspaces_root=workspaces_root,
            backend=backend,
            wsl_distro=wsl_distro or '',
            hyperv_switch=hyperv_switch,
            vm_image_path=vm_image_path or None,
            images_file=images_file,
            image_trusted_keys_file=image_trusted_keys_file,
            control_trusted_keys_file=control_trusted_keys_file or None,
            wsl_podman_path=wsl_podman_path,
            poll_interval=poll_interval,
            supervisor_id=supervisor_id,
            log_level=log_level,
        )
