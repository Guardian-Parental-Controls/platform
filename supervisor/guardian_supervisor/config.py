"""Supervisor configuration loading and validation."""

from __future__ import annotations

import os
import re
import socket
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .errors import ConfigError
from .security import PUBLIC_ID_PATTERN

TOKEN_PREFIX = 'gws_sup_'
SUPERVISOR_ID_PATTERN = re.compile(r'^[A-Za-z0-9._-]{1,80}$')
DEFAULT_POLL_INTERVAL = 2.0


def _absolute_path(value, field):
    if not isinstance(value, (str, os.PathLike)) or not str(value).strip():
        raise ConfigError(f'{field} is required.')
    path = Path(os.path.expanduser(str(value))).resolve()
    if ':' in str(path) or ',' in str(path):
        raise ConfigError(f'{field} must not contain a colon or comma.')
    return path


def _closed(a: Path, b: Path) -> bool:
    return a == b or a in b.parents or b in a.parents


def read_token_file(path):
    token_path = Path(path)
    try:
        info = token_path.lstat()
    except OSError as exc:
        raise ConfigError('Could not read the supervisor token file.') from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ConfigError('The supervisor token file must be a regular file, not a symlink.')
    if info.st_mode & 0o077:
        raise ConfigError('The supervisor token file must be private (mode 0600).')
    try:
        token = token_path.read_text(encoding='utf-8').strip()
    except OSError as exc:
        raise ConfigError('Could not read the supervisor token file.') from exc
    if not token or len(token) > 256:
        raise ConfigError('The supervisor token file is empty or too large.')
    return token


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


def _validate_gateway_admin_url(value):
    if value is None or (isinstance(value, str) and not value.strip()):
        return ''
    if not isinstance(value, str):
        raise ConfigError('Gateway admin URL must be text.')
    value = value.strip().rstrip('/')
    parsed = urlsplit(value)
    if parsed.scheme != 'http' or not parsed.netloc or parsed.username or parsed.password:
        raise ConfigError('Gateway admin URL must be a loopback http URL without credentials.')
    hostname = (parsed.hostname or '').lower()
    if hostname not in {'127.0.0.1', 'localhost', '::1'}:
        raise ConfigError('Gateway admin URL must target loopback only.')
    if parsed.path not in {'', '/'} or parsed.query or parsed.fragment:
        raise ConfigError('Gateway admin URL must not contain a path, query or fragment.')
    return value


def _validate_gateway_admin_token(value):
    if value is None:
        return ''
    if not isinstance(value, str):
        raise ConfigError('Gateway admin token must be text.')
    value = value.strip()
    if len(value) > 512 or any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise ConfigError('Gateway admin token must be printable ASCII without whitespace.')
    return value


@dataclass(frozen=True)
class SupervisorConfig:
    server_url: str
    workspace_public_id: str
    token: str
    state_dir: Path
    workspaces_root: Path
    images_file: Path
    image_trusted_keys_file: Path | None = None
    control_trusted_keys_file: Path | None = None
    podman_path: str = '/usr/bin/podman'
    poll_interval: float = DEFAULT_POLL_INTERVAL
    supervisor_id: str = ''
    log_level: str = 'INFO'
    gateway_admin_url: str = ''
    gateway_admin_token: str = ''

    def __post_init__(self):
        if not isinstance(self.workspace_public_id, str) or not PUBLIC_ID_PATTERN.match(self.workspace_public_id):
            raise ConfigError('Workspace public id must look like ws_<id>.')
        object.__setattr__(self, 'server_url', _validate_server_url(self.server_url))
        object.__setattr__(self, 'token', _validate_token(self.token))
        state_dir = _absolute_path(self.state_dir, 'state_dir')
        workspaces_root = _absolute_path(self.workspaces_root, 'workspaces_root')
        if _closed(state_dir, workspaces_root):
            raise ConfigError('state_dir and workspaces_root must not contain one another.')
        object.__setattr__(self, 'state_dir', state_dir)
        object.__setattr__(self, 'workspaces_root', workspaces_root)
        images_file = _absolute_path(self.images_file, 'images_file')
        object.__setattr__(self, 'images_file', images_file)
        trusted_keys = self.image_trusted_keys_file
        if trusted_keys is None:
            trusted_keys = state_dir / 'image_trusted_keys.json'
        else:
            trusted_keys = _absolute_path(trusted_keys, 'image_trusted_keys_file')
        object.__setattr__(self, 'image_trusted_keys_file', trusted_keys)
        if self.control_trusted_keys_file is not None:
            object.__setattr__(
                self,
                'control_trusted_keys_file',
                _absolute_path(self.control_trusted_keys_file, 'control_trusted_keys_file'),
            )
        if not isinstance(self.podman_path, str) or not self.podman_path.startswith('/'):
            raise ConfigError('podman_path must be an absolute path.')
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
        gateway_url = _validate_gateway_admin_url(self.gateway_admin_url)
        gateway_token = _validate_gateway_admin_token(self.gateway_admin_token)
        if gateway_url and not gateway_token:
            raise ConfigError('A gateway admin token is required when the gateway admin URL is configured.')
        if not gateway_url and gateway_token:
            raise ConfigError('A gateway admin URL is required when a gateway admin token is configured.')
        object.__setattr__(self, 'gateway_admin_url', gateway_url)
        object.__setattr__(self, 'gateway_admin_token', gateway_token)

    @classmethod
    def from_values(cls, *, server_url=None, workspace_public_id=None, token=None, token_file=None,
                    state_dir=None, workspaces_root=None, images_file=None, image_trusted_keys_file=None,
                    control_trusted_keys_file=None,
                    gateway_admin_url=None, gateway_admin_token=None, gateway_admin_token_file=None,
                    env=None):
        env = os.environ if env is None else env
        server_url = server_url or env.get('GUARDIAN_SUPERVISOR_SERVER_URL')
        workspace_public_id = workspace_public_id or env.get('GUARDIAN_WORKSPACE_ID')
        token_file = token_file or env.get('GUARDIAN_WORKSPACE_TOKEN_FILE')
        if token is None:
            if token_file:
                token = read_token_file(token_file)
            else:
                token = env.get('GUARDIAN_WORKSPACE_TOKEN')
        state_dir = state_dir or env.get('GUARDIAN_SUPERVISOR_STATE_DIR')
        workspaces_root = workspaces_root or env.get('GUARDIAN_SUPERVISOR_WORKSPACES_ROOT')
        images_file = images_file or env.get('GUARDIAN_SUPERVISOR_IMAGES_FILE')
        image_trusted_keys_file = image_trusted_keys_file or env.get('GUARDIAN_SUPERVISOR_IMAGE_TRUSTED_KEYS')
        control_trusted_keys_file = control_trusted_keys_file or env.get('GUARDIAN_SUPERVISOR_CONTROL_TRUSTED_KEYS')
        podman_path = env.get('GUARDIAN_SUPERVISOR_PODMAN', '/usr/bin/podman')
        if state_dir is None:
            state_dir = '~/.local/state/guardian-workspace-supervisor'
        if workspaces_root is None:
            workspaces_root = '~/.local/share/guardian-workspaces'
        if images_file is None:
            images_file = str(Path(state_dir).expanduser() / 'images.json')
        if image_trusted_keys_file is None:
            image_trusted_keys_file = str(Path(state_dir).expanduser() / 'image_trusted_keys.json')
        poll_interval = env.get('GUARDIAN_SUPERVISOR_POLL_INTERVAL', DEFAULT_POLL_INTERVAL)
        supervisor_id = env.get('GUARDIAN_SUPERVISOR_ID', '')
        log_level = env.get('GUARDIAN_SUPERVISOR_LOG_LEVEL', 'INFO')
        gateway_admin_url = gateway_admin_url or env.get('GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_URL')
        gateway_admin_token_file = gateway_admin_token_file or env.get('GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_TOKEN_FILE')
        if gateway_admin_token is None:
            if gateway_admin_token_file:
                gateway_admin_token = read_token_file(gateway_admin_token_file)
            else:
                gateway_admin_token = env.get('GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_TOKEN', '')
        return cls(
            server_url=server_url or '',
            workspace_public_id=workspace_public_id or '',
            token=token or '',
            state_dir=state_dir,
            workspaces_root=workspaces_root,
            images_file=images_file,
            image_trusted_keys_file=image_trusted_keys_file,
            control_trusted_keys_file=control_trusted_keys_file or None,
            podman_path=podman_path,
            poll_interval=poll_interval,
            supervisor_id=supervisor_id,
            log_level=log_level,
            gateway_admin_url=gateway_admin_url or '',
            gateway_admin_token=gateway_admin_token or '',
        )
