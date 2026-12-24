"""Supervisor configuration loading and validation."""

from __future__ import annotations

import ipaddress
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
DEFAULT_QEMU_PATH = '/usr/bin/qemu-system-x86_64'
DEFAULT_QEMU_IMG_PATH = '/usr/bin/qemu-img'
DEFAULT_NET_GATEWAY_HOST = '10.0.2.2'


def _optional_absolute_path(value, field):
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return _absolute_path(value, field)


def _absolute_executable(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f'{field} must be an absolute executable path.')
    text = value.strip()
    if not text.startswith('/') or any(ch in text for ch in ('\x00', '\n', '\r')):
        raise ConfigError(f'{field} must be an absolute executable path.')
    return text


def _parse_bool(value, field):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {'1', 'true', 'yes', 'on'}:
            return True
        if lowered in {'', '0', 'false', 'no', 'off'}:
            return False
    raise ConfigError(f'{field} must be a boolean (true/false).')


def _parse_ports(value, field):
    if isinstance(value, str):
        raw_items = [item.strip() for item in value.split(',') if item.strip()]
        items = raw_items
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ConfigError(f'{field} must be a comma-separated list or sequence of TCP ports.')
    ports = []
    for item in items:
        if isinstance(item, str):
            if not item.isdigit():
                raise ConfigError(f'{field} entries must be TCP ports in 1..65535.')
            port = int(item)
        elif isinstance(item, bool) or not isinstance(item, int):
            raise ConfigError(f'{field} entries must be TCP ports in 1..65535.')
        else:
            port = item
        if not 1 <= port <= 65535:
            raise ConfigError(f'{field} entries must be TCP ports in 1..65535.')
        if port not in ports:
            ports.append(port)
    return tuple(ports)


def _parse_dns_servers(value, field):
    if isinstance(value, str):
        items = [item.strip() for item in value.split(',') if item.strip()]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ConfigError(f'{field} must be a comma-separated list or sequence of IPv4 addresses.')
    servers = []
    for item in items:
        canonical = _validate_ipv4(item, field=field)
        if canonical not in servers:
            servers.append(canonical)
    return tuple(servers)


def _validate_ipv4(value, field):
    if not isinstance(value, str) or not value or value != value.strip():
        raise ConfigError(f'{field} must be a plain IPv4 address.')
    try:
        address = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ConfigError(f'{field} must be a plain IPv4 address.') from exc
    if address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address('255.255.255.255'):
        raise ConfigError(f'{field} must be a usable unicast IPv4 address.')
    return str(address)


def _validate_display_port(value):
    if value is None:
        return None
    if isinstance(value, str):
        if not value.strip():
            return None
        if not value.strip().isdigit():
            raise ConfigError('vm_display_port must be an integer between 1 and 65535.')
        value = int(value.strip())
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ConfigError('vm_display_port must be an integer between 1 and 65535.')
    return value


def _absolute_path(value, field):
    if not isinstance(value, (str, os.PathLike)) or not str(value).strip():
        raise ConfigError(f'{field} is required.')
    path = Path(os.path.expanduser(str(value))).resolve()
    if ':' in str(path) or ',' in str(path):
        raise ConfigError(f'{field} must not contain a colon or comma.')
    return path


def _closed(a: Path, b: Path) -> bool:
    return a == b or a in b.parents or b in a.parents


def _parse_range_size(value, field):
    if isinstance(value, bool):
        raise ConfigError(f'{field} must be a positive integer number of subordinate IDs.')
    if isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise ConfigError(f'{field} must be a positive integer number of subordinate IDs.')
        value = int(text)
    if not isinstance(value, int):
        raise ConfigError(f'{field} must be a positive integer number of subordinate IDs.')
    if not 1 <= value < 2 ** 32:
        raise ConfigError(f'{field} must be between 1 and 4294967295.')
    return value


def _private_state_dir(value, field, workspaces_root):
    if not isinstance(value, (str, os.PathLike)) or not str(value).strip():
        raise ConfigError(f'{field} is required.')
    expanded = Path(os.path.expanduser(str(value)))
    if expanded.is_absolute():
        try:
            if os.path.lexists(expanded) and stat.S_ISLNK(expanded.lstat().st_mode):
                raise ConfigError(f'{field} must not be a symlink.')
        except OSError as exc:
            raise ConfigError(f'Could not inspect {field}.') from exc
    path = _absolute_path(value, field)
    if _closed(path, workspaces_root):
        raise ConfigError('host_guard_state_dir must not overlap workspaces_root.')
    try:
        exists = os.path.lexists(path)
    except OSError as exc:
        raise ConfigError(f'Could not inspect {field}.') from exc
    if exists:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ConfigError(f'{field} must be a real directory.')
        if info.st_uid != os.geteuid():
            raise ConfigError(f'{field} must be owned by the supervisor user.')
        if info.st_mode & 0o077:
            raise ConfigError(f'{field} must be private (mode 0700).')
    return path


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
    vm_images_file: Path | None = None
    vm_image_trusted_keys_file: Path | None = None
    qemu_path: str = DEFAULT_QEMU_PATH
    qemu_img_path: str = DEFAULT_QEMU_IMG_PATH
    vm_display_port: int | None = None
    net_enforce_enabled: bool = False
    net_gateway_ports: tuple[int, ...] = ()
    net_gateway_host: str = DEFAULT_NET_GATEWAY_HOST
    net_dns_servers: tuple[str, ...] = ()
    net_enforce_state_dir: Path | None = None
    host_guard_enabled: bool = False
    host_guard_state_dir: Path | None = None
    host_guard_range_size: int = 65536
    host_guard_cgroup_backend: str = 'auto'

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

        vm_images_file = _optional_absolute_path(self.vm_images_file, 'vm_images_file')
        vm_trusted_keys = _optional_absolute_path(
            self.vm_image_trusted_keys_file, 'vm_image_trusted_keys_file',
        )
        if vm_images_file is not None and vm_trusted_keys is None:
            raise ConfigError(
                'vm_image_trusted_keys_file is required when vm_images_file is configured.',
            )
        object.__setattr__(self, 'vm_images_file', vm_images_file)
        object.__setattr__(self, 'vm_image_trusted_keys_file', vm_trusted_keys)
        object.__setattr__(self, 'qemu_path', _absolute_executable(self.qemu_path, 'qemu_path'))
        object.__setattr__(
            self, 'qemu_img_path', _absolute_executable(self.qemu_img_path, 'qemu_img_path'),
        )
        object.__setattr__(self, 'vm_display_port', _validate_display_port(self.vm_display_port))
        if not isinstance(self.net_enforce_enabled, bool):
            raise ConfigError('net_enforce_enabled must be a boolean.')
        ports = _parse_ports(self.net_gateway_ports, 'net_gateway_ports')
        if self.net_enforce_enabled and not ports:
            raise ConfigError('net_gateway_ports must be configured when network enforcement is enabled.')
        object.__setattr__(self, 'net_gateway_ports', ports)
        object.__setattr__(
            self, 'net_gateway_host', _validate_ipv4(self.net_gateway_host, 'net_gateway_host'),
        )
        object.__setattr__(
            self, 'net_dns_servers', _parse_dns_servers(self.net_dns_servers, 'net_dns_servers'),
        )
        net_state_dir = self.net_enforce_state_dir
        if net_state_dir is None:
            net_state_dir = state_dir / 'net_enforce'
        else:
            net_state_dir = _absolute_path(net_state_dir, 'net_enforce_state_dir')
        object.__setattr__(self, 'net_enforce_state_dir', net_state_dir)

        if not isinstance(self.host_guard_enabled, bool):
            raise ConfigError('host_guard_enabled must be a boolean.')
        object.__setattr__(
            self, 'host_guard_range_size',
            _parse_range_size(self.host_guard_range_size, 'host_guard_range_size'),
        )
        backend = self.host_guard_cgroup_backend
        if not isinstance(backend, str):
            raise ConfigError("host_guard_cgroup_backend must be 'auto', 'systemd' or 'cgroup'.")
        backend = backend.strip().lower()
        if backend not in {'auto', 'systemd', 'cgroup'}:
            raise ConfigError("host_guard_cgroup_backend must be 'auto', 'systemd' or 'cgroup'.")
        object.__setattr__(self, 'host_guard_cgroup_backend', backend)
        host_guard_state_dir = self.host_guard_state_dir
        if host_guard_state_dir is None:
            if self.host_guard_enabled:
                host_guard_state_dir = state_dir / 'host_guard'
        else:
            host_guard_state_dir = _private_state_dir(
                host_guard_state_dir, 'host_guard_state_dir', workspaces_root,
            )
        object.__setattr__(self, 'host_guard_state_dir', host_guard_state_dir)

    @classmethod
    def from_values(cls, *, server_url=None, workspace_public_id=None, token=None, token_file=None,
                    state_dir=None, workspaces_root=None, images_file=None, image_trusted_keys_file=None,
                    control_trusted_keys_file=None,
                    gateway_admin_url=None, gateway_admin_token=None, gateway_admin_token_file=None,
                    vm_images_file=None, vm_image_trusted_keys_file=None,
                    qemu_path=None, qemu_img_path=None, vm_display_port=None,
                    net_enforce_enabled=None, net_gateway_ports=None, net_gateway_host=None,
                    net_dns_servers=None, net_enforce_state_dir=None,
                    host_guard_enabled=None, host_guard_state_dir=None,
                    host_guard_range_size=None, host_guard_cgroup_backend=None,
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
        vm_images_file = vm_images_file or env.get('GUARDIAN_SUPERVISOR_VM_IMAGES_FILE')
        vm_image_trusted_keys_file = (
            vm_image_trusted_keys_file or env.get('GUARDIAN_SUPERVISOR_VM_IMAGE_TRUSTED_KEYS')
        )
        qemu_path = qemu_path or env.get('GUARDIAN_SUPERVISOR_QEMU') or DEFAULT_QEMU_PATH
        qemu_img_path = qemu_img_path or env.get('GUARDIAN_SUPERVISOR_QEMU_IMG') or DEFAULT_QEMU_IMG_PATH
        if vm_display_port is None:
            raw_display = env.get('GUARDIAN_SUPERVISOR_VM_DISPLAY_PORT')
            if raw_display not in (None, ''):
                vm_display_port = raw_display
        if net_enforce_enabled is None:
            raw_net_enabled = env.get('GUARDIAN_SUPERVISOR_NET_ENFORCE_ENABLED')
            net_enforce_enabled = (
                False if raw_net_enabled is None
                else _parse_bool(raw_net_enabled, 'GUARDIAN_SUPERVISOR_NET_ENFORCE_ENABLED')
            )
        if net_gateway_ports is None:
            raw_ports = env.get('GUARDIAN_SUPERVISOR_NET_GATEWAY_PORTS')
            net_gateway_ports = () if raw_ports in (None, '') else raw_ports
        if net_gateway_host is None:
            net_gateway_host = env.get('GUARDIAN_SUPERVISOR_NET_GATEWAY_HOST') or DEFAULT_NET_GATEWAY_HOST
        if net_dns_servers is None:
            raw_dns = env.get('GUARDIAN_SUPERVISOR_NET_DNS_SERVERS')
            net_dns_servers = () if raw_dns in (None, '') else raw_dns
        net_enforce_state_dir = net_enforce_state_dir or env.get('GUARDIAN_SUPERVISOR_NET_ENFORCE_STATE_DIR')
        if host_guard_enabled is None:
            raw_host_guard_enabled = env.get('GUARDIAN_SUPERVISOR_HOST_GUARD')
            host_guard_enabled = (
                False if raw_host_guard_enabled is None
                else _parse_bool(raw_host_guard_enabled, 'GUARDIAN_SUPERVISOR_HOST_GUARD')
            )
        host_guard_state_dir = (
            host_guard_state_dir or env.get('GUARDIAN_SUPERVISOR_HOST_GUARD_STATE_DIR')
        )
        if host_guard_range_size is None:
            raw_range_size = env.get('GUARDIAN_SUPERVISOR_HOST_GUARD_RANGE_SIZE')
            if raw_range_size not in (None, ''):
                host_guard_range_size = raw_range_size
        if host_guard_cgroup_backend is None:
            host_guard_cgroup_backend = (
                env.get('GUARDIAN_SUPERVISOR_HOST_GUARD_CGROUP_BACKEND') or 'auto'
            )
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
            vm_images_file=vm_images_file or None,
            vm_image_trusted_keys_file=vm_image_trusted_keys_file or None,
            qemu_path=qemu_path,
            qemu_img_path=qemu_img_path,
            vm_display_port=vm_display_port,
            net_enforce_enabled=net_enforce_enabled,
            net_gateway_ports=net_gateway_ports,
            net_gateway_host=net_gateway_host,
            net_dns_servers=net_dns_servers,
            net_enforce_state_dir=net_enforce_state_dir or None,
            host_guard_enabled=host_guard_enabled,
            host_guard_state_dir=host_guard_state_dir or None,
            host_guard_range_size=(
                65536 if host_guard_range_size is None else host_guard_range_size
            ),
            host_guard_cgroup_backend=host_guard_cgroup_backend,
        )
