"""Fixed QEMU argv construction and base-image verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from .errors import BoundaryError, RuntimeFailure
from .spec import VMSpec, _path_text, validate_regular_file

OVERLAY_NAME = 'overlay.qcow2'
QMP_SOCKET_NAME = 'qmp.sock'
PIDFILE_NAME = 'qemu.pid'
LOG_NAME = 'qemu.log'
SEED_NAME = 'seed.iso'

QCOW2_MAGIC = b'QFI\xfb'

# Fixed review-only sinkhole network constants. The guest sees a single
# synthetic hostname mapped to a dedicated guestfwd address; QEMU spawns the
# fixed host netcat command per connection to the host loopback sinkhole.
SINKHOLE_NETDEV_ID = 'guardsink'
SINKHOLE_GUEST_HOST = 'sinkhole.guardian.invalid'
SINKHOLE_GUEST_IP = '10.0.2.100'
SINKHOLE_GUEST_PORT = 8080
SINKHOLE_HOST = '127.0.0.1'
SINKHOLE_NETCAT_PATH = '/usr/bin/nc'

# Only variables that a local QEMU/qemu-img process may reasonably need.
# Supervisor tokens, credentials, proxies and unrelated parent variables are
# deliberately not forwarded.
_ENV_KEYS = ('PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'LC_MESSAGES', 'TZ', 'TMPDIR')


def sanitized_env():
    env = {}
    for key in _ENV_KEYS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env.setdefault('PATH', '/usr/bin:/bin')
    return env


def validate_executable(path, field):
    if not isinstance(path, (str, os.PathLike)):
        raise RuntimeFailure(f'{field} must be an absolute executable path.')
    text = os.fspath(path)
    if not isinstance(text, str) or not os.path.isabs(text):
        raise RuntimeFailure(f'{field} must be an absolute executable path.')
    if not os.path.isfile(text) or not os.access(text, os.X_OK):
        raise RuntimeFailure(f'{field} is not installed or is not executable.')
    return text


def vm_paths(vm_dir):
    vm_dir = Path(vm_dir)
    return {
        'vm_dir': vm_dir,
        'overlay': vm_dir / OVERLAY_NAME,
        'qmp_socket': vm_dir / QMP_SOCKET_NAME,
        'pidfile': vm_dir / PIDFILE_NAME,
        'log': vm_dir / LOG_NAME,
        'seed': vm_dir / SEED_NAME,
    }


def build_vm_argv(spec, vm_dir):
    """Build the complete QEMU argument vector (without the executable).

    This is pure and deliberately fixed: callers cannot add arbitrary devices,
    network backends, mounts, USB/GPU passthrough or extra VNC binds. The only
    optional network path is the fixed review-only restricted sinkhole netdev.
    """
    if not isinstance(spec, VMSpec):
        raise BoundaryError('Expected a VMSpec.')
    vm_dir = Path(vm_dir)
    if not vm_dir.is_absolute():
        raise BoundaryError('VM state directory must be absolute.')
    if any(ch in str(vm_dir) for ch in ('\x00', '\n', '\r', ',')):
        raise BoundaryError('VM state directory contains characters QEMU cannot parse safely.')

    paths = vm_paths(vm_dir)
    argv = [
        '-enable-kvm',
        '-machine', 'q35',
        '-cpu', 'host',
        '-smp', str(spec.cpu_cores),
        '-m', str(spec.memory_mb),
        '-nodefaults',
        '-no-user-config',
    ]
    sinkhole_port = getattr(spec, 'sinkhole_port', None)
    if sinkhole_port is None:
        argv += ['-nic', 'none']
    else:
        # Explicit review-only sinkhole network: restrict=on blocks host/other
        # network access, while guestfwd exposes exactly one loopback forward.
        forward = (
            f'tcp:{SINKHOLE_GUEST_IP}:{SINKHOLE_GUEST_PORT}-cmd:'
            f'{SINKHOLE_NETCAT_PATH} {SINKHOLE_HOST} {sinkhole_port}'
        )
        argv += [
            '-netdev', f'user,id={SINKHOLE_NETDEV_ID},restrict=on,guestfwd={forward}',
            '-device', f'virtio-net-pci,netdev={SINKHOLE_NETDEV_ID}',
        ]
    argv += [
        '-drive', f'file={paths["overlay"]},if=virtio,format=qcow2',
        '-virtfs', f'local,path={spec.project_dir},mount_tag=project,security_model=none,readonly=off',
        '-virtfs', f'local,path={spec.env_dir},mount_tag=env,security_model=none,readonly=off',
    ]
    if spec.display_port is None:
        argv += ['-display', 'none']
    else:
        # Loopback only; no user-supplied host/address is accepted.
        argv += ['-display', f'vnc=127.0.0.1:{spec.display_port}']

    if spec.seed_iso is not None:
        # The seed ISO is copied into the VM state directory before launch and
        # exposed read-only as a CD-ROM. Only its presence is needed here.
        argv += ['-drive', f'file={paths["seed"]},media=cdrom,readonly=on']

    argv += [
        '-qmp', f'unix:{paths["qmp_socket"]},server=on,wait=off',
        '-pidfile', str(paths['pidfile']),
        '-daemonize',
    ]
    return argv


def _open_regular_nofollow(path, field):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    except OSError as exc:
        raise BoundaryError(f'{field} could not be opened safely.') from exc
    try:
        info = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        raise BoundaryError(f'{field} could not be inspected.') from exc
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise BoundaryError(f'{field} must be a regular file.')
    return fd, info


def _hash_base_image(spec):
    path = validate_regular_file(spec.image_path, 'Base image')
    lstat_info = os.lstat(path)
    fd, fstat_info = _open_regular_nofollow(path, 'Base image')
    try:
        if lstat_info.st_dev != fstat_info.st_dev or lstat_info.st_ino != fstat_info.st_ino:
            raise BoundaryError('Base image changed while it was being inspected.')
        digest = hashlib.sha256()
        first = True
        magic = b''
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            if first:
                magic = chunk[:4]
                first = False
            digest.update(chunk)
    finally:
        os.close(fd)
    if magic != QCOW2_MAGIC:
        raise BoundaryError('Base image is not a qcow2 image.')
    computed = digest.hexdigest()
    if spec.base_sha256 is not None and not hmac.compare_digest(computed, spec.base_sha256.lower()):
        raise BoundaryError('Base image sha256 does not match the pinned checksum.')
    return computed


def verify_base_image(spec, qemu_img_path='/usr/bin/qemu-img', command_timeout=30):
    """Validate the qcow2 magic, optional sha256 and qemu-img metadata.

    Returns the parsed ``qemu-img info --output=json`` dictionary.
    """
    if not isinstance(spec, VMSpec):
        raise BoundaryError('Expected a VMSpec.')
    if isinstance(command_timeout, bool) or not isinstance(command_timeout, (int, float)) or command_timeout <= 0:
        raise BoundaryError('Command timeout must be a positive number.')
    tool = validate_executable(qemu_img_path, 'qemu-img')
    computed_sha = _hash_base_image(spec)

    try:
        result = subprocess.run(
            [tool, 'info', '--output=json', str(spec.image_path)],
            capture_output=True,
            text=True,
            timeout=command_timeout,
            check=False,
            env=sanitized_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeFailure('qemu-img did not respond in time.') from exc
    except OSError as exc:
        raise RuntimeFailure('Could not start qemu-img.') from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or '').strip().splitlines()
        message = detail[-1][:300] if detail else 'unknown error'
        raise BoundaryError(f'Base image is not a readable qcow2 image: {message}')
    try:
        info = json.loads(result.stdout)
    except (TypeError, ValueError) as exc:
        raise RuntimeFailure('qemu-img returned invalid image metadata.') from exc
    if not isinstance(info, dict) or str(info.get('format', '')).lower() != 'qcow2':
        raise BoundaryError('Base image format must be qcow2.')
    if 'virtual-size' in info:
        virtual_size = info.get('virtual-size')
        if isinstance(virtual_size, bool) or not isinstance(virtual_size, int) or virtual_size <= 0:
            raise BoundaryError('Base image has an invalid virtual size.')
    info = dict(info)
    info.setdefault('guardian_sha256', computed_sha)
    return info


def run_qemu_img(qemu_img_path, args, *, command_timeout=30):
    """Run qemu-img with a fixed argv, sanitized environment and timeout."""
    tool = validate_executable(qemu_img_path, 'qemu-img')
    if isinstance(command_timeout, bool) or not isinstance(command_timeout, (int, float)) or command_timeout <= 0:
        raise BoundaryError('Command timeout must be a positive number.')
    try:
        return subprocess.run(
            [tool, *args],
            capture_output=True,
            text=True,
            timeout=command_timeout,
            check=False,
            env=sanitized_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeFailure('qemu-img did not respond in time.') from exc
    except OSError as exc:
        raise RuntimeFailure('Could not start qemu-img.') from exc


def read_log_tail(path, *, max_bytes=4096):
    try:
        with open(path, 'rb') as handle:
            data = handle.read(max_bytes)
    except OSError:
        return ''
    lines = data.decode('utf-8', errors='replace').strip().splitlines()
    return lines[-1][:300] if lines else ''


def is_linux():
    return sys.platform.startswith('linux')
