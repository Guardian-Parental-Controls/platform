"""QEMU/KVM process engine and lifecycle control for one workspace VM."""

from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

from .errors import BoundaryError, QMPError, RuntimeFailure
from .qemu import (
    LOG_NAME,
    OVERLAY_NAME,
    PIDFILE_NAME,
    QMP_SOCKET_NAME,
    SEED_NAME,
    build_vm_argv as _build_vm_argv,
    is_linux,
    read_log_tail,
    run_qemu_img,
    sanitized_env,
    validate_executable,
    verify_base_image as _verify_base_image,
    vm_paths,
)
from .qmp import QMPClient
from .spec import VMSpec, validate_public_id, validate_regular_file, validate_spec_now

# Re-exported for callers that want to build/inspect argv without a runtime.
build_vm_argv = _build_vm_argv
verify_base_image = _verify_base_image


class VMRuntime:
    """Run one QEMU/KVM process per workspace id under ``state_dir/vms``."""

    def __init__(
        self,
        qemu_path='/usr/bin/qemu-system-x86_64',
        qemu_img_path='/usr/bin/qemu-img',
        state_dir=None,
        kvm_device='/dev/kvm',
        command_timeout=30,
        require_kvm=True,
    ):
        geteuid = getattr(os, 'geteuid', None)
        if geteuid is not None and geteuid() == 0:
            raise BoundaryError(
                'The VM runtime refuses to run as root; start the supervisor as a dedicated non-root user.'
            )
        if state_dir is None:
            raise BoundaryError('state_dir is required.')
        if isinstance(command_timeout, bool) or not isinstance(command_timeout, (int, float)) or command_timeout <= 0:
            raise BoundaryError('command_timeout must be a positive number.')
        self.command_timeout = float(command_timeout)
        self.require_kvm = bool(require_kvm)

        self.qemu_path = validate_executable(qemu_path, 'QEMU executable')
        self.qemu_img_path = validate_executable(qemu_img_path, 'qemu-img executable')

        kvm_path = self._path_text(kvm_device, 'KVM device')
        self.kvm_device = str(kvm_path)
        if self.require_kvm:
            if not is_linux():
                raise BoundaryError('KVM acceleration is only available on Linux.')
            if not os.path.exists(kvm_path) or not os.access(kvm_path, os.R_OK | os.W_OK):
                raise BoundaryError('KVM is not available: /dev/kvm must exist and be readable and writable.')
        else:
            if not os.path.isabs(self.kvm_device):
                raise BoundaryError('KVM device path must be absolute.')

        state_path = self._path_text(state_dir, 'State directory')
        state_path = Path(os.path.abspath(state_path))
        state_text = str(state_path)
        if any(ch in state_text for ch in (',', '\x00', '\n', '\r')):
            raise BoundaryError('State directory path contains characters QEMU cannot parse safely.')
        self.state_dir = state_path
        self.vms_dir = state_path / 'vms'
        self._lock = threading.RLock()
        self._prepare_state_dirs()

    @staticmethod
    def _path_text(value, field):
        if isinstance(value, Path):
            text = str(value)
        elif isinstance(value, str):
            text = value
        elif isinstance(value, os.PathLike):
            text = os.fspath(value)
        else:
            raise BoundaryError(f'{field} must be a filesystem path.')
        if not isinstance(text, str) or not text:
            raise BoundaryError(f'{field} must be a non-empty filesystem path.')
        if any(ch in text for ch in ('\x00', '\n', '\r')):
            raise BoundaryError(f'{field} contains invalid characters.')
        return Path(text)

    @staticmethod
    def _check_dir(path, field):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise RuntimeFailure(f'{field} could not be inspected.') from exc
        if stat.S_ISLNK(info.st_mode):
            raise BoundaryError(f'{field} must not be a symlink.')
        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeFailure(f'{field} must be a directory.')
        return True

    def _prepare_state_dirs(self):
        try:
            if not self._check_dir(self.state_dir, 'State directory'):
                os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
            if not self._check_dir(self.vms_dir, 'VM state directory'):
                os.mkdir(self.vms_dir, 0o700)
            os.chmod(self.vms_dir, 0o700)
        except BoundaryError:
            raise
        except RuntimeFailure:
            raise
        except OSError as exc:
            raise RuntimeFailure('Could not prepare the VM state directory.') from exc

    def _vm_dir(self, public_id):
        validate_public_id(public_id)
        vm_dir = self.vms_dir / public_id
        if vm_dir.parent != self.vms_dir:
            raise BoundaryError('VM directory escaped the state root.')
        return vm_dir

    @staticmethod
    def _safe_unlink(path):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError:
            return False
        if stat.S_ISDIR(info.st_mode):
            return False
        try:
            os.unlink(path)
        except OSError:
            return False
        return True

    def _cleanup_stale_files(self, vm_dir):
        self._safe_unlink(vm_dir / PIDFILE_NAME)
        self._safe_unlink(vm_dir / QMP_SOCKET_NAME)

    def _read_pidfile(self, vm_dir):
        path = vm_dir / PIDFILE_NAME
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return None
            data = os.read(fd, 64)
        except OSError:
            return None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        text = data.decode('ascii', errors='ignore').strip()
        if not text.isdigit():
            return None
        pid = int(text)
        if pid <= 1:
            return None
        return pid

    def _pid_matches_vm(self, pid, vm_dir):
        """Return True only for a live QEMU process serving this VM's overlay."""
        if not isinstance(pid, int) or pid <= 1:
            return False
        proc_dir = Path(f'/proc/{pid}')
        if os.path.isdir('/proc'):
            try:
                proc_stat = os.stat(proc_dir)
            except OSError:
                return False
            geteuid = getattr(os, 'geteuid', None)
            if geteuid is not None and proc_stat.st_uid != geteuid():
                return False
            try:
                stat_text = (proc_dir / 'stat').read_text(encoding='utf-8', errors='replace')
            except OSError:
                return False
            close_paren = stat_text.rfind(')')
            if close_paren < 0:
                return False
            fields = stat_text[close_paren + 1:].split()
            if not fields or fields[0] in {'Z', 'X', 'x'}:
                return False
            try:
                cmdline = (proc_dir / 'cmdline').read_bytes()
            except OSError:
                return False
            if not cmdline:
                return False
            overlay = str(vm_dir / OVERLAY_NAME).encode('utf-8')
            if overlay not in cmdline:
                return False
            lowered = cmdline.lower()
            configured_qemu = self.qemu_path.encode('utf-8')
            executable_names = {
                configured_qemu,
                os.path.basename(self.qemu_path).encode('utf-8'),
            }
            if b'qemu' not in lowered and not any(marker and marker in cmdline for marker in executable_names):
                return False
            return True

        # Non-/proc environments: fall back to pidfile liveness only.
        if sys.platform == 'linux':
            return False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return False
        except OSError:
            return False
        return True

    def _inspect_vm(self, public_id):
        vm_dir = self._vm_dir(public_id)
        try:
            info = os.lstat(vm_dir)
        except FileNotFoundError:
            return vm_dir, False, None
        except OSError as exc:
            raise RuntimeFailure('Could not inspect the VM state directory.') from exc
        if stat.S_ISLNK(info.st_mode):
            raise BoundaryError('VM state directory must not be a symlink.')
        if not stat.S_ISDIR(info.st_mode):
            raise BoundaryError('VM state path must be a directory.')
        pid = self._read_pidfile(vm_dir)
        if pid is not None and self._pid_matches_vm(pid, vm_dir):
            return vm_dir, True, pid
        # Dead or unrelated pidfile: clean stale control files, never signal it.
        self._cleanup_stale_files(vm_dir)
        return vm_dir, True, None

    def _qmp_timeout(self):
        return min(self.command_timeout, 5.0)

    def _quit_timeout(self):
        return min(self.command_timeout, 1.0)

    def _startup_timeout(self):
        return min(self.command_timeout, 5.0)

    def _grace_timeout(self):
        return min(self.command_timeout, 2.0)

    def verify_base_image(self, spec):
        return _verify_base_image(
            spec, qemu_img_path=self.qemu_img_path, command_timeout=self.command_timeout
        )

    def build_vm_argv(self, spec, vm_dir=None):
        if vm_dir is None:
            if not isinstance(spec, VMSpec):
                raise BoundaryError('Expected a VMSpec.')
            vm_dir = self._vm_dir(spec.public_id)
        return _build_vm_argv(spec, vm_dir)

    def status(self, public_id):
        with self._lock:
            vm_dir, exists, pid = self._inspect_vm(public_id)
            if not exists:
                return None
            if pid is None:
                return 'stopped'
            with QMPClient(vm_dir / QMP_SOCKET_NAME, timeout=self._qmp_timeout()) as client:
                result = client.query_status()
            raw = str(result.get('status', '')).lower()
            if raw == 'running':
                return 'running'
            if raw == 'paused':
                return 'paused'
            return 'stopped'

    def launch(self, spec):
        with self._lock:
            validate_spec_now(spec)
            self._prepare_state_dirs()
            # Verify image metadata/checksum before touching existing state.
            self.verify_base_image(spec)
            self.remove(spec.public_id, missing_ok=True)
            vm_dir = self._vm_dir(spec.public_id)
            try:
                os.mkdir(vm_dir, 0o700)
                os.chmod(vm_dir, 0o700)
            except FileExistsError as exc:
                raise RuntimeFailure('VM state directory already exists.') from exc
            except OSError as exc:
                raise RuntimeFailure('Could not create the VM state directory.') from exc

            paths = vm_paths(vm_dir)
            try:
                if spec.seed_iso is not None:
                    self._copy_seed_iso(spec.seed_iso, paths['seed'])
                self._create_overlay(spec, paths['overlay'])
                argv = _build_vm_argv(spec, vm_dir)
                self._run_qemu(vm_dir, argv)
                self._wait_ready(spec.public_id, vm_dir)
            except Exception:
                try:
                    self.remove(spec.public_id, missing_ok=True)
                except Exception:
                    self._cleanup_stale_files(vm_dir)
                raise
            return spec.public_id

    def _copy_seed_iso(self, source, destination):
        source = validate_regular_file(source, 'Seed ISO')
        nofollow = getattr(os, 'O_NOFOLLOW', 0)
        try:
            src_fd = os.open(source, os.O_RDONLY | nofollow)
        except OSError as exc:
            raise BoundaryError('Seed ISO could not be opened safely.') from exc
        try:
            src_info = os.fstat(src_fd)
            if not stat.S_ISREG(src_info.st_mode):
                raise BoundaryError('Seed ISO must be a regular file.')
            try:
                dst_fd = os.open(
                    destination,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow,
                    0o400,
                )
            except OSError as exc:
                raise RuntimeFailure('Could not create the read-only seed ISO copy.') from exc
            try:
                while True:
                    chunk = os.read(src_fd, 1024 * 1024)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        written = os.write(dst_fd, view)
                        if written <= 0:
                            raise RuntimeFailure('Could not write the seed ISO copy.')
                        view = view[written:]
                os.chmod(destination, 0o400)
            except Exception:
                try:
                    os.close(dst_fd)
                except OSError:
                    pass
                self._safe_unlink(destination)
                raise
            else:
                os.close(dst_fd)
        finally:
            os.close(src_fd)

    def _create_overlay(self, spec, overlay):
        result = run_qemu_img(
            self.qemu_img_path,
            ['create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(spec.image_path), str(overlay)],
            command_timeout=self.command_timeout,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or '').strip().splitlines()
            message = detail[-1][:300] if detail else 'unknown error'
            raise RuntimeFailure(f'Could not create the workspace qcow2 overlay: {message}')
        try:
            os.chmod(overlay, 0o600)
        except OSError:
            pass

    def _run_qemu(self, vm_dir, argv):
        validate_executable(self.qemu_path, 'QEMU executable')
        paths = vm_paths(vm_dir)
        log_path = paths['log']
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0)
        try:
            log_fd = os.open(log_path, flags, 0o600)
        except OSError as exc:
            raise RuntimeFailure('Could not open the VM log file.') from exc
        try:
            with os.fdopen(log_fd, 'ab') as log_handle:
                try:
                    result = subprocess.run(
                        [self.qemu_path, *argv],
                        stdin=subprocess.DEVNULL,
                        stdout=log_handle,
                        stderr=subprocess.STDOUT,
                        env=sanitized_env(),
                        timeout=self.command_timeout,
                        check=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeFailure('QEMU did not respond in time while starting.') from exc
                except OSError as exc:
                    raise RuntimeFailure('Could not start QEMU.') from exc
        except Exception:
            raise
        if result.returncode != 0:
            detail = read_log_tail(log_path)
            suffix = f': {detail}' if detail else ''
            raise RuntimeFailure(f'QEMU failed to start{suffix}')
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass

    def _wait_ready(self, public_id, vm_dir):
        deadline = time.monotonic() + self._startup_timeout()
        paths = vm_paths(vm_dir)
        last_error = ''
        while True:
            pid = self._read_pidfile(vm_dir)
            if pid is not None and self._pid_matches_vm(pid, vm_dir):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                probe_timeout = max(0.02, min(remaining, 0.5))
                try:
                    with QMPClient(paths['qmp_socket'], timeout=probe_timeout) as client:
                        result = client.query_status()
                    if isinstance(result, dict) and 'status' in result:
                        return pid
                except QMPError as exc:
                    last_error = str(exc)
            if time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        detail = read_log_tail(paths['log'])
        reason = last_error or detail or 'no QMP response'
        raise RuntimeFailure(f'QEMU did not become ready: {reason}')

    def pause(self, public_id):
        with self._lock:
            vm_dir, exists, pid = self._inspect_vm(public_id)
            if not exists or pid is None:
                raise RuntimeFailure('VM is not running.')
            with QMPClient(vm_dir / QMP_SOCKET_NAME, timeout=self._qmp_timeout()) as client:
                client.stop()
            return 'paused'

    def unpause(self, public_id):
        with self._lock:
            vm_dir, exists, pid = self._inspect_vm(public_id)
            if not exists or pid is None:
                raise RuntimeFailure('VM is not running.')
            with QMPClient(vm_dir / QMP_SOCKET_NAME, timeout=self._qmp_timeout()) as client:
                client.cont()
            return 'running'

    def _wait_pid_gone(self, pid, vm_dir, timeout):
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            if not self._pid_matches_vm(pid, vm_dir):
                return True
            now = time.monotonic()
            if now >= deadline:
                return False
            time.sleep(min(0.02, max(0.005, deadline - now)))

    def _signal_pid(self, pid, sig, vm_dir):
        if not self._pid_matches_vm(pid, vm_dir):
            return False
        try:
            os.kill(pid, sig)
            return True
        except ProcessLookupError:
            return False
        except PermissionError as exc:
            raise RuntimeFailure('Not permitted to signal the VM process.') from exc
        except OSError as exc:
            raise RuntimeFailure('Could not signal the VM process.') from exc

    def stop(self, public_id):
        with self._lock:
            vm_dir, exists, pid = self._inspect_vm(public_id)
            if not exists or pid is None:
                return None
            try:
                with QMPClient(vm_dir / QMP_SOCKET_NAME, timeout=self._quit_timeout()) as client:
                    client.quit()
            except QMPError:
                pass
            if not self._wait_pid_gone(pid, vm_dir, self._grace_timeout()):
                self._signal_pid(pid, signal.SIGTERM, vm_dir)
                if not self._wait_pid_gone(pid, vm_dir, self._grace_timeout()):
                    self._signal_pid(pid, signal.SIGKILL, vm_dir)
                    if not self._wait_pid_gone(pid, vm_dir, 1.0):
                        raise RuntimeFailure('VM process did not exit after SIGKILL.')
            self._cleanup_stale_files(vm_dir)
            return None

    def remove(self, public_id, missing_ok=False):
        with self._lock:
            vm_dir = self._vm_dir(public_id)
            self.stop(public_id)
            try:
                info = os.lstat(vm_dir)
            except FileNotFoundError:
                if missing_ok:
                    return False
                raise RuntimeFailure('VM does not exist.')
            except OSError as exc:
                raise RuntimeFailure('Could not inspect the VM state directory.') from exc
            if stat.S_ISLNK(info.st_mode):
                raise BoundaryError('VM state directory must not be a symlink.')
            if not stat.S_ISDIR(info.st_mode):
                raise BoundaryError('VM state path must be a directory.')
            try:
                entries = list(os.scandir(vm_dir))
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        raise BoundaryError('Unexpected directory inside VM state; refusing recursive removal.')
                    os.unlink(entry.path)
                os.rmdir(vm_dir)
            except FileNotFoundError:
                if missing_ok:
                    return False
                raise RuntimeFailure('VM does not exist.')
            except BoundaryError:
                raise
            except OSError as exc:
                raise RuntimeFailure('Could not remove the VM state directory.') from exc
            return True
