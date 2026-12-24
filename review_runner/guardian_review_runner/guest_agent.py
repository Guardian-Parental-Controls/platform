"""Cloud-init guest agent runner for the optional QEMU/KVM review backend.

The runner builds a tiny NoCloud seed ISO containing a fixed Python guest
agent, exposes it read-only to a booting qcow2 guest, and exchanges one bounded
job/result pair through the VM's writable ``env`` 9p share. The guest agent
mounts the project/share directories, optionally configures the restricted
review-only sinkhole network, runs the allow-listed command with a timeout and
output caps, writes a result JSON atomically, and powers the guest off.

This is a *review-only* fixture: the guest command runs as root inside a
disposable, non-hardened KVM guest, and the synthetic sinkhole network is
explicitly opt-in. No host project code is executed outside the VM.
"""

from __future__ import annotations

import importlib
import json
import os
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

DEFAULT_GUEST_BOOT_TIMEOUT = 60.0
DEFAULT_RESULT_GRACE = 5.0
DEFAULT_POLL_INTERVAL = 0.05
DEFAULT_MKISOFS_PATH = "/usr/bin/mkisofs"
GUEST_AGENT_PATH = "/usr/local/bin/guardian-guest-agent.py"
GUEST_JOB_FILE = ".guardian-guest-job.json"
GUEST_RESULT_FILE = ".guardian-guest-result.json"
GUEST_RESULT_TEMP = ".guardian-guest-result.json.tmp"
MAX_JOB_BYTES = 65_536
MAX_RESULT_BYTES = 4_194_304  # 4 MiB; host limits are at most 1 MiB per stream


class GuestAgentError(RuntimeError):
    """Raised when the guest agent seed/staging or result retrieval fails."""


# Fixed guest-side agent. Keep this script stdlib-only and compatible with the
# Python 3 provided by the cloud image (Alpine cloud image ships Python 3.12).
GUEST_AGENT_SCRIPT = r'''#!/usr/bin/env python3
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

PROJECT_MOUNT = "/workspace"
ENV_MOUNT = "/output"
JOB_PATH = ENV_MOUNT + "/.guardian-guest-job.json"
RESULT_PATH = ENV_MOUNT + "/.guardian-guest-result.json"
RESULT_TMP = ENV_MOUNT + "/.guardian-guest-result.json.tmp"
JOB_WAIT_SECONDS = 180.0

FIXED_ENV = {
    "HOME": "/tmp/home",
    "USER": "analyst",
    "LOGNAME": "analyst",
    "TMPDIR": "/tmp",
    "XDG_CONFIG_HOME": "/tmp/.config",
    "XDG_CACHE_HOME": "/tmp/.cache",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "PYTHONDONTWRITEBYTECODE": "1",
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
    "AWS_SECRET_ACCESS_KEY": "placeholder-not-a-real-secret",
    "GITHUB_TOKEN": "synthetic-placeholder-token",
    "GUARDIAN_SYNTHETIC_ENV": "1",
    "GUARDIAN_VM_GUEST": "1",
}


def _run(argv, timeout=10):
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def _mount_share(tag, target):
    os.makedirs(target, exist_ok=True)
    last = ""
    for _ in range(8):
        try:
            result = _run(
                ["mount", "-t", "9p", "-o", "trans=virtio,version=9p2000.L", tag, target],
                timeout=5,
            )
        except Exception as exc:
            last = str(exc)
        else:
            if result.returncode == 0:
                return True, ""
            last = (result.stderr or result.stdout or b"").decode("utf-8", errors="replace").strip()
        time.sleep(0.25)
    return False, last


def _setup_sinkhole_network(config):
    if not isinstance(config, dict):
        raise RuntimeError("sinkhole config must be an object")
    hostname = config.get("hostname")
    ip = config.get("ip")
    port = config.get("port")
    if not isinstance(hostname, str) or not hostname or any(c in hostname for c in "\r\n\t "):
        raise RuntimeError("invalid sinkhole hostname")
    if not isinstance(ip, str) or not ip or any(c in ip for c in "\r\n\t "):
        raise RuntimeError("invalid sinkhole guest ip")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise RuntimeError("invalid sinkhole guest port")
    if not os.path.isdir("/sys/class/net"):
        raise RuntimeError("guest network sysfs is unavailable")
    interfaces = sorted(n for n in os.listdir("/sys/class/net") if n != "lo")
    if not interfaces:
        raise RuntimeError("guest has no network interface")
    iface = interfaces[0]
    _run(["ip", "link", "set", "dev", iface, "up"], timeout=5)
    dhcp = _run(["udhcpc", "-i", iface, "-q", "-n", "-t", "5", "-T", "2"], timeout=20)
    if dhcp.returncode != 0:
        detail = (dhcp.stderr or dhcp.stdout or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError("guest dhcp failed: " + detail[:200])
    lines = []
    try:
        with open("/etc/hosts", "r", encoding="utf-8", errors="replace") as handle:
            lines = [line for line in handle.readlines() if hostname not in line]
    except OSError:
        lines = []
    lines.append("%s %s\n" % (ip, hostname))
    with open("/etc/hosts", "w", encoding="utf-8") as handle:
        handle.writelines(lines)


def _write_result(result):
    payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    with open(RESULT_TMP, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(RESULT_TMP, RESULT_PATH)
    try:
        fd = os.open(ENV_MOUNT, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _poweroff():
    try:
        os.sync()
    except Exception:
        pass
    for candidate in ("/sbin/poweroff", "/bin/poweroff", "/usr/sbin/poweroff", "/usr/bin/poweroff"):
        if os.path.exists(candidate):
            try:
                subprocess.run(
                    [candidate, "-f"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
                return
            except Exception:
                pass
    try:
        subprocess.run(["poweroff", "-f"], timeout=10, check=False)
    except Exception:
        pass


def _error_result(message):
    return {
        "exit_code": 126,
        "timed_out": False,
        "stdout": "",
        "stderr": message[:4000],
        "stdout_truncated": False,
        "stderr_truncated": len(message) > 4000,
        "duration_ms": 0,
        "timed_out_phase": None,
    }


def _drain(stream, limit, buffer, meta):
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            room = limit - len(buffer)
            if room > 0:
                if len(chunk) > room:
                    buffer.extend(chunk[:room])
                    meta["truncated"] = True
                else:
                    buffer.extend(chunk)
            else:
                meta["truncated"] = True
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _run_command(job):
    command = job.get("command")
    if not isinstance(command, list) or not command or not all(
        isinstance(item, str) and item for item in command
    ):
        return _error_result("invalid guest command")
    try:
        timeout_seconds = float(job.get("timeout_seconds"))
    except (TypeError, ValueError):
        return _error_result("invalid guest timeout")
    if timeout_seconds <= 0:
        return _error_result("invalid guest timeout")
    out_limit = job.get("stdout_limit")
    err_limit = job.get("stderr_limit")
    if (
        isinstance(out_limit, bool)
        or not isinstance(out_limit, int)
        or not 1 <= out_limit <= 1_048_576
        or isinstance(err_limit, bool)
        or not isinstance(err_limit, int)
        or not 1 <= err_limit <= 1_048_576
    ):
        return _error_result("invalid guest output limits")
    try:
        os.makedirs("/tmp/home", exist_ok=True)
        os.makedirs("/tmp/.config", exist_ok=True)
        os.makedirs("/tmp/.cache", exist_ok=True)
    except OSError:
        pass
    start = time.monotonic()
    out_buf = bytearray()
    err_buf = bytearray()
    out_meta = {"truncated": False}
    err_meta = {"truncated": False}
    try:
        proc = subprocess.Popen(
            command,
            cwd=PROJECT_MOUNT,
            env=dict(FIXED_ENV),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        result = _error_result("could not execute guest command: %s" % exc)
        result["exit_code"] = 127
        result["duration_ms"] = int((time.monotonic() - start) * 1000)
        return result
    out_thread = threading.Thread(
        target=_drain, args=(proc.stdout, out_limit, out_buf, out_meta), daemon=True
    )
    err_thread = threading.Thread(
        target=_drain, args=(proc.stderr, err_limit, err_buf, err_meta), daemon=True
    )
    out_thread.start()
    err_thread.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    out_thread.join(timeout=5)
    err_thread.join(timeout=5)
    duration_ms = int((time.monotonic() - start) * 1000)
    return {
        "exit_code": None if timed_out else proc.returncode,
        "timed_out": timed_out,
        "stdout": bytes(out_buf).decode("utf-8", errors="replace"),
        "stderr": bytes(err_buf).decode("utf-8", errors="replace"),
        "stdout_truncated": bool(out_meta["truncated"]),
        "stderr_truncated": bool(err_meta["truncated"]),
        "duration_ms": duration_ms,
        "timed_out_phase": "guest_run" if timed_out else None,
    }


def main():
    ok_env, err_env = _mount_share("env", ENV_MOUNT)
    if not ok_env:
        print("guardian guest agent: could not mount env share: %s" % err_env, file=sys.stderr)
        return 1
    ok_project, err_project = _mount_share("project", PROJECT_MOUNT)
    if not ok_project:
        _write_result(_error_result("could not mount project share: %s" % err_project))
        _poweroff()
        return 0
    deadline = time.monotonic() + JOB_WAIT_SECONDS
    job = None
    while time.monotonic() < deadline:
        if os.path.exists(JOB_PATH):
            try:
                with open(JOB_PATH, "rb") as handle:
                    raw = handle.read(65536)
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict):
                    job = parsed
                    break
            except (OSError, ValueError, UnicodeError):
                pass
        time.sleep(0.05)
    if job is None:
        _write_result(_error_result("guest job request was not received"))
        _poweroff()
        return 0
    sinkhole = job.get("sinkhole")
    if sinkhole is not None:
        try:
            _setup_sinkhole_network(sinkhole)
        except Exception as exc:
            _write_result(_error_result("guest sinkhole network setup failed: %s" % exc))
            _poweroff()
            return 0
    result = _run_command(job)
    _write_result(result)
    _poweroff()
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def _require_path(value: Any, field: str) -> Path:
    if isinstance(value, os.PathLike):
        text = os.fspath(value)
    elif isinstance(value, str):
        text = value
    else:
        raise GuestAgentError(f"{field} must be a filesystem path")
    if not isinstance(text, str) or not text or any(ch in text for ch in ("\x00", "\n", "\r")):
        raise GuestAgentError(f"{field} must be a non-empty safe path")
    if not os.path.isabs(text):
        raise GuestAgentError(f"{field} must be an absolute path")
    return Path(text)


def _validate_tool(path: Any, field: str) -> str:
    text = str(_require_path(path, field))
    if not os.path.isfile(text) or not os.access(text, os.X_OK):
        raise GuestAgentError(f"{field} is not an installed executable")
    return text


def build_nocloud_user_data(script: str = GUEST_AGENT_SCRIPT) -> str:
    if not isinstance(script, str) or not script.strip():
        raise GuestAgentError("guest agent script must be non-empty text")
    indented = "\n".join(("      " + line) if line else "" for line in script.splitlines())
    return (
        "#cloud-config\n"
        "network:\n"
        "  config: disabled\n"
        "write_files:\n"
        f"  - path: {GUEST_AGENT_PATH}\n"
        "    permissions: '0755'\n"
        "    content: |\n"
        f"{indented}\n"
        "runcmd:\n"
        "  - [ python3, /usr/local/bin/guardian-guest-agent.py ]\n"
    )


def build_nocloud_meta_data(instance_id: str | None = None) -> str:
    ident = instance_id or ("guardian-review-guest-" + uuid.uuid4().hex[:12])
    if not isinstance(ident, str) or not ident or any(ch in ident for ch in "\x00\r\n"):
        raise GuestAgentError("invalid cloud-init instance id")
    return f"instance-id: {ident}\nlocal-hostname: guardian-review-guest\n"


def build_nocloud_seed_iso(
    output_path: Any,
    *,
    mkisofs_path: Any = DEFAULT_MKISOFS_PATH,
    command_timeout: float = 30.0,
    user_data: str | None = None,
    meta_data: str | None = None,
) -> Path:
    """Build a NoCloud seed ISO with the fixed guest agent via mkisofs."""
    output = _require_path(output_path, "seed ISO output")
    parent = output.parent
    try:
        parent_info = os.lstat(parent)
    except OSError as exc:
        raise GuestAgentError("seed output directory does not exist") from exc
    if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise GuestAgentError("seed output directory must be a real directory")
    if isinstance(command_timeout, bool) or not isinstance(command_timeout, (int, float)) or command_timeout <= 0:
        raise GuestAgentError("command_timeout must be a positive number")
    tool = _validate_tool(mkisofs_path, "mkisofs executable")
    user_text = build_nocloud_user_data() if user_data is None else user_data
    meta_text = build_nocloud_meta_data() if meta_data is None else meta_data
    if not isinstance(user_text, str) or not isinstance(meta_text, str):
        raise GuestAgentError("seed metadata must be text")

    workspace = Path(parent) / f".guardian-seed-{uuid.uuid4().hex}"
    try:
        os.mkdir(workspace, 0o700)
        for name, text in (("user-data", user_text), ("meta-data", meta_text)):
            path = workspace / name
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
        if output.exists() or output.is_symlink():
            raise GuestAgentError("seed ISO output already exists")
        try:
            result = subprocess.run(
                [
                    tool,
                    "-quiet",
                    "-output",
                    str(output),
                    "-volid",
                    "cidata",
                    "-joliet",
                    "-rock",
                    "user-data",
                    "meta-data",
                ],
                cwd=workspace,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=float(command_timeout),
                check=False,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
        except subprocess.TimeoutExpired as exc:
            raise GuestAgentError("mkisofs timed out while building the seed ISO") from exc
        except OSError as exc:
            raise GuestAgentError("could not start mkisofs") from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            message = detail[-1][:200] if detail else "unknown error"
            raise GuestAgentError(f"mkisofs failed: {message}")
        try:
            info = os.lstat(output)
        except OSError as exc:
            raise GuestAgentError("mkisofs did not produce the seed ISO") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
            raise GuestAgentError("mkisofs produced an invalid seed ISO")
        try:
            os.chmod(output, 0o400)
        except OSError:
            pass
        return output
    finally:
        for name in ("user-data", "meta-data"):
            try:
                os.unlink(workspace / name)
            except OSError:
                pass
        try:
            os.rmdir(workspace)
        except OSError:
            pass


def _check_directory(path: Path, field: str) -> Path:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise GuestAgentError(f"{field} does not exist") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise GuestAgentError(f"{field} must be a real directory")
    return path


def _write_private_file(path: Path, payload: bytes) -> None:
    temp = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(temp, flags, 0o600)
    except OSError as exc:
        raise GuestAgentError("could not create guest job file") from exc
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise GuestAgentError("could not write guest job file")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(temp, path)
    except OSError as exc:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise GuestAgentError("could not publish guest job file") from exc


def _read_bounded_result(path: Path, max_bytes: int) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise GuestAgentError("could not open guest result file") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise GuestAgentError("guest result file must be a regular file")
        if info.st_size > max_bytes:
            raise GuestAgentError("guest result file exceeds the bounded size limit")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise GuestAgentError("guest result file exceeds the bounded size limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        parsed = json.loads(b"".join(chunks).decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise GuestAgentError("guest result file is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise GuestAgentError("guest result must be a JSON object")
    return parsed


def _safe_unlink(path: Path) -> None:
    try:
        info = os.lstat(path)
    except OSError:
        return
    if stat.S_ISDIR(info.st_mode):
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def _sinkhole_guest_config(spec: Any) -> dict[str, Any] | None:
    if getattr(spec, "sinkhole_port", None) is None:
        return None
    try:
        vm_runtime = importlib.import_module("guardian_vm_runtime")
    except Exception:
        platform_root = Path(__file__).resolve().parents[2]
        candidate = platform_root / "vm_runtime"
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
        try:
            vm_runtime = importlib.import_module("guardian_vm_runtime")
        except Exception as exc:  # noqa: BLE001
            raise GuestAgentError("guardian_vm_runtime sinkhole constants unavailable") from exc
    try:
        return {
            "hostname": vm_runtime.SINKHOLE_GUEST_HOST,
            "ip": vm_runtime.SINKHOLE_GUEST_IP,
            "port": vm_runtime.SINKHOLE_GUEST_PORT,
        }
    except AttributeError as exc:
        raise GuestAgentError("guardian_vm_runtime sinkhole constants unavailable") from exc


class CloudInitGuestRunner:
    """GuestRunner implementation using a NoCloud cloud-init seed and 9p jobs.

    The seed ISO carries only the fixed agent script. Each ``run`` writes a job
    JSON into the VM's writable output share, waits for the agent's bounded
    result JSON, removes both control files before returning, and relies on the
    agent powering the guest off.
    """

    def __init__(
        self,
        *,
        mkisofs_path: Any = DEFAULT_MKISOFS_PATH,
        boot_timeout: float = DEFAULT_GUEST_BOOT_TIMEOUT,
        result_grace: float = DEFAULT_RESULT_GRACE,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> None:
        if (
            isinstance(boot_timeout, bool)
            or not isinstance(boot_timeout, (int, float))
            or not 0 < float(boot_timeout) <= 600
        ):
            raise GuestAgentError("boot_timeout must be between 0 and 600 seconds")
        if (
            isinstance(result_grace, bool)
            or not isinstance(result_grace, (int, float))
            or not 0 <= float(result_grace) <= 120
        ):
            raise GuestAgentError("result_grace must be between 0 and 120 seconds")
        if (
            isinstance(poll_interval, bool)
            or not isinstance(poll_interval, (int, float))
            or not 0 < float(poll_interval) <= 5
        ):
            raise GuestAgentError("poll_interval must be between 0 and 5 seconds")
        self.mkisofs_path = _validate_tool(mkisofs_path, "mkisofs executable")
        self.boot_timeout = float(boot_timeout)
        self.result_grace = float(result_grace)
        self.poll_interval = float(poll_interval)

    def prepare_seed_iso(self, prepared: Any, job: Any) -> Path:
        root = Path(getattr(prepared, "root"))
        _check_directory(root, "prepared workspace root")
        output = root / "guardian-nocloud-seed.iso"
        return build_nocloud_seed_iso(
            output,
            mkisofs_path=self.mkisofs_path,
            command_timeout=30.0,
        )

    def _build_job_payload(
        self,
        spec: Any,
        job: Any,
        *,
        stdout_limit: int,
        stderr_limit: int,
    ) -> dict[str, Any]:
        job.validated()
        return {
            "command": list(job.command),
            "timeout_seconds": float(job.timeout_seconds),
            "stdout_limit": int(stdout_limit),
            "stderr_limit": int(stderr_limit),
            "sinkhole": _sinkhole_guest_config(spec),
        }

    def run(
        self,
        spec: Any,
        job: Any,
        *,
        stdout_limit: int,
        stderr_limit: int,
    ) -> dict[str, Any]:
        env_dir = _check_directory(_require_path(spec.env_dir, "VM env directory"), "VM env directory")
        job_path = env_dir / GUEST_JOB_FILE
        result_path = env_dir / GUEST_RESULT_FILE
        result_temp = env_dir / GUEST_RESULT_TEMP
        payload = json.dumps(
            self._build_job_payload(
                spec,
                job,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
            ),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > MAX_JOB_BYTES:
            raise GuestAgentError("guest job payload is too large")
        _safe_unlink(job_path)
        _safe_unlink(result_path)
        _safe_unlink(result_temp)
        deadline = time.monotonic() + self.boot_timeout + float(job.timeout_seconds) + self.result_grace
        try:
            _write_private_file(job_path, payload)
            while True:
                try:
                    info = os.lstat(result_path)
                except FileNotFoundError:
                    info = None
                except OSError as exc:
                    raise GuestAgentError("could not inspect guest result path") from exc
                if info is not None:
                    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                        raise GuestAgentError("guest result path is not a regular file")
                    return _read_bounded_result(result_path, MAX_RESULT_BYTES)
                if time.monotonic() >= deadline:
                    raise GuestAgentError(
                        "guest agent did not produce a result within the boot/command "
                        "time budget"
                    )
                time.sleep(self.poll_interval)
        finally:
            _safe_unlink(job_path)
            _safe_unlink(result_path)
            _safe_unlink(result_temp)


__all__ = [
    "CloudInitGuestRunner",
    "DEFAULT_GUEST_BOOT_TIMEOUT",
    "GUEST_AGENT_PATH",
    "GUEST_AGENT_SCRIPT",
    "GUEST_JOB_FILE",
    "GUEST_RESULT_FILE",
    "GuestAgentError",
    "build_nocloud_meta_data",
    "build_nocloud_seed_iso",
    "build_nocloud_user_data",
]
