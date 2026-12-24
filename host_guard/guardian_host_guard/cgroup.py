"""Kernel cgroup v2 / systemd user scope enforcement primitives."""

from __future__ import annotations

import copy
import math
import os
import re
import shutil
import stat
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Sequence

from .errors import (
    CgroupControlError,
    CgroupError,
    CgroupUnavailableError,
    ValidationError,
)
from .fs import validate_public_id
from .limits import CPU_PERIOD_USEC, CgroupLimits

DEFAULT_SYSTEMD_RUN = Path("/usr/bin/systemd-run")
DEFAULT_SYSTEMCTL = Path("/usr/bin/systemctl")
DEFAULT_CGROUP_MOUNT = Path("/sys/fs/cgroup")
DEFAULT_PROC_CGROUP = Path("/proc/self/cgroup")
DEFAULT_PROC_ROOT = Path("/proc")
REQUIRED_CONTROLLERS = ("cpu", "memory", "pids")

_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(service|scope)$")
_DURATION_TOKEN_RE = re.compile(
    r"([0-9]+(?:\.[0-9]+)?)\s*(us|ms|s|sec|second|seconds|min|minute|minutes|h|hr|hour|hours)"
)
_ALLOWED_ENV = {
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "DBUS_SESSION_BUS_ADDRESS",
    "SYSTEMD_BUS_ADDRESS",
    "SYSTEMD_USER_UNIT",
    "SYSTEMD_LOG_COLOR",
}


class CgroupFS:
    """Real filesystem operations for delegated cgroup v2 files.

    Writes and reads use O_NOFOLLOW and validate that the target is a regular
    file inside the user-owned delegated subtree.  Tests inject a duck-typed
    fake with the same methods.
    """

    def lexists(self, path: Path) -> bool:
        return os.path.lexists(path)

    def is_symlink(self, path: Path) -> bool:
        try:
            return stat.S_ISLNK(os.lstat(path).st_mode)
        except OSError:
            return False

    def is_dir(self, path: Path) -> bool:
        try:
            return stat.S_ISDIR(os.lstat(path).st_mode)
        except OSError:
            return False

    def owner_uid(self, path: Path) -> int | None:
        try:
            return os.lstat(path).st_uid
        except OSError:
            return None

    def is_writable(self, path: Path) -> bool:
        return os.access(path, os.W_OK | os.X_OK)

    def mkdir(self, path: Path) -> None:
        os.mkdir(path, 0o700)

    def rmdir(self, path: Path) -> None:
        os.rmdir(path)

    def read(self, path: Path) -> str | None:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError(f"Not a regular cgroup file: {path}")
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                return handle.read()
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def write(self, path: Path, data: str) -> None:
        payload = data.encode("utf-8")
        flags = os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_TRUNC"):
            flags |= os.O_TRUNC
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError(f"Not a regular cgroup file: {path}")
            offset = 0
            while offset < len(payload):
                offset += os.write(fd, payload[offset:])
        finally:
            os.close(fd)


@dataclass(frozen=True)
class ScopeStatus:
    public_id: str
    backend: str
    unit: str | None
    active: bool
    state: str
    cgroup_path: str | None
    limits: dict[str, object]
    timer_enforced: bool
    details: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["limits"] = copy.deepcopy(self.limits)
        data["details"] = copy.deepcopy(self.details)
        return data


def workspace_unit_name(public_id: str) -> str:
    public_id = validate_public_id(public_id)
    unit = f"guardian-workspace-{public_id}.service"
    if len(unit) > 255:
        raise ValidationError("Workspace unit name is too long.")
    return unit


def validate_command_argv(command: object) -> list[str]:
    if isinstance(command, (str, bytes)) or command is None:
        raise ValidationError("command must be a non-empty sequence of strings.")
    try:
        argv = list(command)  # type: ignore[arg-type]
    except TypeError as exc:
        raise ValidationError("command must be a non-empty sequence of strings.") from exc
    if not argv:
        raise ValidationError("command must not be empty.")
    result: list[str] = []
    for index, item in enumerate(argv):
        if not isinstance(item, str) or "\x00" in item:
            raise ValidationError("command entries must be strings without NUL bytes.")
        if index == 0 and not item:
            raise ValidationError("command executable must not be empty.")
        result.append(item)
    return result


def validate_unit_name(unit: object, *, scope: bool = False) -> str:
    if not isinstance(unit, str) or not _UNIT_RE.fullmatch(unit) or ".." in unit:
        raise ValidationError(
            "Unit name must match [A-Za-z0-9][A-Za-z0-9._-]*.(service|scope)."
        )
    expected_suffix = ".scope" if scope else ".service"
    if not unit.endswith(expected_suffix):
        raise ValidationError(f"Unit name for scope={scope} must end with {expected_suffix}.")
    return unit


def _validate_abs_path_text(value: object, *, field: str) -> str:
    if not isinstance(value, (str, os.PathLike)):
        raise ValidationError(f"{field} must be an absolute path.")
    text = os.fspath(value)
    if not isinstance(text, str) or not text or "\x00" in text or not text.startswith("/"):
        raise ValidationError(f"{field} must be an absolute path without NUL bytes.")
    return text


def build_systemd_run_argv(
    command: Sequence[str],
    *,
    unit: str | None = None,
    limits: CgroupLimits,
    scope: bool = False,
    wait: bool = False,
    collect: bool = True,
    systemd_run_path: str | os.PathLike[str] = DEFAULT_SYSTEMD_RUN,
    working_directory: str | os.PathLike[str] | None = None,
) -> list[str]:
    """Pure argv builder for a rootless systemd user transient unit/scope.

    No shell is involved; the command is placed after ``--`` as separate argv
    elements and cannot inject systemd-run options or shell syntax.
    """

    if not isinstance(limits, CgroupLimits):
        raise ValidationError("limits must be a CgroupLimits instance.")
    if not isinstance(scope, bool) or not isinstance(wait, bool) or not isinstance(collect, bool):
        raise ValidationError("scope, wait and collect must be booleans.")
    if scope and wait:
        raise ValidationError("--wait may not be combined with --scope.")
    argv = [_validate_abs_path_text(systemd_run_path, field="systemd_run_path"), "--user"]
    if scope:
        argv.append("--scope")
    if unit is not None:
        argv.append(f"--unit={validate_unit_name(unit, scope=scope)}")
    for prop in limits.systemd_properties():
        if "\x00" in prop:
            raise ValidationError("Invalid NUL in systemd property.")
        argv.append(f"--property={prop}")
    if collect:
        argv.append("--collect")
    if wait:
        argv.append("--wait")
    if working_directory is not None:
        argv.append(
            "--working-directory="
            + _validate_abs_path_text(working_directory, field="working_directory")
        )
    argv.append("--")
    argv.extend(validate_command_argv(command))
    return argv


def _parse_systemd_duration_us(value: object) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"infinity", "0", "0s", "max"}:
        return None
    matches = list(_DURATION_TOKEN_RE.finditer(text))
    if not matches:
        return None
    units = {
        "us": 1.0,
        "ms": 1_000.0,
        "s": 1_000_000.0,
        "sec": 1_000_000.0,
        "second": 1_000_000.0,
        "seconds": 1_000_000.0,
        "min": 60_000_000.0,
        "minute": 60_000_000.0,
        "minutes": 60_000_000.0,
        "h": 3_600_000_000.0,
        "hr": 3_600_000_000.0,
        "hour": 3_600_000_000.0,
        "hours": 3_600_000_000.0,
    }
    total = 0.0
    remainder = text
    for match in matches:
        number = float(match.group(1))
        total += number * units[match.group(2)]
        remainder = remainder.replace(match.group(0), " ", 1)
    if remainder.strip():
        return None
    return int(round(total))


def _parse_systemd_bytes(value: object) -> int | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text or text in {"infinity", "max"}:
        return None
    try:
        number = int(text)
    except ValueError:
        return None
    if number < 0:
        return None
    return number


def _parse_systemd_int(value: object) -> int | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text or text in {"infinity", "max"}:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _parse_systemd_limits(properties: dict[str, str]) -> dict[str, object]:
    cpu_usec = _parse_systemd_duration_us(properties.get("CPUQuotaPerSecUSec"))
    cpu_quota_percent = (
        int(round(cpu_usec * 100 / 1_000_000)) if cpu_usec is not None else None
    )
    runtime_usec = _parse_systemd_duration_us(properties.get("RuntimeMaxUSec"))
    runtime_sec: int | float | None
    if runtime_usec is None:
        runtime_sec = None
    elif runtime_usec % 1_000_000 == 0:
        runtime_sec = runtime_usec // 1_000_000
    else:
        runtime_sec = runtime_usec / 1_000_000
    return {
        "cpu_quota_percent": cpu_quota_percent,
        "memory_max_bytes": _parse_systemd_bytes(properties.get("MemoryMax")),
        "memory_swap_max_bytes": _parse_systemd_bytes(properties.get("MemorySwapMax")),
        "pids_max": _parse_systemd_int(properties.get("TasksMax")),
        "runtime_sec": runtime_sec,
    }


def _detail_from_result(result: subprocess.CompletedProcess[str]) -> str:
    combined = (result.stderr or "") + "\n" + (result.stdout or "")
    lines = [line.strip() for line in combined.splitlines() if line.strip()]
    return lines[-1][:300] if lines else "no error detail"


class CgroupGuard:
    """Manage per-workspace kernel resource bounds via systemd or cgroup v2.

    Backend selection is lazy and fail-closed:

    * ``systemd`` uses transient user units named
      ``guardian-workspace-<public_id>.service`` with MemoryMax, MemorySwapMax,
      CPUQuota, TasksMax and RuntimeMaxSec.
    * ``cgroup`` creates ``guardian-workspace-<public_id>`` inside a writable
      delegated cgroup v2 subtree and writes memory.max, memory.swap.max (when
      present), cpu.max and pids.max.  The direct backend has no kernel timer;
      RuntimeMaxSec is only enforced by the systemd backend.  If no safe
      backend is available, operations fail closed.
    """

    def __init__(
        self,
        *,
        backend: str = "auto",
        systemd_run_path: Path | str = DEFAULT_SYSTEMD_RUN,
        systemctl_path: Path | str = DEFAULT_SYSTEMCTL,
        cgroup_root: Path | str | None = None,
        cgroup_mount: Path | str = DEFAULT_CGROUP_MOUNT,
        proc_cgroup: Path | str = DEFAULT_PROC_CGROUP,
        proc_root: Path | str = DEFAULT_PROC_ROOT,
        command_timeout: float = 15.0,
        sleep_path: Path | str | None = None,
        fs: CgroupFS | None = None,
        euid: int | None = None,
    ) -> None:
        if backend not in {"auto", "systemd", "cgroup"}:
            raise ValidationError("backend must be 'auto', 'systemd' or 'cgroup'.")
        self.configured_backend = backend
        self.systemd_run_path = Path(
            _validate_abs_path_text(systemd_run_path, field="systemd_run_path")
        )
        self.systemctl_path = Path(
            _validate_abs_path_text(systemctl_path, field="systemctl_path")
        )
        self.cgroup_root = (
            None
            if cgroup_root is None
            else Path(_validate_abs_path_text(cgroup_root, field="cgroup_root"))
        )
        self.cgroup_mount = Path(
            _validate_abs_path_text(cgroup_mount, field="cgroup_mount")
        )
        self.proc_cgroup = Path(
            _validate_abs_path_text(proc_cgroup, field="proc_cgroup")
        )
        self.proc_root = Path(_validate_abs_path_text(proc_root, field="proc_root"))
        if (
            isinstance(command_timeout, bool)
            or not isinstance(command_timeout, (int, float))
            or not math.isfinite(command_timeout)
            or command_timeout <= 0
        ):
            raise ValidationError("command_timeout must be a positive finite number.")
        self.command_timeout = float(command_timeout)
        self._sleep_path_override = (
            None
            if sleep_path is None
            else Path(_validate_abs_path_text(sleep_path, field="sleep_path"))
        )
        self._fs = fs if fs is not None else CgroupFS()
        self._euid = os.geteuid() if euid is None else euid
        self._backend_resolved: str | None = None
        self._direct_root_resolved: Path | None = None
        self._spawned: dict[int, subprocess.Popen] = {}

    @property
    def fs(self) -> CgroupFS:
        return self._fs

    def _environment(self) -> dict[str, str]:
        env = {
            key: value for key, value in os.environ.items() if key in _ALLOWED_ENV
        }
        env.setdefault("PATH", "/usr/bin:/bin")
        env["LC_ALL"] = "C"
        return env

    def _tool_ok(self, path: Path) -> bool:
        try:
            return path.is_absolute() and path.is_file() and os.access(path, os.X_OK)
        except OSError:
            return False

    def _run_command(
        self,
        argv: list[str],
        *,
        timeout: float | None = None,
        check: bool = False,
        operation: str = "command",
    ) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=self.command_timeout if timeout is None else timeout,
                check=False,
                env=self._environment(),
            )
        except subprocess.TimeoutExpired as exc:
            raise CgroupControlError(f"{operation} timed out.") from exc
        except OSError as exc:
            raise CgroupControlError(f"Could not execute {operation}: {exc}") from exc
        if check and result.returncode != 0:
            raise CgroupControlError(
                f"{operation} failed: {_detail_from_result(result)}"
            )
        return result

    def _systemctl(
        self,
        *args: str,
        check: bool = True,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if not self._tool_ok(self.systemctl_path):
            raise CgroupUnavailableError(
                f"systemctl is not installed or not executable: {self.systemctl_path}"
            )
        argv = [str(self.systemctl_path), "--user", *args]
        return self._run_command(
            argv,
            timeout=timeout,
            check=check,
            operation="systemctl --user " + (args[0] if args else ""),
        )

    def _systemd_available(self) -> tuple[bool, str]:
        if not self._tool_ok(self.systemd_run_path):
            return False, f"systemd-run executable unavailable: {self.systemd_run_path}"
        if not self._tool_ok(self.systemctl_path):
            return False, f"systemctl executable unavailable: {self.systemctl_path}"
        try:
            result = self._systemctl("show-environment", check=False, timeout=5.0)
        except CgroupControlError as exc:
            return False, str(exc)
        if result.returncode != 0:
            return False, f"systemd user manager probe failed: {_detail_from_result(result)}"
        return True, ""

    def _discover_cgroup_root(self) -> Path:
        mount = self.cgroup_mount
        try:
            mount_controllers = (
                mount / "cgroup.controllers"
            ).read_text(encoding="ascii")
        except (OSError, UnicodeError) as exc:
            raise CgroupUnavailableError(
                f"cgroup v2 mount controllers are not readable at {mount}: {exc}"
            ) from exc
        del mount_controllers  # mount presence validated; subtree checked at root.
        try:
            proc_text = self.proc_cgroup.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise CgroupUnavailableError(
                f"Could not read {self.proc_cgroup}: {exc}"
            ) from exc
        relative = None
        for line in proc_text.splitlines():
            if line.startswith("0::"):
                relative = line[3:].strip()
                break
        if relative is None or not relative.startswith("/"):
            raise CgroupUnavailableError("Could not determine cgroup v2 path from /proc/self/cgroup.")
        normalized = os.path.normpath(relative)
        if normalized.startswith(".."):
            raise CgroupUnavailableError("Unsafe cgroup v2 path in /proc/self/cgroup.")
        current = Path(os.path.normpath(str(mount / normalized.lstrip("/"))))
        try:
            current.relative_to(mount)
        except ValueError as exc:
            raise CgroupUnavailableError("Current cgroup path is outside the cgroup mount.") from exc
        candidate: Path | None = None
        probe = current
        while probe != mount and probe != probe.parent:
            if self._fs.lexists(probe) and self._fs.is_dir(probe):
                if (
                    not self._fs.is_symlink(probe)
                    and self._fs.owner_uid(probe) == self._euid
                    and self._fs.is_writable(probe)
                    and self._fs.lexists(probe / "cgroup.controllers")
                ):
                    candidate = probe
            probe = probe.parent
        if candidate is None:
            raise CgroupUnavailableError(
                f"No user-owned writable delegated cgroup v2 subtree found below {mount}."
            )
        return candidate

    def _check_direct_root(self) -> Path:
        root = self.cgroup_root if self.cgroup_root is not None else self._discover_cgroup_root()
        if not self._fs.lexists(root):
            raise CgroupUnavailableError(f"cgroup root does not exist: {root}")
        if self._fs.is_symlink(root) or not self._fs.is_dir(root):
            raise CgroupUnavailableError(f"cgroup root must be a real directory: {root}")
        if self._fs.owner_uid(root) != self._euid:
            raise CgroupUnavailableError(
                f"cgroup root is not owned by the current user: {root}"
            )
        if not self._fs.is_writable(root):
            raise CgroupUnavailableError(
                f"cgroup root is not writable by the current user: {root}"
            )
        controllers_raw = self._fs.read(root / "cgroup.controllers")
        if controllers_raw is None:
            raise CgroupUnavailableError(
                f"cgroup v2 controllers are unavailable at {root}: not a cgroup v2 root."
            )
        controllers = set(controllers_raw.split())
        missing = [name for name in REQUIRED_CONTROLLERS if name not in controllers]
        if missing:
            raise CgroupUnavailableError(
                f"Delegated cgroup subtree {root} lacks controllers: {', '.join(missing)}."
            )
        enabled_raw = self._fs.read(root / "cgroup.subtree_control")
        enabled = {item.lstrip("+") for item in (enabled_raw or "").split()}
        missing_enabled = [
            name for name in REQUIRED_CONTROLLERS if name not in enabled
        ]
        if missing_enabled:
            if not self._fs.is_writable(root / "cgroup.subtree_control"):
                raise CgroupUnavailableError(
                    f"Controllers {', '.join(missing_enabled)} are not enabled in {root} "
                    "and subtree_control is not writable."
                )
            try:
                self._fs.write(
                    root / "cgroup.subtree_control",
                    " ".join(f"+{name}" for name in missing_enabled) + "\n",
                )
            except OSError as exc:
                raise CgroupUnavailableError(
                    f"Could not enable cgroup controllers in {root}: {exc}"
                ) from exc
            enabled = {
                item.lstrip("+")
                for item in (self._fs.read(root / "cgroup.subtree_control") or "").split()
            }
            missing_enabled = [
                name for name in REQUIRED_CONTROLLERS if name not in enabled
            ]
            if missing_enabled:
                raise CgroupUnavailableError(
                    f"Controllers {', '.join(missing_enabled)} could not be enabled in {root}."
                )
        return root

    def _resolve_backend(self) -> str:
        if self._backend_resolved is not None:
            return self._backend_resolved
        if self.configured_backend == "systemd":
            ok, reason = self._systemd_available()
            if not ok:
                raise CgroupUnavailableError(reason)
            self._backend_resolved = "systemd"
        elif self.configured_backend == "cgroup":
            root = self._check_direct_root()
            self._direct_root_resolved = root
            self._backend_resolved = "cgroup"
        else:
            ok, systemd_reason = self._systemd_available()
            if ok:
                self._backend_resolved = "systemd"
            else:
                try:
                    root = self._check_direct_root()
                except CgroupUnavailableError as direct_exc:
                    raise CgroupUnavailableError(
                        "No usable cgroup enforcement backend: "
                        f"systemd user manager unavailable ({systemd_reason}); "
                        f"delegated cgroup v2 unavailable ({direct_exc})."
                    ) from direct_exc
                self._direct_root_resolved = root
                self._backend_resolved = "cgroup"
        return self._backend_resolved

    @property
    def backend(self) -> str:
        return self._resolve_backend()

    def _sleep_path(self) -> Path:
        if self._sleep_path_override is not None:
            if not self._tool_ok(self._sleep_path_override):
                raise CgroupUnavailableError(
                    f"sleep executable is not available: {self._sleep_path_override}"
                )
            return self._sleep_path_override
        candidates = [Path("/usr/bin/sleep"), Path("/bin/sleep")]
        found = shutil.which("sleep")
        if found:
            candidates.append(Path(found))
        for candidate in candidates:
            if self._tool_ok(candidate):
                return candidate
        raise CgroupUnavailableError("sleep executable is required for the workspace holder.")

    # ------------------------------------------------------------- systemd ops

    @staticmethod
    def _same_limits(read_limits: dict[str, object], limits: CgroupLimits) -> bool:
        return (
            read_limits.get("cpu_quota_percent") == limits.cpu_quota_percent
            and read_limits.get("memory_max_bytes") == limits.memory_max_bytes
            and read_limits.get("pids_max") == limits.pids
            and read_limits.get("runtime_sec") == limits.runtime_sec
        )

    def _systemd_status(self, public_id: str) -> ScopeStatus:
        unit = workspace_unit_name(public_id)
        keys = (
            "LoadState",
            "ActiveState",
            "SubState",
            "ControlGroup",
            "MemoryMax",
            "MemorySwapMax",
            "CPUQuotaPerSecUSec",
            "TasksMax",
            "RuntimeMaxUSec",
            "Result",
        )
        args: list[str] = ["show", unit]
        for key in keys:
            args.extend(["-p", key])
        result = self._systemctl(*args, check=False)
        if result.returncode != 0:
            raise CgroupControlError(
                f"systemctl show failed for {unit}: {_detail_from_result(result)}"
            )
        parsed: dict[str, str] = {}
        for line in (result.stdout or "").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                parsed[key.strip()] = value.strip()
        load_state = parsed.get("LoadState") or "not-found"
        active_state = parsed.get("ActiveState") or "inactive"
        sub_state = parsed.get("SubState") or "dead"
        active = load_state != "not-found" and active_state == "active"
        control_group = parsed.get("ControlGroup") or ""
        cgroup_path = None
        if control_group.startswith("/"):
            cgroup_path = str(self.cgroup_mount / control_group.lstrip("/"))
        limits = _parse_systemd_limits(parsed)
        timer_enforced = bool(active and limits.get("runtime_sec") is not None)
        state = "not-found" if load_state == "not-found" else active_state
        return ScopeStatus(
            public_id=public_id,
            backend="systemd",
            unit=unit,
            active=active,
            state=state,
            cgroup_path=cgroup_path,
            limits=limits,
            timer_enforced=timer_enforced,
            details={
                "load_state": load_state,
                "sub_state": sub_state,
                "result": parsed.get("Result"),
                "control_group": control_group,
                "raw": parsed,
            },
        )

    def _systemd_start(
        self,
        public_id: str,
        limits: CgroupLimits,
        command: Sequence[str] | None,
    ) -> ScopeStatus:
        unit = workspace_unit_name(public_id)
        existing = self._systemd_status(public_id)
        if existing.active:
            if self._same_limits(existing.limits, limits):
                return existing
            return self._systemd_update(public_id, limits)
        if existing.state != "not-found":
            self._systemctl("stop", unit, check=False)
            self._systemctl("reset-failed", unit, check=False)
        if not self._tool_ok(self.systemd_run_path):
            raise CgroupUnavailableError(
                f"systemd-run is not installed or not executable: {self.systemd_run_path}"
            )
        cmd = (
            validate_command_argv(command)
            if command is not None
            else [str(self._sleep_path()), "infinity"]
        )
        argv = build_systemd_run_argv(
            cmd,
            unit=unit,
            limits=limits,
            scope=False,
            wait=False,
            collect=True,
            systemd_run_path=self.systemd_run_path,
        )
        try:
            result = self._run_command(
                argv,
                timeout=self.command_timeout,
                operation="systemd-run --user",
            )
        except Exception:
            self._systemctl("stop", unit, check=False)
            self._systemctl("reset-failed", unit, check=False)
            raise
        if result.returncode != 0:
            self._systemctl("stop", unit, check=False)
            self._systemctl("reset-failed", unit, check=False)
            raise CgroupControlError(
                f"systemd-run failed for {unit}: {_detail_from_result(result)}"
            )
        status = self._systemd_status(public_id)
        if not status.active:
            self._systemctl("stop", unit, check=False)
            self._systemctl("reset-failed", unit, check=False)
            raise CgroupControlError(
                f"Workspace unit {unit} did not become active after start "
                f"(state={status.state})."
            )
        return status

    def _systemd_update(self, public_id: str, limits: CgroupLimits) -> ScopeStatus:
        unit = workspace_unit_name(public_id)
        status = self._systemd_status(public_id)
        if not status.active:
            raise CgroupControlError(
                f"Workspace unit {unit} is not active (state={status.state}); cannot update."
            )
        if status.limits.get("runtime_sec") != limits.runtime_sec:
            raise CgroupControlError(
                "RuntimeMaxSec is immutable on an existing systemd user unit; "
                "cleanup and prepare the workspace again to change its timer."
            )
        result = self._systemctl(
            "set-property",
            unit,
            f"MemoryMax={limits.memory_max_bytes}",
            "MemorySwapMax=0",
            f"CPUQuota={limits.cpu_quota_percent}%",
            f"TasksMax={limits.pids}",
            check=False,
        )
        if result.returncode != 0:
            self._systemctl("stop", unit, check=False)
            self._systemctl("reset-failed", unit, check=False)
            raise CgroupControlError(
                f"systemctl set-property failed for {unit}: {_detail_from_result(result)}; "
                "workspace unit stopped to fail closed."
            )
        updated = self._systemd_status(public_id)
        if not updated.active or not self._same_limits(updated.limits, limits):
            self._systemctl("stop", unit, check=False)
            self._systemctl("reset-failed", unit, check=False)
            raise CgroupControlError(
                f"Updated limits for {unit} were not verified; workspace unit stopped."
            )
        return updated

    def _validate_pid(self, pid: object) -> int:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            raise ValidationError("pid must be an integer greater than 1.")
        if pid == os.getpid():
            raise ValidationError("Refusing to attach the current guard process to a workspace cgroup.")
        proc_entry = self.proc_root / str(pid)
        try:
            if not proc_entry.is_dir():
                raise CgroupControlError(f"PID {pid} does not exist.")
        except OSError as exc:
            raise CgroupControlError(f"Could not verify PID {pid}: {exc}") from exc
        return pid

    def _systemd_attach(self, public_id: str, pid: int) -> ScopeStatus:
        status = self._systemd_status(public_id)
        if not status.active:
            raise CgroupControlError(
                f"Workspace unit {workspace_unit_name(public_id)} is not active."
            )
        control_group = status.details.get("control_group")
        if not isinstance(control_group, str) or not control_group.startswith("/"):
            raise CgroupControlError("Workspace unit has no verified control group path.")
        segments = [part for part in control_group.split("/") if part]
        if any(part in {".", ".."} for part in segments):
            raise CgroupControlError("Unsafe control group path reported by systemd.")
        cgroup_dir = Path(os.path.normpath(str(self.cgroup_mount / control_group.lstrip("/"))))
        try:
            cgroup_dir.resolve(strict=False).relative_to(self.cgroup_mount.resolve(strict=False))
            Path(os.path.normpath(str(cgroup_dir))).relative_to(self.cgroup_mount)
        except ValueError as exc:
            raise CgroupControlError("Unit control group is outside the cgroup mount.") from exc
        if (
            not self._fs.lexists(cgroup_dir)
            or self._fs.is_symlink(cgroup_dir)
            or not self._fs.is_dir(cgroup_dir)
        ):
            raise CgroupControlError(
                f"Unit cgroup directory is missing or unsafe: {cgroup_dir}"
            )
        procs_file = cgroup_dir / "cgroup.procs"
        try:
            self._fs.write(procs_file, f"{pid}\n")
        except OSError as exc:
            raise CgroupControlError(f"Could not attach PID {pid} to {procs_file}: {exc}") from exc
        contents = self._fs.read(procs_file) or ""
        if str(pid) not in {line.strip() for line in contents.splitlines()}:
            raise CgroupControlError(f"PID {pid} was not present in {procs_file} after attach.")
        return status

    def _systemd_stop(self, public_id: str) -> ScopeStatus:
        unit = workspace_unit_name(public_id)
        status = self._systemd_status(public_id)
        if status.state == "not-found":
            return status
        result = self._systemctl("stop", unit, check=False)
        after = self._systemd_status(public_id)
        if after.active:
            raise CgroupControlError(
                f"Workspace unit {unit} is still active after stop: {_detail_from_result(result)}"
            )
        return after

    def _systemd_cleanup(self, public_id: str) -> ScopeStatus:
        unit = workspace_unit_name(public_id)
        status = self._systemd_status(public_id)
        if status.state != "not-found":
            self._systemctl("stop", unit, check=False)
            self._systemctl("reset-failed", unit, check=False)
        after = self._systemd_status(public_id)
        if after.active:
            raise CgroupControlError(f"Workspace unit {unit} is still active after cleanup.")
        return after

    # -------------------------------------------------------------- direct ops

    def _direct_root(self) -> Path:
        self._resolve_backend()
        if self._direct_root_resolved is None:
            raise CgroupUnavailableError("Delegated cgroup root is not resolved.")
        return self._direct_root_resolved

    def _direct_dir(self, public_id: str) -> Path:
        return self._direct_root() / f"guardian-workspace-{public_id}"

    def _direct_status(self, public_id: str) -> ScopeStatus:
        root = self._direct_root()
        path = self._direct_dir(public_id)
        limits: dict[str, object] = {
            "cpu_quota_percent": None,
            "memory_max_bytes": None,
            "memory_swap_max_bytes": None,
            "pids_max": None,
            "runtime_sec": None,
        }
        if not self._fs.lexists(path):
            return ScopeStatus(
                public_id=public_id,
                backend="cgroup",
                unit=None,
                active=False,
                state="not-found",
                cgroup_path=str(path),
                limits=limits,
                timer_enforced=False,
                details={"cgroup_root": str(root), "timer_supported": False},
            )
        if self._fs.is_symlink(path) or not self._fs.is_dir(path):
            raise CgroupControlError(f"Workspace cgroup path is not a real directory: {path}")
        try:
            memory_raw = self._fs.read(path / "memory.max")
            cpu_raw = self._fs.read(path / "cpu.max")
            pids_raw = self._fs.read(path / "pids.max")
            procs_raw = self._fs.read(path / "cgroup.procs") or ""
            swap_raw = self._fs.read(path / "memory.swap.max")
        except OSError as exc:
            raise CgroupControlError(f"Could not read workspace cgroup files at {path}: {exc}") from exc
        if memory_raw is None or cpu_raw is None or pids_raw is None:
            raise CgroupControlError(
                f"Workspace cgroup {path} is missing required memory.max/cpu.max/pids.max files."
            )
        memory_text = memory_raw.strip()
        cpu_text = cpu_raw.strip()
        pids_text = pids_raw.strip()
        try:
            memory_bytes = (
                None if memory_text == "max" else int(memory_text, 10)
            )
            pids_max = None if pids_text == "max" else int(pids_text, 10)
        except ValueError as exc:
            raise CgroupControlError(
                f"Invalid memory.max/pids.max contents at {path}."
            ) from exc
        if memory_bytes is not None and memory_bytes < 0:
            raise CgroupControlError(f"Invalid memory.max contents at {path}: {memory_text!r}")
        if pids_max is not None and pids_max < 0:
            raise CgroupControlError(f"Invalid pids.max contents at {path}: {pids_text!r}")
        swap_bytes: int | None = None
        if swap_raw is not None and swap_raw.strip() != "max":
            swap_text = swap_raw.strip()
            try:
                swap_bytes = int(swap_text, 10)
            except ValueError as exc:
                raise CgroupControlError(
                    f"Invalid memory.swap.max contents at {path}: {swap_text!r}"
                ) from exc
            if swap_bytes < 0:
                raise CgroupControlError(
                    f"Invalid memory.swap.max contents at {path}: {swap_text!r}"
                )
        cpu_percent: int | None = None
        cpu_parts = cpu_text.split()
        if len(cpu_parts) != 2:
            raise CgroupControlError(f"Unexpected cpu.max contents at {path}: {cpu_text!r}")
        if cpu_parts[0] != "max":
            try:
                quota = int(cpu_parts[0], 10)
                period = int(cpu_parts[1], 10)
            except ValueError as exc:
                raise CgroupControlError(f"Invalid cpu.max contents at {path}: {cpu_text!r}") from exc
            if quota < 0 or period <= 0:
                raise CgroupControlError(f"Invalid cpu.max contents at {path}: {cpu_text!r}")
            cpu_percent = int(round(quota * 100 / period))
        limits = {
            "cpu_quota_percent": cpu_percent,
            "memory_max_bytes": memory_bytes,
            "memory_swap_max_bytes": swap_bytes,
            "pids_max": pids_max,
            "runtime_sec": None,
        }
        pids = [line.strip() for line in procs_raw.splitlines() if line.strip()]
        return ScopeStatus(
            public_id=public_id,
            backend="cgroup",
            unit=None,
            active=True,
            state="active",
            cgroup_path=str(path),
            limits=limits,
            timer_enforced=False,
            details={
                "cgroup_root": str(root),
                "cpu_max": cpu_text,
                "memory_max": memory_text,
                "pids_max": pids_text,
                "member_pids": pids,
                "timer_supported": False,
            },
        )

    def _direct_apply_limits(self, path: Path, limits: CgroupLimits) -> None:
        writes: list[tuple[Path, str]] = [
            (path / "memory.max", f"{limits.memory_max_bytes}\n"),
            (path / "cpu.max", f"{limits.cpu_quota_micros} {CPU_PERIOD_USEC}\n"),
            (path / "pids.max", f"{limits.pids}\n"),
        ]
        swap_path = path / "memory.swap.max"
        if self._fs.lexists(swap_path):
            writes.insert(1, (swap_path, "0\n"))
        for target, value in writes:
            try:
                self._fs.write(target, value)
            except OSError as exc:
                raise CgroupControlError(
                    f"Could not write cgroup limit {target}: {exc}"
                ) from exc

    def _direct_remove_dir(self, path: Path, *, kill: bool) -> None:
        if not self._fs.lexists(path):
            return
        if self._fs.is_symlink(path) or not self._fs.is_dir(path):
            raise CgroupControlError(f"Workspace cgroup path is not a real directory: {path}")
        if kill:
            kill_file = path / "cgroup.kill"
            if self._fs.lexists(kill_file):
                try:
                    self._fs.write(kill_file, "1\n")
                except OSError as exc:
                    raise CgroupControlError(
                        f"Could not kill workspace cgroup processes via {kill_file}: {exc}"
                    ) from exc
        last_error: OSError | None = None
        for _ in range(50):
            try:
                self._fs.rmdir(path)
                return
            except OSError as exc:
                last_error = exc
                if not self._fs.lexists(path):
                    return
                time.sleep(0.02)
        if kill and not self._fs.lexists(path):
            return
        raise CgroupControlError(
            f"Could not remove workspace cgroup {path}: {last_error or 'still populated'}; "
            "refusing to signal unverified PIDs."
        )

    def _reap_spawned(self) -> None:
        still_running: dict[int, subprocess.Popen] = {}
        for pid, proc in list(self._spawned.items()):
            if proc.poll() is None:
                still_running[pid] = proc
            else:
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    still_running[pid] = proc
        self._spawned = still_running

    def _direct_start(
        self,
        public_id: str,
        limits: CgroupLimits,
        command: Sequence[str] | None,
    ) -> ScopeStatus:
        path = self._direct_dir(public_id)
        if self._fs.lexists(path):
            if self._fs.is_symlink(path) or not self._fs.is_dir(path):
                raise CgroupControlError(f"Workspace cgroup path is not a real directory: {path}")
            existed = True
        else:
            try:
                self._fs.mkdir(path)
            except OSError as exc:
                raise CgroupControlError(f"Could not create workspace cgroup {path}: {exc}") from exc
            existed = False
        try:
            self._direct_apply_limits(path, limits)
        except Exception:
            try:
                self._direct_remove_dir(path, kill=True)
            except Exception:
                pass
            raise
        if command is not None:
            argv = validate_command_argv(command)
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    start_new_session=True,
                )
            except OSError as exc:
                try:
                    self._direct_remove_dir(path, kill=True)
                except Exception:
                    pass
                raise CgroupControlError(f"Could not start workspace command: {exc}") from exc
            self._spawned[proc.pid] = proc
            try:
                self._direct_attach(public_id, proc.pid)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
                self._spawned.pop(proc.pid, None)
                try:
                    self._direct_remove_dir(path, kill=True)
                except Exception:
                    pass
                raise
        return self._direct_status(public_id)

    def _direct_attach(self, public_id: str, pid: int) -> ScopeStatus:
        path = self._direct_dir(public_id)
        if not self._fs.lexists(path):
            raise CgroupControlError(f"Workspace cgroup does not exist: {path}")
        if self._fs.is_symlink(path) or not self._fs.is_dir(path):
            raise CgroupControlError(f"Workspace cgroup path is not a real directory: {path}")
        procs_file = path / "cgroup.procs"
        try:
            self._fs.write(procs_file, f"{pid}\n")
        except OSError as exc:
            raise CgroupControlError(f"Could not attach PID {pid} to {procs_file}: {exc}") from exc
        contents = self._fs.read(procs_file) or ""
        if str(pid) not in {line.strip() for line in contents.splitlines()}:
            raise CgroupControlError(f"PID {pid} was not present in {procs_file} after attach.")
        return self._direct_status(public_id)

    def _direct_update(self, public_id: str, limits: CgroupLimits) -> ScopeStatus:
        path = self._direct_dir(public_id)
        if not self._fs.lexists(path):
            raise CgroupControlError(f"Workspace cgroup does not exist: {path}")
        if self._fs.is_symlink(path) or not self._fs.is_dir(path):
            raise CgroupControlError(f"Workspace cgroup path is not a real directory: {path}")
        try:
            self._direct_apply_limits(path, limits)
            status = self._direct_status(public_id)
            if (
                status.limits.get("cpu_quota_percent") != limits.cpu_quota_percent
                or status.limits.get("memory_max_bytes") != limits.memory_max_bytes
                or status.limits.get("pids_max") != limits.pids
            ):
                raise CgroupControlError(
                    f"Updated limits for {public_id} were not verified in cgroup files."
                )
            return status
        except Exception:
            try:
                self._direct_remove_dir(path, kill=True)
            except Exception:
                pass
            raise

    def _direct_stop(self, public_id: str) -> ScopeStatus:
        path = self._direct_dir(public_id)
        if not self._fs.lexists(path):
            return self._direct_status(public_id)
        self._direct_remove_dir(path, kill=True)
        self._reap_spawned()
        return self._direct_status(public_id)

    # ---------------------------------------------------------------- public

    def start(
        self,
        public_id: str,
        limits: CgroupLimits,
        *,
        command: Sequence[str] | None = None,
    ) -> ScopeStatus:
        public_id = validate_public_id(public_id)
        if not isinstance(limits, CgroupLimits):
            raise ValidationError("limits must be a CgroupLimits instance.")
        command_argv = validate_command_argv(command) if command is not None else None
        backend = self._resolve_backend()
        if backend == "systemd":
            return self._systemd_start(public_id, limits, command_argv)
        return self._direct_start(public_id, limits, command_argv)

    def attach(self, public_id: str, pid: int) -> ScopeStatus:
        public_id = validate_public_id(public_id)
        validated_pid = self._validate_pid(pid)
        backend = self._resolve_backend()
        if backend == "systemd":
            return self._systemd_attach(public_id, validated_pid)
        return self._direct_attach(public_id, validated_pid)

    def update(self, public_id: str, limits: CgroupLimits) -> ScopeStatus:
        public_id = validate_public_id(public_id)
        if not isinstance(limits, CgroupLimits):
            raise ValidationError("limits must be a CgroupLimits instance.")
        backend = self._resolve_backend()
        if backend == "systemd":
            return self._systemd_update(public_id, limits)
        return self._direct_update(public_id, limits)

    def status(self, public_id: str) -> ScopeStatus:
        public_id = validate_public_id(public_id)
        backend = self._resolve_backend()
        if backend == "systemd":
            return self._systemd_status(public_id)
        return self._direct_status(public_id)

    def stop(self, public_id: str) -> ScopeStatus:
        public_id = validate_public_id(public_id)
        backend = self._resolve_backend()
        if backend == "systemd":
            return self._systemd_stop(public_id)
        return self._direct_stop(public_id)

    def cleanup(self, public_id: str) -> ScopeStatus:
        public_id = validate_public_id(public_id)
        backend = self._resolve_backend()
        if backend == "systemd":
            return self._systemd_cleanup(public_id)
        return self._direct_stop(public_id)
