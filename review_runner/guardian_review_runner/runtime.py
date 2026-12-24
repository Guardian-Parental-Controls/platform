"""Disposable analysis runtime abstraction and a rootless Podman adapter.

Security posture (prototype, see README):
- Container runs with a fixed set of containment flags only. Callers cannot
  supply extra flags, network modes, volumes or environment variables.
- The adapter refuses to run as root.
- Subprocesses are launched with argv lists (``shell=False``).
- Only a disposable copy of the project and an empty output directory are
  mounted into the container.
- The container is always stopped and removed in a ``finally`` block.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Protocol, Sequence

from .snapshot import SnapshotError, SnapshotLimits, copy_regular_tree

RUNTIME_KIND = "podman-rootless-disposable-prototype"
DEFAULT_IMAGE = "localhost/guardian-review-runner:latest"
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"
CONTAINER_WORKSPACE = "/workspace"
CONTAINER_OUTPUT = "/output"

# Fixed synthetic container environment. No host environment is forwarded.
CONTAINER_ENV: tuple[tuple[str, str], ...] = (
    ("HOME", "/tmp/home"),
    ("USER", "analyst"),
    ("LOGNAME", "analyst"),
    ("TMPDIR", "/tmp"),
    ("XDG_CONFIG_HOME", "/tmp/.config"),
    ("XDG_CACHE_HOME", "/tmp/.cache"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    # Clearly synthetic placeholder credentials for exercise code.
    ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
    ("AWS_SECRET_ACCESS_KEY", "placeholder-not-a-real-secret"),
    ("GITHUB_TOKEN", "synthetic-placeholder-token"),
    ("GUARDIAN_SYNTHETIC_ENV", "1"),
)


class RuntimeValidationError(ValueError):
    """Raised when a runtime request violates the containment contract."""


class RuntimeUnavailable(RuntimeError):
    """Raised when the container engine cannot be started."""


@dataclass(frozen=True)
class ContainerLimits:
    pids_limit: int = 64
    memory_mb: int = 256
    cpus: float = 1.0
    tmpfs_mb: int = 16
    run_tmpfs_mb: int = 4

    def validated(self) -> "ContainerLimits":
        if not isinstance(self.pids_limit, int) or isinstance(self.pids_limit, bool):
            raise RuntimeValidationError("pids_limit must be an integer")
        if not 1 <= self.pids_limit <= 512:
            raise RuntimeValidationError("pids_limit must be between 1 and 512")
        if not isinstance(self.memory_mb, int) or isinstance(self.memory_mb, bool):
            raise RuntimeValidationError("memory_mb must be an integer")
        if not 32 <= self.memory_mb <= 2048:
            raise RuntimeValidationError("memory_mb must be between 32 and 2048")
        if isinstance(self.cpus, bool) or not isinstance(self.cpus, (int, float)):
            raise RuntimeValidationError("cpus must be a number")
        if not 0.1 <= float(self.cpus) <= 4.0:
            raise RuntimeValidationError("cpus must be between 0.1 and 4.0")
        if not isinstance(self.tmpfs_mb, int) or isinstance(self.tmpfs_mb, bool):
            raise RuntimeValidationError("tmpfs_mb must be an integer")
        if not 1 <= self.tmpfs_mb <= 128:
            raise RuntimeValidationError("tmpfs_mb must be between 1 and 128")
        if not isinstance(self.run_tmpfs_mb, int) or isinstance(self.run_tmpfs_mb, bool):
            raise RuntimeValidationError("run_tmpfs_mb must be an integer")
        if not 1 <= self.run_tmpfs_mb <= 64:
            raise RuntimeValidationError("run_tmpfs_mb must be between 1 and 64")
        return self


@dataclass(frozen=True)
class RuntimeJob:
    command: tuple[str, ...]
    timeout_seconds: float = 30.0
    limits: ContainerLimits = field(default_factory=ContainerLimits)
    container_name: str | None = None

    def validated(self) -> "RuntimeJob":
        validate_command_args(self.command)
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ):
            raise RuntimeValidationError("timeout_seconds must be a number")
        if not 0.1 <= float(self.timeout_seconds) <= 300.0:
            raise RuntimeValidationError("timeout_seconds must be between 0.1 and 300")
        self.limits.validated()
        if self.container_name is not None:
            validate_container_name(self.container_name)
        return self


@dataclass
class RuntimeResult:
    exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    duration_ms: int
    container_name: str
    runtime_kind: str = RUNTIME_KIND
    timed_out_phase: str | None = None
    isolation_kind: str | None = None
    network_mode: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "runtime_kind": self.runtime_kind,
            "container_name": self.container_name,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "timed_out_phase": self.timed_out_phase,
            "duration_ms": self.duration_ms,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
        }
        if self.isolation_kind is not None:
            result["isolation_kind"] = self.isolation_kind
        if self.network_mode is not None:
            result["network_mode"] = self.network_mode
        return result


@dataclass
class PreparedWorkspace:
    """Disposable directories prepared by a runtime for a single job."""

    root: Path
    workspace: Path
    output: Path
    source_manifest: dict[str, Any]


class DisposableRuntime(Protocol):
    def prepare(self, job: RuntimeJob, project_dir: Path) -> Any: ...

    def run(
        self,
        job: RuntimeJob,
        prepared: PreparedWorkspace,
        *,
        stdout_limit: int,
        stderr_limit: int,
    ) -> RuntimeResult: ...


_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")


def validate_image(image: Any) -> str:
    if not isinstance(image, str) or not image:
        raise RuntimeValidationError("image must be a non-empty string")
    if not _IMAGE_RE.fullmatch(image):
        raise RuntimeValidationError("image reference contains unsupported characters")
    return image


def validate_container_name(name: Any) -> str:
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise RuntimeValidationError(
            "container name must match [A-Za-z0-9][A-Za-z0-9_.-]{0,62}"
        )
    return name


def validate_command_args(command: Any) -> tuple[str, ...]:
    if isinstance(command, (str, bytes)) or not isinstance(command, Sequence):
        raise RuntimeValidationError("command must be a list of arguments, not a shell string")
    args = tuple(command)
    if not args:
        raise RuntimeValidationError("command must not be empty")
    if len(args) > 32:
        raise RuntimeValidationError("command has too many arguments")
    for arg in args:
        if not isinstance(arg, str) or not arg:
            raise RuntimeValidationError("command arguments must be non-empty strings")
        if "\x00" in arg or "\n" in arg or "\r" in arg:
            raise RuntimeValidationError("command arguments must not contain control characters")
        if len(arg) > 1024:
            raise RuntimeValidationError("command argument is too long")
    return args


class PodmanRuntime:
    """Rootless Podman adapter with fixed containment flags only."""

    runtime_kind = RUNTIME_KIND
    isolation_kind = "os_level_rootless_container_prototype_not_vm"
    network_mode = "disabled_by_construction"

    def __init__(
        self,
        *,
        podman: str = "podman",
        image: str = DEFAULT_IMAGE,
        temp_base: str | os.PathLike[str] | None = None,
        euid: int | None = None,
        safe_path: str = SAFE_PATH,
    ) -> None:
        if not isinstance(podman, str) or not podman:
            raise RuntimeValidationError("podman executable must be a non-empty string")
        if "\x00" in podman or "\n" in podman:
            raise RuntimeValidationError("podman executable path is invalid")
        self.podman = podman
        self.image = validate_image(image)
        self.temp_base = Path(temp_base) if temp_base is not None else None
        self._euid = euid
        self.safe_path = safe_path

    # -- host safety -----------------------------------------------------
    def _current_euid(self) -> int:
        return os.geteuid() if self._euid is None else self._euid

    def refuse_root(self) -> None:
        if self._current_euid() == 0:
            raise RuntimeValidationError(
                "refusing to run the review runtime as root; use a rootless user"
            )

    def _subprocess_env(self) -> dict[str, str]:
        # Only PATH and (when present) XDG_RUNTIME_DIR are forwarded to the
        # rootless container engine. Everything else is dropped.
        env = {"PATH": self.safe_path}
        runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
        if runtime_dir:
            env["XDG_RUNTIME_DIR"] = runtime_dir
        return env

    # -- workspace lifecycle --------------------------------------------
    @contextmanager
    def prepare(self, job: RuntimeJob, project_dir: Path) -> Iterator[PreparedWorkspace]:
        self.refuse_root()
        job.validated()
        project_path = Path(project_dir)
        root = Path(
            tempfile.mkdtemp(prefix="guardian-review-runtime-", dir=str(self.temp_base) if self.temp_base else None)
        )
        try:
            os.chmod(root, 0o700)
            workspace = root / "workspace"
            output = root / "output"
            output.mkdir(mode=0o755, parents=False, exist_ok=False)
            os.chmod(output, 0o755)
            try:
                manifest = copy_regular_tree(project_path, workspace, limits=SnapshotLimits(
                    max_files=5_000,
                    max_file_bytes=16_000_000,
                    max_total_bytes=64_000_000,
                    max_path_length=512,
                    max_depth=32,
                ))
            except SnapshotError as exc:
                raise RuntimeValidationError(f"project snapshot rejected: {exc}") from exc
            yield PreparedWorkspace(
                root=root, workspace=workspace, output=output, source_manifest=manifest
            )
        finally:
            shutil.rmtree(root, ignore_errors=True)

    # -- argv construction ----------------------------------------------
    def build_run_argv(self, job: RuntimeJob, prepared: PreparedWorkspace, name: str) -> list[str]:
        self.refuse_root()
        job.validated()
        validate_container_name(name)
        workspace = Path(prepared.workspace)
        output = Path(prepared.output)
        for label, path in (("workspace", workspace), ("output", output)):
            if not path.is_absolute():
                raise RuntimeValidationError(f"{label} mount path must be absolute")
            try:
                info = os.lstat(path)
            except OSError as exc:
                raise RuntimeValidationError(f"{label} mount path is not accessible") from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RuntimeValidationError(f"{label} mount path must be a real directory")
            if "," in str(path) or ":" in str(path):
                raise RuntimeValidationError(f"{label} mount path contains unsupported characters")

        limits = job.limits.validated()
        argv: list[str] = [
            self.podman,
            "run",
            "--rm",
            f"--name={name}",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--pids-limit={limits.pids_limit}",
            f"--memory={limits.memory_mb}m",
            f"--memory-swap={limits.memory_mb}m",
            f"--cpus={float(limits.cpus):g}",
            f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={limits.tmpfs_mb}m",
            f"--tmpfs=/run:rw,noexec,nosuid,nodev,size={limits.run_tmpfs_mb}m",
            "--userns=keep-id",
            "--pull=never",
            f"--workdir={CONTAINER_WORKSPACE}",
        ]
        for key, value in CONTAINER_ENV:
            argv.append(f"--env={key}={value}")
        argv.extend(
            [
                f"--volume={workspace}:{CONTAINER_WORKSPACE}:rw,Z",
                f"--volume={output}:{CONTAINER_OUTPUT}:rw,Z",
                self.image,
            ]
        )
        argv.extend(job.command)
        return argv

    def _run_control(self, args: Sequence[str]) -> None:
        try:
            subprocess.run(
                [self.podman, *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                env=self._subprocess_env(),
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    def _cleanup_container(self, name: str) -> None:
        # Always attempt stop then force-remove; errors are suppressed so a
        # cleanup failure does not mask the analysis result.
        self._run_control(["stop", "--time=1", name])
        self._run_control(["rm", "-f", name])

    # -- execution -------------------------------------------------------
    def run(
        self,
        job: RuntimeJob,
        prepared: PreparedWorkspace,
        *,
        stdout_limit: int = 65_536,
        stderr_limit: int = 65_536,
    ) -> RuntimeResult:
        self.refuse_root()
        job.validated()
        for label, value in (("stdout_limit", stdout_limit), ("stderr_limit", stderr_limit)):
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 1_048_576:
                raise RuntimeValidationError(f"{label} must be between 1 and 1048576")

        name = job.container_name or f"guardian-review-{secrets.token_hex(8)}"
        validate_container_name(name)
        argv = self.build_run_argv(job, prepared, name)

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        stdout_meta = {"truncated": False}
        stderr_meta = {"truncated": False}
        proc: subprocess.Popen[bytes] | None = None
        timed_out = False
        started = time.monotonic()
        threads: list[threading.Thread] = []
        try:
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    env=self._subprocess_env(),
                )
            except OSError as exc:
                raise RuntimeUnavailable(
                    f"could not start container engine '{self.podman}': {exc}"
                ) from exc

            assert proc.stdout is not None and proc.stderr is not None
            out_thread = threading.Thread(
                target=_drain_stream,
                args=(proc.stdout, stdout_limit, stdout_buf, stdout_meta),
                daemon=True,
            )
            err_thread = threading.Thread(
                target=_drain_stream,
                args=(proc.stderr, stderr_limit, stderr_buf, stderr_meta),
                daemon=True,
            )
            out_thread.start()
            err_thread.start()
            threads = [out_thread, err_thread]

            try:
                returncode = proc.wait(timeout=float(job.timeout_seconds))
            except subprocess.TimeoutExpired:
                timed_out = True
                returncode = None
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            for thread in threads:
                thread.join(timeout=5)
        finally:
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except (subprocess.TimeoutExpired, OSError):
                    pass
            self._cleanup_container(name)

        duration_ms = int((time.monotonic() - started) * 1000)
        return RuntimeResult(
            exit_code=None if timed_out else returncode,
            timed_out=timed_out,
            stdout=bytes(stdout_buf).decode("utf-8", errors="replace"),
            stderr=bytes(stderr_buf).decode("utf-8", errors="replace"),
            stdout_truncated=bool(stdout_meta["truncated"]),
            stderr_truncated=bool(stderr_meta["truncated"]),
            duration_ms=duration_ms,
            container_name=name,
            timed_out_phase="container_run" if timed_out else None,
        )


def _drain_stream(
    stream: Any,
    limit: int,
    buffer: bytearray,
    meta: dict[str, bool],
) -> None:
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            if len(buffer) < limit:
                remaining = limit - len(buffer)
                if len(chunk) > remaining:
                    buffer.extend(chunk[:remaining])
                    meta["truncated"] = True
                else:
                    buffer.extend(chunk)
            else:
                meta["truncated"] = True
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass
