"""Optional QEMU/KVM VM review backend seam.

This module adapts the sibling ``guardian_vm_runtime`` package (when importable
from ``platform/vm_runtime`` or installed) to the review runner's
``DisposableRuntime`` protocol. It is an honest *seam*, not a validated VM
dynamic-analysis implementation:

* A caller must supply an existing qcow2 analysis base image (optionally pinned
  by SHA-256) and, for guest execution, a guest runner. A real Cloud-init guest
  runner (:class:`guardian_review_runner.guest_agent.CloudInitGuestRunner`) is
  included and works with a caller-supplied Linux qcow2 image that has
  cloud-init and Python 3 (for example an Alpine cloud image), but no image
  binary is shipped here and no desktop environment is included.
* Without a configured guest runner, ``run`` fails closed with
  :class:`VMReviewUnavailable` and does not launch a VM or pretend that dynamic
  analysis occurred.
* When configured, the backend builds a ``VMSpec``, launches through
  ``guardian_vm_runtime.VMRuntime`` (which fixes ``-nic none`` by default, so no
  network device is present), optionally attaches a seed ISO, pauses the VM after
  guest execution to freeze the 9p-mounted workspace, and always stops and
  removes the VM state in ``finally``. Explicit opt-in sinkhole mode replaces
  ``-nic none`` with one restricted QEMU user-mode forward to a host loopback
  synthetic sinkhole; it never enables general host or internet networking.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Protocol, runtime_checkable

from .runtime import (
    PreparedWorkspace,
    RuntimeJob,
    RuntimeResult,
    RuntimeUnavailable,
    RuntimeValidationError,
)
from .guest_agent import (
    CloudInitGuestRunner,
    DEFAULT_GUEST_BOOT_TIMEOUT,
    GuestAgentError,
)
from .snapshot import SnapshotError, SnapshotLimits, copy_regular_tree

VM_RUNTIME_KIND = "qemu-kvm-vm-review-guest-agent"
VM_ISOLATION_KIND = "kvm_vm_cloud_init_guest_agent_not_desktop_hardened"
VM_NETWORK_MODE = "disabled_by_construction_nic_none"
VM_SINKHOLE_NETWORK_MODE = "review_only_restricted_user_net_sinkhole_only"
_SEED_UNSET = object()
QCOW2_MAGIC = b"QFI\xfb"
PUBLIC_ID_RE = re.compile(r"^ws_[A-Za-z0-9_-]{12,32}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class VMReviewUnavailable(RuntimeUnavailable):
    """Raised when the optional VM backend cannot honestly execute a review."""


class VMReviewValidationError(RuntimeValidationError):
    """Raised for invalid VM review backend configuration or arguments."""


def ensure_vm_runtime_importable() -> None:
    """Make the sibling ``vm_runtime`` package importable as a dev fallback."""
    try:
        importlib.import_module("guardian_vm_runtime")
        return
    except Exception:
        pass
    platform_root = Path(__file__).resolve().parents[2]
    candidate = platform_root / "vm_runtime"
    if candidate.is_dir() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))
    try:
        importlib.import_module("guardian_vm_runtime")
    except Exception as exc:  # noqa: BLE001 - fail closed with an explicit reason
        raise VMReviewUnavailable(
            "VM review backend requires the sibling guardian_vm_runtime package; "
            "no VM was launched and no dynamic analysis result was produced."
        ) from exc


def _import_vm_types() -> tuple[Any, Any]:
    ensure_vm_runtime_importable()
    try:
        module = importlib.import_module("guardian_vm_runtime")
        return module.VMRuntime, module.VMSpec
    except Exception as exc:  # noqa: BLE001
        raise VMReviewUnavailable(
            "guardian_vm_runtime is missing required VM backend types; "
            "no VM was launched."
        ) from exc


def _path_text(value: Any, field: str) -> Path:
    if isinstance(value, os.PathLike):
        text = os.fspath(value)
    elif isinstance(value, str):
        text = value
    else:
        raise VMReviewUnavailable(f"{field} must be a filesystem path.")
    if not isinstance(text, str) or not text.strip():
        raise VMReviewUnavailable(f"{field} must be a non-empty filesystem path.")
    if any(ch in text for ch in ("\x00", "\n", "\r")):
        raise VMReviewUnavailable(f"{field} contains unsupported characters.")
    return Path(os.path.abspath(text))


def validate_vm_base_image(base_image: Any, base_sha256: str | None = None) -> tuple[Path, str]:
    """Validate a regular non-symlink qcow2 image and optional pinned digest."""
    path = _path_text(base_image, "VM analysis base image")
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise VMReviewUnavailable(
            "VM analysis base image does not exist or is not accessible; "
            "no VM was launched."
        ) from exc
    if stat.S_ISLNK(info.st_mode):
        raise VMReviewUnavailable(
            "VM analysis base image must be a regular file, not a symlink; "
            "no VM was launched."
        )
    if not stat.S_ISREG(info.st_mode):
        raise VMReviewUnavailable(
            "VM analysis base image must be a regular qcow2 file; no VM was launched."
        )
    if not os.access(path, os.R_OK):
        raise VMReviewUnavailable(
            "VM analysis base image is not readable; no VM was launched."
        )
    if base_sha256 is not None:
        if not isinstance(base_sha256, str) or not SHA256_RE.match(base_sha256):
            raise VMReviewUnavailable(
                "base_sha256 must be a 64-character sha256 hex digest; no VM was launched."
            )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise VMReviewUnavailable(
            "VM analysis base image could not be opened safely; no VM was launched."
        ) from exc
    digest = hashlib.sha256()
    try:
        lstat_info = os.lstat(path)
        fstat_info = os.fstat(fd)
        if (
            lstat_info.st_dev != fstat_info.st_dev
            or lstat_info.st_ino != fstat_info.st_ino
        ):
            raise VMReviewUnavailable(
                "VM analysis base image changed while it was being inspected; "
                "no VM was launched."
            )
        first = os.read(fd, 4)
        if first != QCOW2_MAGIC:
            raise VMReviewUnavailable(
                "VM analysis base image is not a qcow2 image (missing QFI magic); "
                "no VM was launched."
            )
        digest.update(first)
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        os.close(fd)
    computed = digest.hexdigest()
    if base_sha256 is not None and not hmac.compare_digest(computed, base_sha256.lower()):
        raise VMReviewUnavailable(
            "VM analysis base image sha256 does not match base_sha256; no VM was launched."
        )
    return path, computed


def validate_seed_iso(seed_iso: Any) -> Path:
    path = _path_text(seed_iso, "VM seed ISO")
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise VMReviewUnavailable(
            "VM seed ISO does not exist or is not accessible; no VM was launched."
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise VMReviewUnavailable(
            "VM seed ISO must be a regular non-symlink file; no VM was launched."
        )
    if not os.access(path, os.R_OK):
        raise VMReviewUnavailable("VM seed ISO is not readable; no VM was launched.")
    return path


class VMReviewBackend:
    """Validated configuration that builds ``VMSpec`` values for reviews.

    The base image checksum pinning is caller-provided (there is no signature
    verification here). ``build_spec`` revalidates the image before every build.
    """

    def __init__(
        self,
        base_image: str | os.PathLike[str],
        *,
        base_sha256: str | None = None,
        seed_iso: str | os.PathLike[str] | None = None,
        cpu_cores: int = 2,
        memory_mb: int = 1024,
        display_port: int | None = None,
        sinkhole_port: int | None = None,
        guest_runner: Any = None,
        public_id_factory: Callable[[], str] | None = None,
    ) -> None:
        path, _digest = validate_vm_base_image(base_image, base_sha256)
        self.base_image = path
        self.base_sha256 = base_sha256.lower() if isinstance(base_sha256, str) else None
        self.seed_iso = validate_seed_iso(seed_iso) if seed_iso is not None else None
        if sinkhole_port is not None and (
            isinstance(sinkhole_port, bool)
            or not isinstance(sinkhole_port, int)
            or not 1 <= sinkhole_port <= 65535
        ):
            raise VMReviewValidationError("sinkhole_port must be between 1 and 65535 or None")
        self.sinkhole_port = sinkhole_port
        self.guest_runner = guest_runner
        if isinstance(cpu_cores, bool) or not isinstance(cpu_cores, int) or not 1 <= cpu_cores <= 4:
            raise VMReviewValidationError("cpu_cores must be an integer between 1 and 4")
        if (
            isinstance(memory_mb, bool)
            or not isinstance(memory_mb, int)
            or not 512 <= memory_mb <= 8192
        ):
            raise VMReviewValidationError("memory_mb must be an integer between 512 and 8192")
        if display_port is not None and (
            isinstance(display_port, bool)
            or not isinstance(display_port, int)
            or not 1 <= display_port <= 65535
        ):
            raise VMReviewValidationError("display_port must be between 1 and 65535 or None")
        self.cpu_cores = cpu_cores
        self.memory_mb = memory_mb
        self.display_port = display_port
        if public_id_factory is None:
            self._public_id_factory: Callable[[], str] = (
                lambda: "ws_review" + secrets.token_hex(8)
            )
        elif callable(public_id_factory):
            self._public_id_factory = public_id_factory
        else:
            raise VMReviewValidationError("public_id_factory must be callable")

    def new_public_id(self) -> str:
        value = self._public_id_factory()
        if not isinstance(value, str) or not PUBLIC_ID_RE.match(value):
            raise VMReviewUnavailable(
                "VM review public_id must match ws_<12-32 id characters>; "
                "no VM was launched."
            )
        return value

    def build_spec(
        self,
        *,
        project_dir: str | os.PathLike[str],
        env_dir: str | os.PathLike[str],
        public_id: str | None = None,
        seed_iso: Any = _SEED_UNSET,
    ) -> Any:
        # Revalidate immediately before VMSpec construction to avoid using a
        # swapped image between backend configuration and launch.
        validate_vm_base_image(self.base_image, self.base_sha256)
        selected_seed = self.seed_iso if seed_iso is _SEED_UNSET else seed_iso
        if selected_seed is not None:
            selected_seed = validate_seed_iso(selected_seed)
        _vm_runtime_cls, vm_spec_cls = _import_vm_types()
        selected_id = public_id if public_id is not None else self.new_public_id()
        if not isinstance(selected_id, str) or not PUBLIC_ID_RE.match(selected_id):
            raise VMReviewUnavailable(
                "VM review public_id must match ws_<12-32 id characters>; "
                "no VM was launched."
            )
        try:
            return vm_spec_cls(
                public_id=selected_id,
                image_path=self.base_image,
                project_dir=Path(project_dir),
                env_dir=Path(env_dir),
                cpu_cores=self.cpu_cores,
                memory_mb=self.memory_mb,
                base_sha256=self.base_sha256,
                display_port=self.display_port,
                seed_iso=selected_seed,
                sinkhole_port=self.sinkhole_port,
            )
        except Exception as exc:  # noqa: BLE001 - normalize boundary errors
            raise VMReviewUnavailable(
                f"Could not prepare VM analysis specification: {exc}; no VM was launched."
            ) from exc

    def build_qemu_argv(self, spec: Any, vm_dir: str | os.PathLike[str]) -> list[str]:
        """Pure helper for inspection/tests; delegates to vm_runtime's fixed argv."""
        ensure_vm_runtime_importable()
        try:
            qemu_module = importlib.import_module("guardian_vm_runtime.qemu")
            return list(qemu_module.build_vm_argv(spec, Path(vm_dir)))
        except Exception as exc:  # noqa: BLE001
            raise VMReviewUnavailable(
                f"Could not build fixed VM argv: {exc}"
            ) from exc


@runtime_checkable
class GuestRunner(Protocol):
    """Interface for a future guest agent that executes one command in a VM.

    Implementations must run only the supplied allow-listed command inside the
    guest and return a mapping or ``RuntimeResult`` with exit status, timeout
    state, bounded stdout/stderr and duration. No implementation ships here.
    """

    def run(
        self,
        spec: Any,
        job: RuntimeJob,
        *,
        stdout_limit: int,
        stderr_limit: int,
    ) -> Any: ...


def _bound_text(value: Any, limit: int, field: str) -> tuple[str, bool]:
    if not isinstance(value, str):
        raise VMReviewUnavailable(
            f"VM guest result field {field} must be text; no VM dynamic analysis result was accepted."
        )
    raw = value.encode("utf-8", errors="replace")
    if len(raw) <= limit:
        return value, False
    return raw[:limit].decode("utf-8", errors="ignore"), True


def _normalize_guest_result(
    raw: Any,
    *,
    public_id: str,
    stdout_limit: int,
    stderr_limit: int,
    elapsed_ms: int,
    network_mode: str = VM_NETWORK_MODE,
) -> RuntimeResult:
    if isinstance(raw, RuntimeResult):
        exit_code = raw.exit_code
        timed_out = bool(raw.timed_out)
        stdout = raw.stdout
        stderr = raw.stderr
        stdout_truncated = bool(raw.stdout_truncated)
        stderr_truncated = bool(raw.stderr_truncated)
        duration_ms = raw.duration_ms
        timed_out_phase = raw.timed_out_phase
    elif isinstance(raw, Mapping):
        exit_code = raw.get("exit_code")
        timed_out = raw.get("timed_out", False)
        stdout = raw.get("stdout", "")
        stderr = raw.get("stderr", "")
        stdout_truncated = raw.get("stdout_truncated", False)
        stderr_truncated = raw.get("stderr_truncated", False)
        duration_ms = raw.get("duration_ms", elapsed_ms)
        timed_out_phase = raw.get("timed_out_phase")
    else:
        raise VMReviewUnavailable(
            "VM guest result retrieval returned an unsupported value; "
            "no VM dynamic analysis result was accepted."
        )

    if exit_code is not None and (
        isinstance(exit_code, bool) or not isinstance(exit_code, int)
    ):
        raise VMReviewUnavailable("VM guest result exit_code must be an integer or null.")
    if not isinstance(timed_out, bool):
        raise VMReviewUnavailable("VM guest result timed_out must be a boolean.")
    if not isinstance(stdout_truncated, bool) or not isinstance(stderr_truncated, bool):
        raise VMReviewUnavailable("VM guest result truncation flags must be booleans.")
    if (
        isinstance(duration_ms, bool)
        or not isinstance(duration_ms, (int, float))
        or duration_ms < 0
    ):
        raise VMReviewUnavailable("VM guest result duration_ms must be a non-negative number.")
    stdout_text, stdout_capped = _bound_text(stdout, stdout_limit, "stdout")
    stderr_text, stderr_capped = _bound_text(stderr, stderr_limit, "stderr")
    if timed_out_phase is not None and not isinstance(timed_out_phase, str):
        raise VMReviewUnavailable("VM guest result timed_out_phase must be text or null.")
    return RuntimeResult(
        exit_code=None if timed_out else exit_code,
        timed_out=timed_out,
        stdout=stdout_text,
        stderr=stderr_text,
        stdout_truncated=stdout_truncated or stdout_capped,
        stderr_truncated=stderr_truncated or stderr_capped,
        duration_ms=int(duration_ms),
        container_name=public_id,
        runtime_kind=VM_RUNTIME_KIND,
        timed_out_phase=timed_out_phase if isinstance(timed_out_phase, str) else None,
        isolation_kind=VM_ISOLATION_KIND,
        network_mode=network_mode,
    )


class VMReviewRuntime:
    """``DisposableRuntime`` seam backed by sibling ``guardian_vm_runtime``.

    Honest limits: this class has no built-in guest agent, guest OS image, or
    output retrieval. Callers must inject a ``guest_runner`` to obtain guest
    output; otherwise ``run`` fails closed before launching any VM. Even with a
    guest runner, the path is not validated against a real desktop analysis
    image in this repository.
    """

    runtime_kind = VM_RUNTIME_KIND
    isolation_kind = VM_ISOLATION_KIND
    network_mode = VM_NETWORK_MODE

    def __init__(
        self,
        backend: VMReviewBackend | None = None,
        *,
        base_image: str | os.PathLike[str] | None = None,
        base_sha256: str | None = None,
        seed_iso: str | os.PathLike[str] | None = None,
        cpu_cores: int = 2,
        memory_mb: int = 1024,
        sinkhole_port: int | None = None,
        state_dir: str | os.PathLike[str] | None = None,
        vm_runtime: Any = None,
        guest_runner: GuestRunner | Callable[..., Any] | str | None = None,
        mkisofs_path: str = "/usr/bin/mkisofs",
        boot_timeout: float = DEFAULT_GUEST_BOOT_TIMEOUT,
        qemu_path: str = "/usr/bin/qemu-system-x86_64",
        qemu_img_path: str = "/usr/bin/qemu-img",
        kvm_device: str = "/dev/kvm",
        require_kvm: bool = True,
        command_timeout: float = 30.0,
        public_id_factory: Callable[[], str] | None = None,
    ) -> None:
        if backend is None:
            if base_image is None:
                raise VMReviewUnavailable(
                    "VMReviewRuntime requires a configured qcow2 analysis base image; "
                    "no VM was launched."
                )
            backend = VMReviewBackend(
                base_image,
                base_sha256=base_sha256,
                seed_iso=seed_iso,
                cpu_cores=cpu_cores,
                memory_mb=memory_mb,
                display_port=None,
                sinkhole_port=sinkhole_port,
                guest_runner=guest_runner,
                public_id_factory=public_id_factory,
            )
        elif not isinstance(backend, VMReviewBackend):
            raise VMReviewValidationError("backend must be a VMReviewBackend")
        if sinkhole_port is not None and backend.sinkhole_port != sinkhole_port:
            raise VMReviewValidationError(
                "sinkhole_port conflicts with the supplied VMReviewBackend"
            )
        self.backend = backend
        self.network_mode = (
            VM_SINKHOLE_NETWORK_MODE
            if backend.sinkhole_port is not None
            else VM_NETWORK_MODE
        )
        self.vm_runtime = vm_runtime
        selected_runner = guest_runner if guest_runner is not None else backend.guest_runner
        if isinstance(selected_runner, str):
            if selected_runner != "cloud-init":
                raise VMReviewValidationError(
                    "guest_runner string mode must be 'cloud-init' or a callable/object"
                )
            if (
                isinstance(boot_timeout, bool)
                or not isinstance(boot_timeout, (int, float))
                or not 0 < float(boot_timeout) <= 600
            ):
                raise VMReviewValidationError("boot_timeout must be between 0 and 600 seconds")
            try:
                selected_runner = CloudInitGuestRunner(
                    mkisofs_path=mkisofs_path, boot_timeout=float(boot_timeout)
                )
            except GuestAgentError as exc:
                raise VMReviewUnavailable(
                    f"could not configure cloud-init guest agent: {exc}"
                ) from exc
        elif selected_runner is not None and not callable(getattr(selected_runner, "run", selected_runner)):
            raise VMReviewValidationError(
                "guest_runner must be None, 'cloud-init', a callable or an object with run()"
            )
        self.guest_runner = selected_runner
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.qemu_path = qemu_path
        self.qemu_img_path = qemu_img_path
        self.kvm_device = kvm_device
        self.require_kvm = bool(require_kvm)
        if (
            isinstance(command_timeout, bool)
            or not isinstance(command_timeout, (int, float))
            or command_timeout <= 0
        ):
            raise VMReviewValidationError("command_timeout must be a positive number")
        self.command_timeout = float(command_timeout)

    def _get_vm_runtime(self) -> Any:
        if self.vm_runtime is not None:
            return self.vm_runtime
        if self.state_dir is None:
            raise VMReviewUnavailable(
                "VMReviewRuntime requires state_dir when no vm_runtime is injected; "
                "no VM was launched."
            )
        vm_runtime_cls, _vm_spec_cls = _import_vm_types()
        try:
            self.vm_runtime = vm_runtime_cls(
                qemu_path=self.qemu_path,
                qemu_img_path=self.qemu_img_path,
                state_dir=self.state_dir,
                kvm_device=self.kvm_device,
                command_timeout=self.command_timeout,
                require_kvm=self.require_kvm,
            )
        except Exception as exc:  # noqa: BLE001
            raise VMReviewUnavailable(
                f"VM runtime is unavailable ({exc}); no VM was launched."
            ) from exc
        return self.vm_runtime

    @contextmanager
    def prepare(self, job: RuntimeJob, project_dir: Path) -> Iterator[PreparedWorkspace]:
        job.validated()
        project_path = Path(project_dir)
        root = Path(tempfile.mkdtemp(prefix="guardian-vm-review-"))
        try:
            os.chmod(root, 0o700)
            workspace = root / "workspace"
            output = root / "output"
            output.mkdir(mode=0o755, parents=False, exist_ok=False)
            os.chmod(output, 0o755)
            try:
                manifest = copy_regular_tree(
                    project_path,
                    workspace,
                    limits=SnapshotLimits(
                        max_files=5_000,
                        max_file_bytes=16_000_000,
                        max_total_bytes=64_000_000,
                        max_path_length=512,
                        max_depth=32,
                    ),
                )
            except SnapshotError as exc:
                raise VMReviewValidationError(
                    f"project snapshot rejected: {exc}"
                ) from exc
            yield PreparedWorkspace(
                root=root,
                workspace=workspace,
                output=output,
                source_manifest=manifest,
            )
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def _invoke_guest_runner(
        self,
        spec: Any,
        job: RuntimeJob,
        *,
        stdout_limit: int,
        stderr_limit: int,
    ) -> Any:
        runner = self.guest_runner
        if runner is None:
            raise VMReviewUnavailable(
                "VM review backend has no guest agent/result-retrieval interface "
                "configured; refusing to claim a guest command ran and no VM was "
                "launched."
            )
        try:
            run_method = getattr(runner, "run", None)
            if callable(run_method):
                return run_method(
                    spec,
                    job,
                    stdout_limit=stdout_limit,
                    stderr_limit=stderr_limit,
                )
            return runner(  # type: ignore[operator]
                spec,
                job,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
            )
        except VMReviewUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001
            raise VMReviewUnavailable(
                f"VM guest result retrieval failed ({type(exc).__name__}: {exc})."
            ) from exc

    def run(
        self,
        job: RuntimeJob,
        prepared: PreparedWorkspace,
        *,
        stdout_limit: int = 65_536,
        stderr_limit: int = 65_536,
    ) -> RuntimeResult:
        job.validated()
        for label, value in (("stdout_limit", stdout_limit), ("stderr_limit", stderr_limit)):
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 1_048_576:
                raise VMReviewValidationError(
                    f"{label} must be between 1 and 1048576"
                )
        if self.guest_runner is None:
            raise VMReviewUnavailable(
                "VM review backend has no guest agent/result-retrieval interface "
                "configured; refusing to claim a guest command ran and no VM was "
                "launched."
            )
        vm_runtime = self._get_vm_runtime()
        for method_name in ("launch", "stop", "remove"):
            if not callable(getattr(vm_runtime, method_name, None)):
                raise VMReviewUnavailable(
                    f"VM runtime object is missing required method '{method_name}'; "
                    "no VM was launched."
                )
        public_id = self.backend.new_public_id()
        seed_override = None
        prepare_seed = getattr(self.guest_runner, "prepare_seed_iso", None)
        if callable(prepare_seed):
            try:
                seed_override = prepare_seed(prepared, job)
            except VMReviewUnavailable:
                raise
            except Exception as exc:  # noqa: BLE001
                raise VMReviewUnavailable(
                    f"VM guest seed preparation failed ({type(exc).__name__}: {exc}); "
                    "no VM was launched."
                ) from exc
        spec_kwargs = {
            "project_dir": prepared.workspace,
            "env_dir": prepared.output,
            "public_id": public_id,
        }
        if seed_override is not None:
            spec_kwargs["seed_iso"] = seed_override
        try:
            spec = self.backend.build_spec(**spec_kwargs)
        except VMReviewUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001
            raise VMReviewUnavailable(
                f"Could not prepare VM analysis specification: {exc}; no VM was launched."
            ) from exc
        network_mode = (
            VM_SINKHOLE_NETWORK_MODE
            if getattr(spec, "sinkhole_port", None) is not None
            else VM_NETWORK_MODE
        )
        launched = False
        started = time.monotonic()
        try:
            try:
                vm_runtime.launch(spec)
                launched = True
            except VMReviewUnavailable:
                raise
            except Exception as exc:  # noqa: BLE001
                raise VMReviewUnavailable(
                    f"VM launch failed ({type(exc).__name__}: {exc}); "
                    "no guest command result is available."
                ) from exc
            raw_result = self._invoke_guest_runner(
                spec,
                job,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
            )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            result = _normalize_guest_result(
                raw_result,
                public_id=public_id,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
                elapsed_ms=elapsed_ms,
                network_mode=network_mode,
            )
            pause = getattr(vm_runtime, "pause", None)
            if callable(pause):
                try:
                    pause(public_id)
                except Exception as exc:  # noqa: BLE001
                    # The fixed guest agent powers the disposable guest off
                    # after writing its result, so the VM may already be
                    # stopped by the time we freeze it.
                    status_fn = getattr(vm_runtime, "status", None)
                    state = None
                    if callable(status_fn):
                        try:
                            state = status_fn(public_id)
                        except Exception:  # noqa: BLE001
                            state = None
                    if state not in ("stopped", None):
                        raise VMReviewUnavailable(
                            f"VM pause after guest execution failed "
                            f"({type(exc).__name__}: {exc})."
                        ) from exc
            return result
        finally:
            if launched:
                stop = getattr(vm_runtime, "stop", None)
                remove = getattr(vm_runtime, "remove", None)
                if callable(stop):
                    try:
                        stop(public_id)
                    except Exception:
                        pass
                if callable(remove):
                    try:
                        remove(public_id, missing_ok=True)
                    except TypeError:
                        try:
                            remove(public_id)
                        except Exception:
                            pass
                    except Exception:
                        pass


__all__ = [
    "GuestRunner",
    "VMReviewBackend",
    "VMReviewRuntime",
    "VMReviewUnavailable",
    "VMReviewValidationError",
    "VM_ISOLATION_KIND",
    "VM_NETWORK_MODE",
    "VM_RUNTIME_KIND",
    "VM_SINKHOLE_NETWORK_MODE",
    "ensure_vm_runtime_importable",
    "validate_seed_iso",
    "validate_vm_base_image",
]
