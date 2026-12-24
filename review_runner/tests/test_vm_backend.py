from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from guardian_review_runner.runner import ANALYZER_VERSION, run_analysis
from guardian_review_runner.runtime import RuntimeResult
from guardian_review_runner.vm_backend import (
    VM_ISOLATION_KIND,
    VM_NETWORK_MODE,
    VM_RUNTIME_KIND,
    VMReviewBackend,
    VMReviewRuntime,
    VMReviewUnavailable,
    VMReviewValidationError,
    ensure_vm_runtime_importable,
    validate_vm_base_image,
)


def _make_base(tmp_path: Path, name: str = "analysis.qcow2") -> tuple[Path, str]:
    base = tmp_path / name
    base.write_bytes(b"QFI\xfb" + b"synthetic" * 32)
    return base, hashlib.sha256(base.read_bytes()).hexdigest()


def _payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "files": [{"path": "main.py", "content": "print('hello')\n"}],
        "command": ["python3", "main.py"],
        "timeout": 10,
    }
    base.update(overrides)
    return base


class FakeVMRuntime:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.specs: list[Any] = []
        self.fail_stop = False

    def launch(self, spec: Any) -> str:
        self.calls.append(("launch", spec.public_id))
        self.specs.append(spec)
        return spec.public_id

    def pause(self, public_id: str) -> str:
        self.calls.append(("pause", public_id))
        return "paused"

    def stop(self, public_id: str) -> None:
        self.calls.append(("stop", public_id))
        if self.fail_stop:
            raise RuntimeError("synthetic stop failure")

    def remove(self, public_id: str, missing_ok: bool = False) -> bool:
        self.calls.append(("remove", public_id))
        return True


class FakeGuestRunner:
    def __init__(self, result: Any = None, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def run(self, spec: Any, job: Any, *, stdout_limit: int, stderr_limit: int) -> Any:
        self.calls.append(
            {
                "spec": spec,
                "job": job,
                "stdout_limit": stdout_limit,
                "stderr_limit": stderr_limit,
            }
        )
        if self.error is not None:
            raise self.error
        return self.result


def test_vm_backend_validates_base_image_digest_seed_and_limits(tmp_path: Path):
    missing = tmp_path / "missing.qcow2"
    with pytest.raises(VMReviewUnavailable, match="no VM was launched"):
        VMReviewBackend(missing)

    bad = tmp_path / "not-qcow2.qcow2"
    bad.write_bytes(b"not a disk image")
    with pytest.raises(VMReviewUnavailable, match="not a qcow2"):
        VMReviewBackend(bad)

    base, digest = _make_base(tmp_path)
    link = tmp_path / "link.qcow2"
    link.symlink_to(base)
    with pytest.raises(VMReviewUnavailable, match="symlink"):
        VMReviewBackend(link)

    with pytest.raises(VMReviewUnavailable, match="sha256"):
        VMReviewBackend(base, base_sha256="0" * 64)
    with pytest.raises(VMReviewUnavailable, match="base_sha256"):
        VMReviewBackend(base, base_sha256="not-a-digest")

    path, computed = validate_vm_base_image(base, digest)
    assert path == base.absolute()
    assert computed == digest

    seed = tmp_path / "seed.iso"
    seed.write_bytes(b"synthetic seed")
    seed_link = tmp_path / "seed-link.iso"
    seed_link.symlink_to(seed)
    with pytest.raises(VMReviewUnavailable, match="seed ISO"):
        VMReviewBackend(base, seed_iso=seed_link)

    for kwargs in (
        {"cpu_cores": 0},
        {"cpu_cores": 5},
        {"cpu_cores": True},
        {"memory_mb": 256},
        {"memory_mb": 9000},
        {"display_port": 0},
        {"display_port": 70000},
    ):
        with pytest.raises(VMReviewValidationError):
            VMReviewBackend(base, **kwargs)
    with pytest.raises(VMReviewValidationError):
        VMReviewBackend(base, public_id_factory="not-callable")  # type: ignore[arg-type]
    with pytest.raises(VMReviewValidationError):
        VMReviewRuntime(base_image=base, command_timeout=0)


def test_vm_backend_builds_vmspec_and_fixed_no_network_qemu_argv(tmp_path: Path):
    base, digest = _make_base(tmp_path)
    seed = tmp_path / "seed.iso"
    seed.write_bytes(b"synthetic seed")
    project = tmp_path / "project"
    env = tmp_path / "env"
    project.mkdir()
    env.mkdir()
    backend = VMReviewBackend(
        base,
        base_sha256=digest,
        seed_iso=seed,
        cpu_cores=2,
        memory_mb=1024,
        public_id_factory=lambda: "ws_reviewfixedid01",
    )
    spec = backend.build_spec(project_dir=project, env_dir=env)
    assert spec.public_id == "ws_reviewfixedid01"
    assert spec.image_path == base.absolute()
    assert spec.base_sha256 == digest
    assert spec.seed_iso == seed.absolute()
    assert spec.project_dir == project.absolute()
    assert spec.env_dir == env.absolute()
    assert spec.cpu_cores == 2
    assert spec.memory_mb == 1024
    assert spec.display_port is None

    argv = backend.build_qemu_argv(spec, tmp_path / "vm-state" / "ws_reviewfixedid01")
    assert "-nic" in argv
    assert argv[argv.index("-nic") + 1] == "none"
    assert "-display" in argv
    assert argv[argv.index("-display") + 1] == "none"
    assert not any(
        arg.startswith(("-netdev", "-device", "-hostfwd", "-spice")) for arg in argv
    )
    assert f"local,path={project},mount_tag=project,security_model=none,readonly=off" in argv
    assert f"local,path={env},mount_tag=env,security_model=none,readonly=off" in argv
    assert any("seed.iso" in arg and "media=cdrom" in arg for arg in argv)
    assert any(arg.startswith("-qmp") for arg in argv)

    bad_id_backend = VMReviewBackend(
        base,
        public_id_factory=lambda: "not-a-workspace-id",
    )
    with pytest.raises(VMReviewUnavailable, match="public_id"):
        bad_id_backend.new_public_id()


def test_vm_runtime_without_guest_runner_fails_closed_without_launch(tmp_path: Path):
    base, digest = _make_base(tmp_path)
    fake_vm = FakeVMRuntime()
    runtime = VMReviewRuntime(
        base_image=base,
        base_sha256=digest,
        vm_runtime=fake_vm,
    )
    with pytest.raises(VMReviewUnavailable) as captured:
        run_analysis(_payload(), runtime=runtime)
    assert "guest agent" in str(captured.value)
    assert "no VM was launched" in str(captured.value)
    assert fake_vm.calls == []
    assert fake_vm.specs == []

    with pytest.raises(VMReviewUnavailable, match="base image"):
        VMReviewRuntime(vm_runtime=fake_vm)


def test_vm_runtime_launches_pauses_stops_and_retrieves_guest_result(
    tmp_path: Path,
):
    base, digest = _make_base(tmp_path)
    seed = tmp_path / "seed.iso"
    seed.write_bytes(b"synthetic seed")
    fake_vm = FakeVMRuntime()
    guest = FakeGuestRunner(
        result={
            "exit_code": 0,
            "timed_out": False,
            "stdout": "guest stdout\n",
            "stderr": "",
            "duration_ms": 42,
        }
    )

    def fake_guest_run(spec, job, *, stdout_limit, stderr_limit):
        guest.calls.append(
            {
                "spec": spec,
                "job": job,
                "stdout_limit": stdout_limit,
                "stderr_limit": stderr_limit,
            }
        )
        (spec.project_dir / "guest_output.txt").write_text("from fake guest seam")
        (spec.env_dir / "artifact.txt").write_text("artifact")
        return guest.result

    guest.run = fake_guest_run  # type: ignore[method-assign]
    runtime = VMReviewRuntime(
        base_image=base,
        base_sha256=digest,
        seed_iso=seed,
        vm_runtime=fake_vm,
        guest_runner=guest,
        public_id_factory=lambda: "ws_reviewfixedid01",
    )
    result = run_analysis(_payload(), runtime=runtime)

    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert result["stdout"] == "guest stdout\n"
    assert result["metadata"]["runtime_kind"] == VM_RUNTIME_KIND
    assert result["metadata"]["isolation"] == VM_ISOLATION_KIND
    assert result["metadata"]["network"] == VM_NETWORK_MODE
    assert result["analyzer"]["runtime_kind"] == VM_RUNTIME_KIND
    assert ANALYZER_VERSION == result["analyzer_version"]
    assert [
        item["path"] for item in result["filesystem_diff"]["workspace"]["created"]
    ] == ["guest_output.txt"]
    assert [
        item["path"] for item in result["filesystem_diff"]["output"]["created"]
    ] == ["artifact.txt"]

    assert fake_vm.calls == [
        ("launch", "ws_reviewfixedid01"),
        ("pause", "ws_reviewfixedid01"),
        ("stop", "ws_reviewfixedid01"),
        ("remove", "ws_reviewfixedid01"),
    ]
    assert len(guest.calls) == 1
    spec = guest.calls[0]["spec"]
    assert spec.public_id == "ws_reviewfixedid01"
    assert spec.image_path == base.absolute()
    assert spec.base_sha256 == digest
    assert spec.seed_iso == seed.absolute()
    assert spec.display_port is None
    assert guest.calls[0]["stdout_limit"] == 65_536
    assert guest.calls[0]["stderr_limit"] == 65_536
    json.dumps(result)


def test_vm_runtime_timeout_and_output_truncation_are_bounded(tmp_path: Path):
    base, digest = _make_base(tmp_path)
    fake_vm = FakeVMRuntime()
    guest = FakeGuestRunner(
        result={
            "exit_code": 1,
            "timed_out": True,
            "stdout": "x" * 100,
            "stderr": "y" * 100,
            "stdout_truncated": False,
            "stderr_truncated": False,
            "duration_ms": 17,
            "timed_out_phase": "guest_run",
        }
    )
    runtime = VMReviewRuntime(
        base_image=base,
        vm_runtime=fake_vm,
        guest_runner=guest,
        public_id_factory=lambda: "ws_reviewfixedid02",
    )
    result = run_analysis(
        _payload(), runtime=runtime, stdout_limit=10, stderr_limit=12
    )
    assert result["status"] == "timed_out"
    assert result["timed_out"] is True
    assert result["exit_code"] is None
    assert result["timed_out_phase"] == "guest_run"
    assert result["stdout"] == "x" * 10
    assert result["stderr"] == "y" * 12
    assert result["stdout_truncated"] is True
    assert result["stderr_truncated"] is True
    assert fake_vm.calls[-3:] == [
        ("pause", "ws_reviewfixedid02"),
        ("stop", "ws_reviewfixedid02"),
        ("remove", "ws_reviewfixedid02"),
    ]


def test_vm_runtime_guest_failure_is_cleaned_up_and_fails_closed(tmp_path: Path):
    base, _digest = _make_base(tmp_path)
    fake_vm = FakeVMRuntime()
    fake_vm.fail_stop = True
    guest = FakeGuestRunner(error=RuntimeError("guest agent offline"))
    runtime = VMReviewRuntime(
        base_image=base,
        vm_runtime=fake_vm,
        guest_runner=guest,
        public_id_factory=lambda: "ws_reviewfixedid03",
    )
    with pytest.raises(VMReviewUnavailable, match="guest result retrieval failed"):
        run_analysis(_payload(), runtime=runtime)
    assert fake_vm.calls == [
        ("launch", "ws_reviewfixedid03"),
        ("stop", "ws_reviewfixedid03"),
        ("remove", "ws_reviewfixedid03"),
    ]


def test_vm_runtime_rejects_unsupported_guest_result_shape(tmp_path: Path):
    base, _digest = _make_base(tmp_path)
    fake_vm = FakeVMRuntime()
    guest = FakeGuestRunner(result={"exit_code": "zero"})
    runtime = VMReviewRuntime(
        base_image=base,
        vm_runtime=fake_vm,
        guest_runner=guest,
        public_id_factory=lambda: "ws_reviewfixedid04",
    )
    with pytest.raises(VMReviewUnavailable, match="exit_code"):
        run_analysis(_payload(), runtime=runtime)
    assert ("stop", "ws_reviewfixedid04") in fake_vm.calls
    assert ("remove", "ws_reviewfixedid04") in fake_vm.calls
