from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from guardian_review_runner.guest_agent import (
    GUEST_JOB_FILE,
    GUEST_RESULT_FILE,
    CloudInitGuestRunner,
    GuestAgentError,
    build_nocloud_meta_data,
    build_nocloud_seed_iso,
    build_nocloud_user_data,
)
from guardian_review_runner.runner import run_analysis
from guardian_review_runner.runtime import RuntimeJob
from guardian_review_runner.vm_backend import (
    VM_NETWORK_MODE,
    VM_RUNTIME_KIND,
    VM_SINKHOLE_NETWORK_MODE,
    VMReviewBackend,
    VMReviewRuntime,
)


def _make_base(tmp_path: Path) -> tuple[Path, str]:
    base = tmp_path / "analysis.qcow2"
    base.write_bytes(b"QFI\xfb" + b"synthetic" * 32)
    return base, hashlib.sha256(base.read_bytes()).hexdigest()


def _fake_mkisofs(tmp_path: Path) -> tuple[Path, Path]:
    log = tmp_path / "mkisofs-args.json"
    tool = tmp_path / "fake-mkisofs.py"
    tool.write_text(
        f"""#!{sys.executable}
import json, pathlib, sys
args = sys.argv[1:]
out = pathlib.Path(args[args.index('-output') + 1])
out.write_bytes(b'FAKE-NOCLOUD-ISO:' + pathlib.Path('user-data').read_bytes())
pathlib.Path({str(log)!r}).write_text(json.dumps(args))
""",
        encoding="utf-8",
    )
    tool.chmod(0o755)
    return tool, log


def test_build_nocloud_user_data_embeds_indented_fixed_agent():
    user_data = build_nocloud_user_data()
    assert user_data.startswith("#cloud-config\n")
    assert "  config: disabled\n" in user_data
    assert "path: /usr/local/bin/guardian-guest-agent.py" in user_data
    assert "content: |\n" in user_data
    assert "runcmd:\n  - [ python3, /usr/local/bin/guardian-guest-agent.py ]\n" in user_data
    # Every line of the embedded script must be indented inside the YAML block.
    lines = user_data.splitlines()
    start = lines.index("    content: |") + 1
    end = lines.index("runcmd:")
    script_lines = lines[start:end]
    assert script_lines
    assert all((not line) or line.startswith("      ") for line in script_lines)
    assert any("guardian-guest-job.json" in line for line in script_lines)
    assert any("_setup_sinkhole_network" in line for line in script_lines)
    assert any("poweroff" in line for line in script_lines)

    meta = build_nocloud_meta_data("fixed-instance")
    assert meta == "instance-id: fixed-instance\nlocal-hostname: guardian-review-guest\n"
    with pytest.raises(GuestAgentError):
        build_nocloud_meta_data("bad\nid")
    with pytest.raises(GuestAgentError):
        build_nocloud_user_data("  ")


def test_build_nocloud_seed_iso_with_fake_mkisofs(tmp_path: Path):
    tool, log = _fake_mkisofs(tmp_path)
    output = tmp_path / "seed.iso"
    result = build_nocloud_seed_iso(output, mkisofs_path=tool)
    assert result == output
    assert output.is_file()
    assert stat.S_IMODE(output.stat().st_mode) == 0o400
    args = json.loads(log.read_text())
    assert args[:2] == ["-quiet", "-output"]
    assert args[args.index("-volid") + 1] == "cidata"
    assert "-joliet" in args and "-rock" in args
    assert args[-2:] == ["user-data", "meta-data"]
    assert not list(tmp_path.glob(".guardian-seed-*"))
    with pytest.raises(GuestAgentError):
        build_nocloud_seed_iso(tmp_path / "missing" / "seed.iso", mkisofs_path=tool)
    with pytest.raises(GuestAgentError):
        build_nocloud_seed_iso(tmp_path / "seed2.iso", mkisofs_path=tmp_path / "missing-mkisofs")
    with pytest.raises(GuestAgentError):
        build_nocloud_seed_iso(output, mkisofs_path=tool)  # already exists


def test_cloud_init_guest_runner_roundtrip_and_cleanup(tmp_path: Path):
    tool, _log = _fake_mkisofs(tmp_path)
    runner = CloudInitGuestRunner(mkisofs_path=tool, boot_timeout=2.0, result_grace=0.2, poll_interval=0.01)
    root = tmp_path / "root"
    root.mkdir(mode=0o700)
    output = root / "output"
    output.mkdir(mode=0o755)
    prepared = SimpleNamespace(root=root)
    seed = runner.prepare_seed_iso(prepared, RuntimeJob(command=("python3", "main.py")))
    assert seed.is_file() and seed.parent == root
    spec = SimpleNamespace(env_dir=output, sinkhole_port=None)
    job = RuntimeJob(command=("python3", "main.py", "arg1"), timeout_seconds=3.0)
    captured: dict[str, Any] = {}
    result_holder: dict[str, Any] = {}

    def run_runner() -> None:
        try:
            result_holder["result"] = runner.run(spec, job, stdout_limit=123, stderr_limit=45)
        except BaseException as exc:  # noqa: BLE001
            result_holder["error"] = exc

    thread = threading.Thread(target=run_runner)
    thread.start()
    job_path = output / GUEST_JOB_FILE
    deadline = time.monotonic() + 2
    while not job_path.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert job_path.exists()
    captured["job"] = json.loads(job_path.read_text())
    (output / GUEST_RESULT_FILE).write_text(
        json.dumps({"exit_code": 0, "stdout": "ok\n", "stderr": "", "timed_out": False})
    )
    thread.join(timeout=3)
    assert "error" not in result_holder
    assert result_holder["result"]["stdout"] == "ok\n"
    assert captured["job"] == {
        "command": ["python3", "main.py", "arg1"],
        "timeout_seconds": 3.0,
        "stdout_limit": 123,
        "stderr_limit": 45,
        "sinkhole": None,
    }
    assert not job_path.exists()
    assert not (output / GUEST_RESULT_FILE).exists()


def test_cloud_init_guest_runner_sinkhole_job_and_timeout_cleanup(tmp_path: Path):
    tool, _log = _fake_mkisofs(tmp_path)
    root = tmp_path / "root"
    root.mkdir()
    output = root / "output"
    output.mkdir()
    runner = CloudInitGuestRunner(mkisofs_path=tool, boot_timeout=0.05, result_grace=0.05, poll_interval=0.01)
    spec = SimpleNamespace(env_dir=output, sinkhole_port=43123)
    job = RuntimeJob(command=("python3", "main.py"), timeout_seconds=0.1)

    with pytest.raises(GuestAgentError, match="did not produce a result"):
        runner.run(spec, job, stdout_limit=100, stderr_limit=100)
    assert not (output / GUEST_JOB_FILE).exists()
    assert not (output / GUEST_RESULT_FILE).exists()

    captured: dict[str, Any] = {}

    # Use a longer budget for the sinkhole payload observation.
    runner2 = CloudInitGuestRunner(mkisofs_path=tool, boot_timeout=2.0, result_grace=0.2, poll_interval=0.01)
    thread = threading.Thread(
        target=lambda: captured.__setitem__("result", runner2.run(
            SimpleNamespace(env_dir=output, sinkhole_port=43123),
            job,
            stdout_limit=100,
            stderr_limit=100,
        ))
    )
    thread.start()
    job_path = output / GUEST_JOB_FILE
    deadline = time.monotonic() + 2
    while not job_path.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    payload = json.loads(job_path.read_text())
    assert payload["sinkhole"] == {
        "hostname": "sinkhole.guardian.invalid",
        "ip": "10.0.2.100",
        "port": 8080,
    }
    (output / GUEST_RESULT_FILE).write_text(json.dumps({"exit_code": 0, "stdout": "s", "stderr": ""}))
    thread.join(timeout=3)
    assert captured["result"]["exit_code"] == 0


class FakeSinkholeVM:
    def __init__(self, result_payload: dict[str, Any] | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.specs: list[Any] = []
        self.result_payload = result_payload or {
            "exit_code": 0,
            "timed_out": False,
            "stdout": "from guest\n",
            "stderr": "",
            "duration_ms": 12,
        }

    def launch(self, spec: Any) -> str:
        self.calls.append(("launch", spec.public_id))
        self.specs.append(spec)
        # Simulate a booting guest agent consuming the job and writing a result
        # asynchronously after launch() returns (like a real VM boot).
        def guest() -> None:
            job_path = Path(spec.env_dir) / GUEST_JOB_FILE
            result_path = Path(spec.env_dir) / GUEST_RESULT_FILE
            deadline = time.monotonic() + 2
            while not job_path.exists() and time.monotonic() < deadline:
                time.sleep(0.005)
            if not job_path.exists():
                return
            job = json.loads(job_path.read_text())
            assert job["command"] == ["python3", "main.py"]
            (Path(spec.env_dir) / "artifact.txt").write_text("artifact\n")
            result_path.write_text(json.dumps(self.result_payload))

        self._guest_thread = threading.Thread(target=guest, daemon=True)
        self._guest_thread.start()
        return spec.public_id

    def pause(self, public_id: str) -> str:
        self.calls.append(("pause", public_id))
        return "paused"

    def stop(self, public_id: str) -> None:
        self.calls.append(("stop", public_id))

    def remove(self, public_id: str, missing_ok: bool = False) -> bool:
        self.calls.append(("remove", public_id))
        return True

    def status(self, public_id: str) -> str:
        return "stopped"


def test_vm_review_runtime_cloud_init_guest_runner_and_sinkhole_wiring(tmp_path: Path):
    base, digest = _make_base(tmp_path)
    tool, _log = _fake_mkisofs(tmp_path)
    fake_vm = FakeSinkholeVM()
    backend = VMReviewBackend(
        base,
        base_sha256=digest,
        sinkhole_port=45454,
        guest_runner="cloud-init",
        public_id_factory=lambda: "ws_fakecloudinit01",
    )
    runtime = VMReviewRuntime(
        backend=backend,
        vm_runtime=fake_vm,
        mkisofs_path=str(tool),
    )
    payload = {
        "files": [{"path": "main.py", "content": "print('x')\n"}],
        "command": ["python3", "main.py"],
        "timeout": 5,
    }
    result = run_analysis(payload, runtime=runtime)
    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert result["stdout"] == "from guest\n"
    assert result["metadata"]["runtime_kind"] == VM_RUNTIME_KIND
    assert result["metadata"]["network"] == VM_SINKHOLE_NETWORK_MODE
    assert result["metadata"]["network"] != VM_NETWORK_MODE
    assert [i["path"] for i in result["filesystem_diff"]["output"]["created"]] == ["artifact.txt"]
    assert not any(".guardian-" in item["path"] for item in result["filesystem_diff"]["output"]["created"])
    network_obs = [o for o in result["observations"] if o["kind"] == "network_policy"]
    assert len(network_obs) == 1
    assert network_obs[0]["severity"] == "warning"
    assert "sinkhole" in network_obs[0]["message"]
    spec = fake_vm.specs[0]
    assert spec.sinkhole_port == 45454
    assert spec.seed_iso is not None and spec.seed_iso.name == "guardian-nocloud-seed.iso"
    argv = backend.build_qemu_argv(spec, tmp_path / "vmstate" / spec.public_id)
    assert "-nic" not in argv
    netdev = argv[argv.index("-netdev") + 1]
    assert netdev == (
        "user,id=guardsink,restrict=on,"
        "guestfwd=tcp:10.0.2.100:8080-cmd:/usr/bin/nc 127.0.0.1 45454"
    )
    assert fake_vm.calls == [
        ("launch", "ws_fakecloudinit01"),
        ("pause", "ws_fakecloudinit01"),
        ("stop", "ws_fakecloudinit01"),
        ("remove", "ws_fakecloudinit01"),
    ]


def test_vm_review_runtime_tolerates_guest_poweroff_before_pause(tmp_path: Path):
    base, digest = _make_base(tmp_path)
    tool, _log = _fake_mkisofs(tmp_path)
    fake_vm = FakeSinkholeVM()
    original_pause = fake_vm.pause

    def poweroff_pause(public_id: str) -> str:
        raise RuntimeError("VM is not running.")

    fake_vm.pause = poweroff_pause  # type: ignore[method-assign]
    runtime = VMReviewRuntime(
        base_image=base,
        base_sha256=digest,
        vm_runtime=fake_vm,
        guest_runner="cloud-init",
        mkisofs_path=str(tool),
        public_id_factory=lambda: "ws_fakecloudinit02",
    )
    result = run_analysis(
        {
            "files": [{"path": "main.py", "content": "print('x')\n"}],
            "command": ["python3", "main.py"],
            "timeout": 5,
        },
        runtime=runtime,
    )
    assert result["status"] == "completed"
    assert result["metadata"]["network"] == VM_NETWORK_MODE
    network_obs = [o for o in result["observations"] if o["kind"] == "network_policy"]
    assert "--network=none" in network_obs[0]["message"]
    assert fake_vm.calls[-2:] == [
        ("stop", "ws_fakecloudinit02"),
        ("remove", "ws_fakecloudinit02"),
    ]
    assert original_pause is not fake_vm.pause


def test_vm_backend_validates_sinkhole_port(tmp_path: Path):
    base, _digest = _make_base(tmp_path)
    for bad in (0, 65536, True, "8080"):
        with pytest.raises(Exception):
            VMReviewBackend(base, sinkhole_port=bad)  # type: ignore[arg-type]
    backend = VMReviewBackend(base, sinkhole_port=8080)
    assert backend.sinkhole_port == 8080
    with pytest.raises(Exception):
        VMReviewRuntime(
            base_image=base,
            sinkhole_port=8081,
            vm_runtime=FakeSinkholeVM(),
            guest_runner="not-a-mode",
        )
