from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from guardian_review_runner.runtime import (
    CONTAINER_OUTPUT,
    CONTAINER_WORKSPACE,
    ContainerLimits,
    PodmanRuntime,
    PreparedWorkspace,
    RuntimeJob,
    RuntimeUnavailable,
    RuntimeValidationError,
)

_SCRIPT_TEMPLATE = '''import json, os, sys, time
from pathlib import Path

log = Path(__LOG__)
argv = sys.argv[1:]
with log.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"argv": argv, "env": dict(os.environ)}) + "\\n")

if argv and argv[0] == "run":
__BEHAVIOR__
sys.exit(0)
'''


def _fake_podman(tmp_path: Path, write_fake_podman, behavior: str = "    pass"):
    log_path = tmp_path / "podman.log"
    indented = "\n".join(
        line if line.startswith("    ") else "    " + line
        for line in (behavior.splitlines() or ["pass"])
    )
    script = _SCRIPT_TEMPLATE.replace("__LOG__", json.dumps(str(log_path))).replace(
        "__BEHAVIOR__", indented
    )
    exe = write_fake_podman(script)
    return exe, log_path


def _read_log(log_path: Path) -> list[dict]:
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("print('hello')\n")
    return project


def _runtime(tmp_path: Path, podman: Path, **kwargs) -> PodmanRuntime:
    temp_base = tmp_path / "runtime-tmp"
    temp_base.mkdir(exist_ok=True)
    return PodmanRuntime(
        podman=str(podman),
        image="localhost/guardian-review-test:latest",
        temp_base=temp_base,
        **kwargs,
    )


def test_build_run_argv_has_fixed_containment_flags(tmp_path: Path, write_fake_podman):
    exe, _ = _fake_podman(tmp_path, write_fake_podman)
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"), timeout_seconds=10.0)
    with runtime.prepare(job, project) as prepared:
        argv = runtime.build_run_argv(job, prepared, "guardian-review-test01")

        assert argv[0] == str(exe)
        assert argv[1] == "run"
        assert "--rm" in argv
        assert "--name=guardian-review-test01" in argv
        assert "--network=none" in argv
        assert "--read-only" in argv
        assert "--cap-drop=ALL" in argv
        assert "--security-opt=no-new-privileges" in argv
        assert "--pids-limit=64" in argv
        assert "--memory=256m" in argv
        assert "--memory-swap=256m" in argv
        assert "--cpus=1" in argv
        assert "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m" in argv
        assert "--userns=keep-id" in argv
        assert "--pull=never" in argv
        assert f"--workdir={CONTAINER_WORKSPACE}" in argv
        assert f"--volume={prepared.workspace}:{CONTAINER_WORKSPACE}:rw,Z" in argv
        assert f"--volume={prepared.output}:{CONTAINER_OUTPUT}:rw,Z" in argv
        volumes = [arg for arg in argv if arg.startswith("--volume=")]
        assert len(volumes) == 2
        assert not any(arg.startswith("--env-host") for arg in argv)
        assert "--privileged" not in argv
        assert "--network=host" not in argv
        assert "--network=bridge" not in argv
        assert argv.count("localhost/guardian-review-test:latest") == 1
        image_index = argv.index("localhost/guardian-review-test:latest")
        assert argv[image_index + 1 :] == ["python3", "main.py"]
        env_args = [arg for arg in argv if arg.startswith("--env=")]
        assert "--env=HOME=/tmp/home" in env_args
        assert "--env=PATH=/usr/local/bin:/usr/bin:/bin" in env_args
        assert "--env=AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" in env_args
        assert "--env=GITHUB_TOKEN=synthetic-placeholder-token" in env_args


def test_runtime_job_has_no_flag_network_or_volume_fields():
    assert set(RuntimeJob.__dataclass_fields__) == {
        "command",
        "timeout_seconds",
        "limits",
        "container_name",
    }


def test_runtime_rejects_bad_inputs(tmp_path: Path, write_fake_podman):
    exe, _ = _fake_podman(tmp_path, write_fake_podman)
    with pytest.raises(RuntimeValidationError):
        PodmanRuntime(podman=str(exe), image="--privileged")
    with pytest.raises(RuntimeValidationError):
        PodmanRuntime(podman=str(exe), image="bad image with spaces")
    runtime = _runtime(tmp_path, exe)
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command="python3 main.py").validated()  # type: ignore[arg-type]
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command=()).validated()
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command=("python3", "main.py"), timeout_seconds=0.0).validated()
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command=("python3", "main.py"), timeout_seconds=999).validated()
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command=("python3", "main.py"), limits=ContainerLimits(pids_limit=0)).validated()
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command=("python3", "main.py"), limits=ContainerLimits(memory_mb=1)).validated()
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command=("python3", "main.py"), limits=ContainerLimits(cpus=99)).validated()
    with pytest.raises(RuntimeValidationError):
        RuntimeJob(command=("python3", "main.py"), limits=ContainerLimits(tmpfs_mb=0)).validated()

    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"))
    with runtime.prepare(job, project) as prepared:
        with pytest.raises(RuntimeValidationError):
            runtime.build_run_argv(job, prepared, "bad name; rm -rf /")
        bad_prepared = PreparedWorkspace(
            root=prepared.root,
            workspace=prepared.workspace,
            output=prepared.output,
            source_manifest=prepared.source_manifest,
        )
        link = tmp_path / "workspace-link"
        link.symlink_to(prepared.workspace, target_is_directory=True)
        bad_prepared.workspace = link
        with pytest.raises(RuntimeValidationError, match="real directory"):
            runtime.build_run_argv(job, bad_prepared, "valid-name")


def test_refuses_to_run_as_root(tmp_path: Path, write_fake_podman):
    exe, log_path = _fake_podman(tmp_path, write_fake_podman)
    runtime = _runtime(tmp_path, exe, euid=0)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"))
    with pytest.raises(RuntimeValidationError, match="root"):
        with runtime.prepare(job, project):
            pass
    prepared = PreparedWorkspace(
        root=tmp_path, workspace=project, output=tmp_path, source_manifest={}
    )
    with pytest.raises(RuntimeValidationError, match="root"):
        runtime.run(job, prepared)
    assert _read_log(log_path) == []


def test_no_host_env_leak_and_synthetic_container_env(tmp_path: Path, write_fake_podman, monkeypatch):
    exe, log_path = _fake_podman(tmp_path, write_fake_podman, 'print("ok")')
    monkeypatch.setenv("GUARDIAN_TEST_SECRET", "topsecret-value")
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"))
    with runtime.prepare(job, project) as prepared:
        result = runtime.run(job, prepared)
    assert result.exit_code == 0
    assert result.stdout.strip() == "ok"

    log_text = log_path.read_text()
    assert "topsecret-value" not in log_text
    assert "GUARDIAN_TEST_SECRET" not in log_text
    entries = _read_log(log_path)
    run_entry = entries[0]
    assert run_entry["argv"][0] == "run"
    # Python itself may add LC_CTYPE when coercing the C locale; our adapter
    # forwards only PATH (and optionally XDG_RUNTIME_DIR).
    assert set(run_entry["env"]) - {"LC_CTYPE"} == {"PATH"}
    assert run_entry["env"]["PATH"] == "/usr/local/bin:/usr/bin:/bin"
    env_args = [arg for arg in run_entry["argv"] if arg.startswith("--env=")]
    assert any(arg.startswith("--env=HOME=") for arg in env_args)
    assert "--env=AWS_SECRET_ACCESS_KEY=placeholder-not-a-real-secret" in env_args
    assert all("topsecret" not in arg for arg in run_entry["argv"])


def test_xdg_runtime_dir_is_only_extra_forwarded_env(tmp_path: Path, write_fake_podman, monkeypatch):
    exe, log_path = _fake_podman(tmp_path, write_fake_podman, "pass")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    monkeypatch.setenv("OTHER_SECRET", "should-not-leak")
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"))
    with runtime.prepare(job, project) as prepared:
        runtime.run(job, prepared)
    run_env = _read_log(log_path)[0]["env"]
    assert set(run_env) - {"LC_CTYPE"} == {"PATH", "XDG_RUNTIME_DIR"}
    assert run_env["PATH"] == "/usr/local/bin:/usr/bin:/bin"
    assert run_env["XDG_RUNTIME_DIR"] == "/run/user/1000"


def test_cleanup_on_success_stops_and_removes_container(tmp_path: Path, write_fake_podman):
    exe, log_path = _fake_podman(
        tmp_path,
        write_fake_podman,
        'print("stdout-line"); print("stderr-line", file=sys.stderr)',
    )
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"), timeout_seconds=10.0)
    with runtime.prepare(job, project) as prepared:
        root = prepared.root
        prepared_workspace = prepared.workspace
        result = runtime.run(job, prepared)
        assert prepared_workspace.exists()
    assert not root.exists()
    assert not prepared.workspace.exists()
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.stdout.strip() == "stdout-line"
    assert result.stderr.strip() == "stderr-line"
    assert result.runtime_kind == "podman-rootless-disposable-prototype"

    entries = _read_log(log_path)
    commands = [entry["argv"][0] for entry in entries]
    assert commands == ["run", "stop", "rm"]
    name_arg = next(arg for arg in entries[0]["argv"] if arg.startswith("--name="))
    name = name_arg.split("=", 1)[1]
    assert entries[1]["argv"] == ["stop", "--time=1", name]
    assert entries[2]["argv"] == ["rm", "-f", name]
    assert list((tmp_path / "runtime-tmp").iterdir()) == []


def test_cleanup_and_result_on_nonzero_exit(tmp_path: Path, write_fake_podman):
    exe, log_path = _fake_podman(
        tmp_path, write_fake_podman, 'print("boom", file=sys.stderr)\nsys.exit(7)'
    )
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"), timeout_seconds=10.0)
    with runtime.prepare(job, project) as prepared:
        result = runtime.run(job, prepared)
    assert result.exit_code == 7
    assert result.timed_out is False
    assert "boom" in result.stderr
    commands = [entry["argv"][0] for entry in _read_log(log_path)]
    assert commands == ["run", "stop", "rm"]


def test_timeout_kills_and_cleans_up(tmp_path: Path, write_fake_podman):
    exe, log_path = _fake_podman(tmp_path, write_fake_podman, "time.sleep(10)")
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"), timeout_seconds=0.3)
    started = time.monotonic()
    with runtime.prepare(job, project) as prepared:
        result = runtime.run(job, prepared)
        root = prepared.root
    elapsed = time.monotonic() - started
    assert elapsed < 6
    assert result.timed_out is True
    assert result.exit_code is None
    assert result.timed_out_phase == "container_run"
    assert not root.exists()
    commands = [entry["argv"][0] for entry in _read_log(log_path)]
    assert commands[-2:] == ["stop", "rm"]


def test_output_truncation_limits_stdout_and_stderr(tmp_path: Path, write_fake_podman):
    exe, _ = _fake_podman(
        tmp_path,
        write_fake_podman,
        'sys.stdout.write("A" * 5000); sys.stderr.write("B" * 5000)',
    )
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"), timeout_seconds=10.0)
    with runtime.prepare(job, project) as prepared:
        truncated = runtime.run(job, prepared, stdout_limit=100, stderr_limit=50)
        full = runtime.run(job, prepared, stdout_limit=10000, stderr_limit=10000)
    assert truncated.stdout == "A" * 100
    assert truncated.stdout_truncated is True
    assert truncated.stderr == "B" * 50
    assert truncated.stderr_truncated is True
    assert full.stdout == "A" * 5000
    assert full.stdout_truncated is False
    assert full.stderr_truncated is False


def test_prepare_rejects_symlink_source_and_cleans_temp(tmp_path: Path, write_fake_podman):
    exe, _ = _fake_podman(tmp_path, write_fake_podman)
    runtime = _runtime(tmp_path, exe)
    project = _project(tmp_path)
    (project / "link.txt").symlink_to("/etc/passwd")
    job = RuntimeJob(command=("python3", "main.py"))
    with pytest.raises(RuntimeValidationError, match="snapshot rejected"):
        with runtime.prepare(job, project):
            pass
    assert list((tmp_path / "runtime-tmp").iterdir()) == []


def test_runtime_unavailable_raises_and_does_not_leak_dirs(tmp_path: Path):
    temp_base = tmp_path / "runtime-tmp"
    temp_base.mkdir()
    runtime = PodmanRuntime(
        podman=str(tmp_path / "does-not-exist-podman"),
        image="localhost/test:latest",
        temp_base=temp_base,
    )
    project = _project(tmp_path)
    job = RuntimeJob(command=("python3", "main.py"), timeout_seconds=5.0)
    with runtime.prepare(job, project) as prepared:
        with pytest.raises(RuntimeUnavailable, match="could not start"):
            runtime.run(job, prepared)
    assert list(temp_base.iterdir()) == []
