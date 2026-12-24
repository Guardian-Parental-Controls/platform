"""Unit tests for CgroupGuard with fake systemd tools and fake cgroup v2 FS."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import guardian_host_guard.cgroup as cgroup_module
from guardian_host_guard import (
    CgroupControlError,
    CgroupGuard,
    CgroupLimits,
    CgroupUnavailableError,
    ScopeStatus,
    ValidationError,
    workspace_unit_name,
)


def _limits(**overrides) -> CgroupLimits:
    values = {"cpu_cores": 1, "memory_mb": 512, "pids": 64, "runtime_sec": 30}
    values.update(overrides)
    return CgroupLimits(**values)


def _systemd_guard(fake_systemd, fake_cgroup, **kwargs) -> CgroupGuard:
    params = {
        "backend": "systemd",
        "systemd_run_path": fake_systemd.systemd_run,
        "systemctl_path": fake_systemd.systemctl,
        "cgroup_mount": fake_systemd.cgroup_mount,
        "proc_root": fake_cgroup.proc_root,
        "command_timeout": 5.0,
    }
    params.update(kwargs)
    return CgroupGuard(**params)


def _direct_guard(fake_cgroup, **kwargs) -> CgroupGuard:
    params = {
        "backend": "cgroup",
        "cgroup_root": fake_cgroup.root,
        "fs": fake_cgroup.fs,
        "proc_root": fake_cgroup.proc_root,
        "command_timeout": 5.0,
    }
    params.update(kwargs)
    return CgroupGuard(**params)


# ------------------------------------------------------------ backend choice


def test_auto_prefers_systemd_when_available(fake_systemd, fake_cgroup):
    guard = CgroupGuard(
        backend="auto",
        systemd_run_path=fake_systemd.systemd_run,
        systemctl_path=fake_systemd.systemctl,
        cgroup_root=fake_cgroup.root,
        cgroup_mount=fake_systemd.cgroup_mount,
        fs=fake_cgroup.fs,
        proc_root=fake_cgroup.proc_root,
    )
    assert guard.backend == "systemd"
    status = guard.status("ws_a")
    assert status.backend == "systemd"
    assert status.state == "not-found"
    assert status.active is False
    assert any(event["argv"][0] == "--user" for event in fake_systemd.events())


def test_auto_falls_back_to_delegated_cgroup(fake_systemd, fake_cgroup):
    fake_systemd.flag("show_env_fail")
    guard = CgroupGuard(
        backend="auto",
        systemd_run_path=fake_systemd.systemd_run,
        systemctl_path=fake_systemd.systemctl,
        cgroup_root=fake_cgroup.root,
        cgroup_mount=fake_systemd.cgroup_mount,
        fs=fake_cgroup.fs,
        proc_root=fake_cgroup.proc_root,
    )
    assert guard.backend == "cgroup"
    status = guard.status("ws_a")
    assert status.backend == "cgroup"
    assert status.state == "not-found"
    assert status.timer_enforced is False


def test_auto_fails_closed_when_no_backend_available(tmp_path, fake_cgroup):
    fake_cgroup.fs.files[fake_cgroup.root / "cgroup.controllers"] = "cpu io\n"
    guard = CgroupGuard(
        backend="auto",
        systemd_run_path=tmp_path / "missing-systemd-run",
        systemctl_path=tmp_path / "missing-systemctl",
        cgroup_root=fake_cgroup.root,
        fs=fake_cgroup.fs,
    )
    with pytest.raises(CgroupUnavailableError) as excinfo:
        guard.status("ws_a")
    message = str(excinfo.value)
    assert "systemd" in message.lower()
    assert "delegated cgroup" in message.lower()


def test_explicit_backend_unavailable_errors(fake_systemd, fake_cgroup, tmp_path):
    guard = CgroupGuard(
        backend="systemd",
        systemd_run_path=tmp_path / "no-systemd-run",
        systemctl_path=fake_systemd.systemctl,
    )
    with pytest.raises(CgroupUnavailableError) as excinfo:
        guard.status("ws_a")
    assert "systemd-run" in str(excinfo.value)

    guard = CgroupGuard(
        backend="cgroup",
        cgroup_root=tmp_path / "no-cgroup",
        fs=fake_cgroup.fs,
    )
    with pytest.raises(CgroupUnavailableError):
        guard.status("ws_a")


# ---------------------------------------------------------------- systemd ops


def test_systemd_start_status_and_idempotency(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    limits = _limits()
    status = guard.start("ws_a", limits)
    assert isinstance(status, ScopeStatus)
    assert status.active is True
    assert status.backend == "systemd"
    assert status.unit == "guardian-workspace-ws_a.service"
    assert status.state == "active"
    assert status.timer_enforced is True
    assert status.cgroup_path == str(
        fake_systemd.cgroup_mount / "fake.slice" / "guardian-workspace-ws_a.service"
    )
    assert status.limits["cpu_quota_percent"] == 100
    assert status.limits["memory_max_bytes"] == 512 * 1024 * 1024
    assert status.limits["memory_swap_max_bytes"] == 0
    assert status.limits["pids_max"] == 64
    assert status.limits["runtime_sec"] == 30

    run_events = [
        event for event in fake_systemd.events() if event["prog"] == "systemd-run"
    ]
    assert len(run_events) == 1
    argv = run_events[0]["argv"]
    assert "--user" in argv
    assert "--unit=guardian-workspace-ws_a.service" in argv
    assert "--property=MemoryMax=536870912" in argv
    assert "--property=MemorySwapMax=0" in argv
    assert "--property=CPUQuota=100%" in argv
    assert "--property=TasksMax=64" in argv
    assert "--property=RuntimeMaxSec=30" in argv
    assert "--collect" in argv
    separator = argv.index("--")
    assert argv[separator + 1].endswith("sleep")
    assert argv[-1] == "infinity"

    before = len([e for e in fake_systemd.events() if e["prog"] == "systemd-run"])
    again = guard.start("ws_a", limits)
    assert again.active and again.limits == status.limits
    assert (
        len([e for e in fake_systemd.events() if e["prog"] == "systemd-run"])
        == before
    )


def test_systemd_update_and_runtime_immutability(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    guard.start("ws_a", _limits())
    updated = guard.update("ws_a", _limits(cpu_cores=2, memory_mb=1024, pids=128))
    assert updated.active is True
    assert updated.limits["cpu_quota_percent"] == 200
    assert updated.limits["memory_max_bytes"] == 1024 * 1024 * 1024
    assert updated.limits["pids_max"] == 128
    set_calls = [
        event
        for event in fake_systemd.events()
        if event["prog"] == "systemctl" and "set-property" in event["argv"]
    ]
    assert len(set_calls) == 1
    assert "MemoryMax=1073741824" in set_calls[0]["argv"]
    assert "CPUQuota=200%" in set_calls[0]["argv"]
    assert "TasksMax=128" in set_calls[0]["argv"]

    with pytest.raises(CgroupControlError) as excinfo:
        guard.update("ws_a", _limits(runtime_sec=60))
    assert "RuntimeMaxSec" in str(excinfo.value)
    still = guard.status("ws_a")
    assert still.active is True
    assert still.limits["runtime_sec"] == 30
    assert still.limits["pids_max"] == 128


def test_systemd_update_failure_fails_closed(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    guard.start("ws_a", _limits())
    fake_systemd.flag("fail_set_property")
    with pytest.raises(CgroupControlError):
        guard.update("ws_a", _limits(memory_mb=1024))
    after = guard.status("ws_a")
    assert after.active is False
    assert after.state == "not-found"


def test_systemd_start_failures(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    fake_systemd.flag("fail_start")
    with pytest.raises(CgroupControlError) as excinfo:
        guard.start("ws_a", _limits())
    assert "systemd-run failed" in str(excinfo.value)
    fake_systemd.clear_flag("fail_start")
    fake_systemd.flag("start_inactive")
    with pytest.raises(CgroupControlError) as excinfo:
        guard.start("ws_a", _limits())
    assert "did not become active" in str(excinfo.value)
    assert guard.status("ws_a").active is False


def test_systemd_start_uses_supplied_command_and_rejects_bad_command(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    guard.start("ws_cmd", _limits(), command=["/bin/echo", "hello"])
    run_event = [
        event for event in fake_systemd.events() if event["prog"] == "systemd-run"
    ][-1]
    argv = run_event["argv"]
    assert argv[argv.index("--") + 1 :] == ["/bin/echo", "hello"]
    with pytest.raises(ValidationError):
        guard.start("ws_bad", _limits(), command="not-a-list")
    with pytest.raises(ValidationError):
        guard.start("ws_bad", _limits(), command=[])


def test_systemd_attach_and_validation(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    guard.start("ws_a", _limits())
    status = guard.attach("ws_a", 4242)
    assert status.active is True
    procs = (
        fake_systemd.cgroup_mount
        / "fake.slice"
        / "guardian-workspace-ws_a.service"
        / "cgroup.procs"
    )
    assert procs.read_text(encoding="utf-8").splitlines() == ["4242"]
    with pytest.raises(ValidationError):
        guard.attach("ws_a", 1)
    with pytest.raises(ValidationError):
        guard.attach("ws_a", True)
    with pytest.raises(ValidationError):
        guard.attach("ws_a", os.getpid())
    with pytest.raises(CgroupControlError):
        guard.attach("ws_a", 999999)
    guard.cleanup("ws_a")
    with pytest.raises(CgroupControlError):
        guard.attach("ws_a", 4242)


def test_systemd_stop_and_cleanup_idempotent(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    guard.start("ws_a", _limits())
    stopped = guard.stop("ws_a")
    assert stopped.active is False
    assert stopped.state == "inactive"
    cleaned = guard.cleanup("ws_a")
    assert cleaned.active is False
    assert cleaned.state == "not-found"
    assert guard.cleanup("ws_a").state == "not-found"
    assert guard.stop("ws_a").state == "not-found"
    with pytest.raises(CgroupControlError):
        guard.update("ws_a", _limits())


def test_systemd_status_when_inactive_flag(fake_systemd, fake_cgroup):
    guard = _systemd_guard(fake_systemd, fake_cgroup)
    guard.start("ws_a", _limits())
    fake_systemd.flag("status_inactive")
    status = guard.status("ws_a")
    assert status.active is False
    assert status.state == "inactive"
    assert status.details["sub_state"] == "dead"


# ----------------------------------------------------------------- direct ops


def test_direct_start_status_and_limits(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    limits = _limits(cpu_cores=2, memory_mb=1024, pids=128)
    status = guard.start("ws_a", limits)
    path = fake_cgroup.root / "guardian-workspace-ws_a"
    assert status.active is True
    assert status.backend == "cgroup"
    assert status.cgroup_path == str(path)
    assert status.timer_enforced is False
    assert status.limits["cpu_quota_percent"] == 200
    assert status.limits["memory_max_bytes"] == 1024 * 1024 * 1024
    assert status.limits["memory_swap_max_bytes"] == 0
    assert status.limits["pids_max"] == 128
    assert status.limits["runtime_sec"] is None
    assert fake_cgroup.fs.files[path / "memory.max"].strip() == str(1024 * 1024 * 1024)
    assert fake_cgroup.fs.files[path / "cpu.max"].strip() == "200000 100000"
    assert fake_cgroup.fs.files[path / "pids.max"].strip() == "128"
    assert fake_cgroup.fs.files[path / "memory.swap.max"].strip() == "0"

    again = guard.start("ws_a", limits)
    assert again.active and again.limits == status.limits


def test_direct_update_and_verification(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    guard.start("ws_a", _limits())
    updated = guard.update("ws_a", _limits(cpu_cores=4, memory_mb=8192, pids=256))
    assert updated.limits["cpu_quota_percent"] == 400
    assert updated.limits["memory_max_bytes"] == 8192 * 1024 * 1024
    assert updated.limits["pids_max"] == 256
    path = fake_cgroup.root / "guardian-workspace-ws_a"
    assert fake_cgroup.fs.files[path / "cpu.max"].strip() == "400000 100000"


def test_direct_update_missing_raises(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    with pytest.raises(CgroupControlError):
        guard.update("ws_missing", _limits())


def test_direct_start_failure_cleans_up(fake_cgroup):
    fake_cgroup.fs.fail_writes.add("pids.max")
    guard = _direct_guard(fake_cgroup)
    with pytest.raises(CgroupControlError) as excinfo:
        guard.start("ws_a", _limits())
    assert "pids.max" in str(excinfo.value)
    path = fake_cgroup.root / "guardian-workspace-ws_a"
    assert path not in fake_cgroup.fs.dirs


def test_direct_update_failure_fails_closed(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    guard.start("ws_a", _limits())
    guard.attach("ws_a", 4242)
    fake_cgroup.fs.fail_writes.add("cpu.max")
    with pytest.raises(CgroupControlError):
        guard.update("ws_a", _limits(cpu_cores=2))
    path = fake_cgroup.root / "guardian-workspace-ws_a"
    assert path not in fake_cgroup.fs.dirs
    assert "4242" in fake_cgroup.fs.killed


def test_direct_attach_status_and_stop_kills_cgroup_only(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    guard.start("ws_a", _limits())
    status = guard.attach("ws_a", 4242)
    assert status.active is True
    assert status.details["member_pids"] == ["4242"]
    path = fake_cgroup.root / "guardian-workspace-ws_a"
    assert fake_cgroup.fs.files[path / "cgroup.procs"].splitlines() == ["4242"]
    assert fake_cgroup.fs.attach_history == [(str(path), "4242")]

    stopped = guard.stop("ws_a")
    assert stopped.active is False
    assert stopped.state == "not-found"
    assert fake_cgroup.fs.killed == ["4242"]
    assert path not in fake_cgroup.fs.dirs
    assert guard.cleanup("ws_a").state == "not-found"


def test_direct_attach_failures(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    with pytest.raises(CgroupControlError):
        guard.attach("ws_missing", 4242)
    guard.start("ws_a", _limits())
    with pytest.raises(ValidationError):
        guard.attach("ws_a", 1)
    with pytest.raises(ValidationError):
        guard.attach("ws_a", os.getpid())
    with pytest.raises(CgroupControlError):
        guard.attach("ws_a", 999999)


def test_direct_stop_without_cgroup_kill_fails_closed(fake_cgroup, monkeypatch):
    monkeypatch.setattr(cgroup_module.time, "sleep", lambda _seconds: None)
    guard = _direct_guard(fake_cgroup)
    guard.start("ws_a", _limits())
    guard.attach("ws_a", 4242)
    path = fake_cgroup.root / "guardian-workspace-ws_a"
    del fake_cgroup.fs.files[path / "cgroup.kill"]
    with pytest.raises(CgroupControlError) as excinfo:
        guard.stop("ws_a")
    assert "refusing to signal unverified PIDs" in str(excinfo.value)
    assert fake_cgroup.fs.killed == []
    assert path in fake_cgroup.fs.dirs
    assert fake_cgroup.fs.files[path / "cgroup.procs"].splitlines() == ["4242"]


def test_direct_start_with_command_and_cleanup(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    status = guard.start("ws_cmd", _limits(), command=["/bin/sleep", "0.2"])
    assert status.active is True
    assert status.details["member_pids"]
    assert str(int(status.details["member_pids"][0])) == status.details["member_pids"][0]
    guard.cleanup("ws_cmd")
    assert "ws_cmd" not in str(fake_cgroup.fs.dirs)


# ------------------------------------------------------- direct root failures


def test_direct_root_validation_failures(fake_cgroup):
    root = fake_cgroup.root

    fake_cgroup.fs.files[root / "cgroup.controllers"] = "cpu io\n"
    with pytest.raises(CgroupUnavailableError) as excinfo:
        _direct_guard(fake_cgroup).status("ws_a")
    assert "memory" in str(excinfo.value) and "pids" in str(excinfo.value)
    fake_cgroup.fs.files[root / "cgroup.controllers"] = "cpu memory pids\n"

    fake_cgroup.fs.unwritable.add(root)
    with pytest.raises(CgroupUnavailableError):
        _direct_guard(fake_cgroup).status("ws_a")
    fake_cgroup.fs.unwritable.discard(root)

    fake_cgroup.fs.files[root / "cgroup.subtree_control"] = "cpu\n"
    fake_cgroup.fs.unwritable.add(root / "cgroup.subtree_control")
    with pytest.raises(CgroupUnavailableError) as excinfo:
        _direct_guard(fake_cgroup).status("ws_a")
    assert "subtree_control" in str(excinfo.value)
    fake_cgroup.fs.unwritable.discard(root / "cgroup.subtree_control")

    fake_cgroup.fs.files[root / "cgroup.subtree_control"] = ""
    assert _direct_guard(fake_cgroup).backend == "cgroup"
    assert "cpu" in fake_cgroup.fs.files[root / "cgroup.subtree_control"]
    fake_cgroup.fs.files[root / "cgroup.subtree_control"] = "cpu memory pids\n"

    fake_cgroup.fs.owners[root] = os.geteuid() + 1
    with pytest.raises(CgroupUnavailableError):
        _direct_guard(fake_cgroup).status("ws_a")
    fake_cgroup.fs.owners[root] = os.geteuid()

    fake_cgroup.fs.symlinks.add(root)
    with pytest.raises(CgroupUnavailableError):
        _direct_guard(fake_cgroup).status("ws_a")


def test_direct_root_is_required_to_be_real_directory(fake_cgroup):
    guard = _direct_guard(fake_cgroup, cgroup_root=Path("/does-not-exist"))
    with pytest.raises(CgroupUnavailableError):
        guard.status("ws_a")


def test_direct_backend_rejects_symlink_child_and_injection(fake_cgroup):
    guard = _direct_guard(fake_cgroup)
    with pytest.raises(ValidationError):
        guard.start("../escape", _limits())
    guard.start("ws_a", _limits())
    path = fake_cgroup.root / "guardian-workspace-ws_a"
    fake_cgroup.fs.symlinks.add(path)
    with pytest.raises(CgroupControlError):
        guard.status("ws_a")


def test_direct_root_discovery_from_proc_cgroup(tmp_path):
    mount = tmp_path / "cgroup"
    mount.mkdir(mode=0o700)
    (mount / "cgroup.controllers").write_text("cpu memory pids\n", encoding="utf-8")
    slice_dir = mount / "user.slice" / "user-1000.slice"
    service_dir = slice_dir / "user@1000.service"
    app_dir = service_dir / "app.slice"
    scope_dir = app_dir / "run-test.scope"
    scope_dir.mkdir(parents=True, mode=0o700)
    (service_dir / "cgroup.controllers").write_text("cpu memory pids\n", encoding="utf-8")
    (service_dir / "cgroup.subtree_control").write_text(
        "cpu memory pids\n", encoding="utf-8"
    )
    proc_cgroup = tmp_path / "proc-self-cgroup"
    proc_cgroup.write_text(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-test.scope\n",
        encoding="utf-8",
    )
    guard = CgroupGuard(
        backend="cgroup",
        cgroup_mount=mount,
        proc_cgroup=proc_cgroup,
        command_timeout=5.0,
    )
    assert guard.backend == "cgroup"
    assert guard._direct_root_resolved == service_dir
    assert guard.status("ws_a").state == "not-found"


def test_invalid_constructor_arguments(fake_cgroup, tmp_path):
    with pytest.raises(ValidationError):
        CgroupGuard(backend="nope")
    with pytest.raises(ValidationError):
        CgroupGuard(backend="systemd", systemd_run_path="relative")
    with pytest.raises(ValidationError):
        CgroupGuard(backend="systemd", command_timeout=0)
    with pytest.raises(ValidationError):
        _direct_guard(fake_cgroup).start("ws_a", "bad-limits")
    with pytest.raises(ValidationError):
        _direct_guard(fake_cgroup).status("../bad")
