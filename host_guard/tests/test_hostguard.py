"""Unit tests for the HostGuard orchestrator."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from guardian_host_guard import (
    CgroupControlError,
    CgroupGuard,
    CgroupLimits,
    CgroupUnavailableError,
    HostGuard,
    HostGuardConfig,
    HostGuardStateError,
    InsufficientSubordinateIdsError,
    LimitError,
    SubordinateIdAllocator,
    ValidationError,
)


POLICY = {
    "cpu_cores": 1,
    "memory_mb": 512,
    "pids": 64,
    "session_minutes": 15,
}


def _config(tmp_path, subid_files, fake_systemd, fake_cgroup, **overrides):
    subuid, subgid, owner = subid_files.write()
    params = {
        "state_dir": tmp_path / "guard-state",
        "host_user": owner,
        "subuid_path": subuid,
        "subgid_path": subgid,
        "range_size": 1024,
        "backend": "systemd",
        "systemd_run_path": fake_systemd.systemd_run,
        "systemctl_path": fake_systemd.systemctl,
        "cgroup_mount": fake_systemd.cgroup_mount,
        "proc_root": fake_cgroup.proc_root,
    }
    params.update(overrides)
    return HostGuardConfig(**params)


def _guard(tmp_path, subid_files, fake_systemd, fake_cgroup, **overrides):
    return HostGuard(_config(tmp_path, subid_files, fake_systemd, fake_cgroup, **overrides))


def test_prepare_status_update_and_cleanup(tmp_path, subid_files, fake_systemd, fake_cgroup):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    prepared = guard.prepare("ws_a", POLICY)
    assert prepared["state"] == "active"
    assert prepared["idempotent"] is False
    assert prepared["backend"] == "systemd"
    identity = prepared["identity"]
    assert identity["public_id"] == "ws_a"
    assert identity["host_user"] == "testuser"
    assert identity["subuid_start"] == 100000
    assert identity["subuid_count"] == 1024
    assert identity["subgid_start"] == 100000
    assert identity["subgid_count"] == 1024
    assert prepared["limits"] == {
        "cpu_cores": 1,
        "memory_mb": 512,
        "pids": 64,
        "runtime_sec": 900,
    }
    assert prepared["scope"]["active"] is True
    assert prepared["scope"]["timer_enforced"] is True
    assert stat.S_IMODE(guard.state_path.stat().st_mode) == 0o600
    stored = json.loads(guard.state_path.read_text(encoding="utf-8"))
    assert stored["workspaces"]["ws_a"]["identity"] == identity

    runs_before = [
        event for event in fake_systemd.events() if event["prog"] == "systemd-run"
    ]
    assert len(runs_before) == 1
    again = guard.prepare("ws_a", POLICY)
    assert again["idempotent"] is True
    assert again["identity"] == identity
    runs_after = [
        event for event in fake_systemd.events() if event["prog"] == "systemd-run"
    ]
    assert len(runs_after) == 1

    updated_policy = dict(POLICY, memory_mb=1024, pids=128)
    updated = guard.prepare("ws_a", updated_policy)
    assert updated["idempotent"] is True
    assert updated["identity"] == identity
    assert updated["limits"]["memory_mb"] == 1024
    assert updated["limits"]["pids"] == 128
    assert updated["scope"]["limits"]["memory_max_bytes"] == 1024 * 1024 * 1024
    assert updated["scope"]["limits"]["pids_max"] == 128
    assert any(
        event["prog"] == "systemctl" and "set-property" in event["argv"]
        for event in fake_systemd.events()
    )

    status = guard.status("ws_a")
    assert status["state"] == "active"
    assert status["identity"]["subuid_start"] == 100000
    assert status["scope"]["active"] is True
    assert status["limits"]["runtime_sec"] == 900

    released = guard.cleanup("ws_a")
    assert released["state"] == "released"
    assert released["released"] is True
    assert released["identity"]["state"] == "released"
    assert released["scope"]["active"] is False
    assert guard.status("ws_a")["state"] == "released"
    assert guard.allocator.get("ws_a") is None
    assert guard.allocator.get("ws_a", include_released=True).state == "released"

    second_cleanup = guard.cleanup("ws_a")
    assert second_cleanup["released"] is False
    assert second_cleanup["state"] == "released"


def test_update_runtime_change_fails_closed_and_removes_workspace(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    guard.prepare("ws_a", POLICY)
    with pytest.raises(CgroupControlError) as excinfo:
        guard.prepare("ws_a", dict(POLICY, session_minutes=120))
    assert "RuntimeMaxSec" in str(excinfo.value)
    assert guard.allocator.get("ws_a") is None
    assert guard.status("ws_a")["state"] == "released"
    stored = json.loads(guard.state_path.read_text(encoding="utf-8"))
    assert stored["workspaces"] == {}
    assert guard.cgroup_guard.status("ws_a").active is False


def test_update_failure_fails_closed(tmp_path, subid_files, fake_systemd, fake_cgroup):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    guard.prepare("ws_a", POLICY)
    fake_systemd.flag("fail_set_property")
    with pytest.raises(CgroupControlError):
        guard.prepare("ws_a", dict(POLICY, memory_mb=1024))
    stored = json.loads(guard.state_path.read_text(encoding="utf-8"))
    assert stored["workspaces"] == {}
    assert guard.allocator.get("ws_a") is None
    assert guard.cgroup_guard.status("ws_a").active is False


def test_prepare_start_failure_cleans_identity_and_state(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    fake_systemd.flag("fail_start")
    with pytest.raises(CgroupControlError):
        guard.prepare("ws_a", POLICY)
    assert guard.allocator.get("ws_a") is None
    assert not guard.state_path.exists() or json.loads(
        guard.state_path.read_text(encoding="utf-8")
    )["workspaces"] == {}
    assert guard.status("ws_a")["state"] == "released"
    assert guard.cgroup_guard.status("ws_a").active is False


def test_prepare_insufficient_ids_and_invalid_inputs(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup, range_size=50000)
    with pytest.raises(InsufficientSubordinateIdsError):
        guard.prepare("ws_a", POLICY)
    assert guard.status("ws_a")["state"] == "absent"
    with pytest.raises(ValidationError):
        guard.prepare("../bad", POLICY)
    with pytest.raises(LimitError):
        guard.prepare("ws_a", {"cpu_cores": 9, "memory_mb": 512})
    with pytest.raises(ValidationError):
        guard.prepare("ws_a", POLICY, command="not-a-list")
    with pytest.raises(ValidationError):
        guard.prepare("ws_a", POLICY, range_size=0)


def test_two_workspaces_get_non_overlapping_identities(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    one = guard.prepare("ws_one", POLICY)
    two = guard.prepare("ws_two", POLICY)
    assert one["identity"]["subuid_start"] == 100000
    assert two["identity"]["subuid_start"] == 101024
    assert one["identity"]["subgid_start"] == 100000
    assert two["identity"]["subgid_start"] == 101024
    assert one["scope"]["unit"] != two["scope"]["unit"]
    all_status = guard.status()
    assert [item["state"] for item in all_status["workspaces"]] == [
        "active",
        "active",
    ]
    guard.cleanup("ws_one")
    three = guard.prepare("ws_three", POLICY)
    assert three["identity"]["subuid_start"] == 100000


def test_status_allocated_identity_only_then_prepare_reuses_it(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    subid_files.write()
    allocator = SubordinateIdAllocator(
        tmp_path / "guard-state",
        host_user="testuser",
        subuid_path=subid_files.subuid,
        subgid_path=subid_files.subgid,
        default_range_size=1024,
    )
    allocated = allocator.allocate("ws_a")
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    status = guard.status("ws_a")
    assert status["state"] == "allocated"
    assert status["identity"] == allocated.to_dict()
    assert status["scope"] is None
    prepared = guard.prepare("ws_a", POLICY)
    assert prepared["identity"]["subuid_start"] == allocated.subuid_start
    assert prepared["idempotent"] is False
    assert guard.status("ws_missing")["state"] == "absent"


def test_stale_status_and_cleanup_never_signal_pids(
    tmp_path, subid_files, fake_systemd, fake_cgroup, monkeypatch
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    guard.prepare("ws_a", POLICY)
    fake_systemd.flag("status_inactive")

    def fail_kill(*args, **kwargs):
        raise AssertionError("os.kill must not be called")

    monkeypatch.setattr(os, "kill", fail_kill)
    if hasattr(os, "killpg"):
        monkeypatch.setattr(os, "killpg", fail_kill)

    status = guard.status("ws_a")
    assert status["state"] == "stale"
    assert status["scope"]["active"] is False
    result = guard.cleanup_stale()
    assert result["cleaned"] == ["ws_a"]
    assert result["active"] == []
    assert guard.allocator.get("ws_a") is None
    assert guard.status("ws_a")["state"] == "released"


def test_prepare_replaces_stale_scope(tmp_path, subid_files, fake_systemd, fake_cgroup):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    first = guard.prepare("ws_a", POLICY)
    unit = "guardian-workspace-ws_a.service"
    (fake_systemd.units / f"{unit}.json").unlink()
    assert guard.status("ws_a")["state"] == "stale"
    second = guard.prepare("ws_a", POLICY)
    assert second["idempotent"] is False
    assert second["identity"]["subuid_start"] == first["identity"]["subuid_start"]
    assert second["scope"]["active"] is True
    runs = [
        event for event in fake_systemd.events() if event["prog"] == "systemd-run"
    ]
    assert len(runs) == 2
    assert guard.status("ws_a")["state"] == "active"


def test_prepare_reconciles_mismatched_identity_state(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    guard.prepare("ws_a", POLICY)
    payload = json.loads(guard.state_path.read_text(encoding="utf-8"))
    payload["workspaces"]["ws_a"]["identity"]["subuid_start"] = 199999
    guard.state_path.write_text(json.dumps(payload), encoding="utf-8")
    assert guard.status("ws_a")["state"] == "stale"
    # Prepare detects the mismatched persisted identity, cleans the old scope
    # and allocation safely, then allocates a fresh consistent identity.
    reconciled = guard.prepare("ws_a", POLICY)
    assert reconciled["idempotent"] is False
    assert reconciled["identity"]["subuid_start"] == 100000
    assert reconciled["scope"]["active"] is True
    assert guard.status("ws_a")["state"] == "active"


def test_cleanup_stale_cleans_missing_identity_record(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    guard.prepare("ws_a", POLICY)
    guard.allocator.release("ws_a")
    status = guard.status("ws_a")
    assert status["state"] == "stale"
    result = guard.cleanup_stale()
    assert result["cleaned"] == ["ws_a"]
    assert guard.cgroup_guard.status("ws_a").active is False


def test_direct_backend_host_guard_lifecycle(
    tmp_path, subid_files, fake_systemd, fake_cgroup, monkeypatch
):
    subuid, subgid, owner = subid_files.write()
    cgroup_guard = CgroupGuard(
        backend="cgroup",
        cgroup_root=fake_cgroup.root,
        fs=fake_cgroup.fs,
        proc_root=fake_cgroup.proc_root,
        command_timeout=5.0,
    )
    config = HostGuardConfig(
        state_dir=tmp_path / "guard-state-direct",
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        range_size=1024,
        backend="cgroup",
        cgroup_root=fake_cgroup.root,
        systemd_run_path=fake_systemd.systemd_run,
        systemctl_path=fake_systemd.systemctl,
        cgroup_mount=fake_systemd.cgroup_mount,
        proc_root=fake_cgroup.proc_root,
    )
    guard = HostGuard(config, cgroup_guard=cgroup_guard)
    prepared = guard.prepare("ws_d", POLICY)
    assert prepared["backend"] == "cgroup"
    assert prepared["scope"]["active"] is True
    assert prepared["scope"]["timer_enforced"] is False
    path = fake_cgroup.root / "guardian-workspace-ws_d"
    assert path in fake_cgroup.fs.dirs
    assert fake_cgroup.fs.files[path / "pids.max"].strip() == "64"
    cgroup_guard.attach("ws_d", 4242)

    def fail_kill(*args, **kwargs):
        raise AssertionError("os.kill must not be called")

    monkeypatch.setattr(os, "kill", fail_kill)
    if hasattr(os, "killpg"):
        monkeypatch.setattr(os, "killpg", fail_kill)
    released = guard.cleanup("ws_d")
    assert released["released"] is True
    assert released["scope"]["active"] is False
    assert "4242" in fake_cgroup.fs.killed
    assert path not in fake_cgroup.fs.dirs
    assert guard.allocator.get("ws_d") is None


def test_cleanup_without_backend_and_without_record_still_releases_identity(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    subuid, subgid, owner = subid_files.write()
    config = HostGuardConfig(
        state_dir=tmp_path / "guard-state-unavailable",
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        range_size=1024,
        backend="cgroup",
        cgroup_root=tmp_path / "missing-cgroup-root",
        systemd_run_path=fake_systemd.systemd_run,
        systemctl_path=fake_systemd.systemctl,
    )
    guard = HostGuard(config)
    allocator = SubordinateIdAllocator(
        config.state_dir,
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=1024,
    )
    allocator.allocate("ws_a")
    result = guard.cleanup("ws_a")
    assert result["released"] is True
    assert result["scope_cleanup_skipped"] is True
    assert result["identity"]["state"] == "released"
    assert allocator.get("ws_a") is None
    missing = guard.cleanup("ws_never")
    assert missing["released"] is False


def test_cleanup_absent_and_file_state_errors(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    assert guard.cleanup("ws_never")["released"] is False
    assert guard.cleanup_stale() == {"cleaned": [], "active": []}
    guard.prepare("ws_a", POLICY)
    guard.state_path.write_text("{broken", encoding="utf-8")
    with pytest.raises(HostGuardStateError):
        guard.status("ws_a")
    guard.state_path.write_text('{"version": 1, "workspaces": {}}\n', encoding="utf-8")
    os.chmod(guard.state_path, 0o644)
    with pytest.raises(HostGuardStateError):
        guard.status("ws_a")


def test_state_symlink_rejected(tmp_path, subid_files, fake_systemd, fake_cgroup):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    target = tmp_path / "target.json"
    target.write_text('{"version": 1, "workspaces": {}}\n', encoding="utf-8")
    guard.state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    guard.state_path.symlink_to(target)
    with pytest.raises(HostGuardStateError):
        guard.status("ws_a")


def test_config_validation(tmp_path, subid_files):
    subuid, subgid, owner = subid_files.write()
    with pytest.raises(ValidationError):
        HostGuardConfig(state_dir=tmp_path / "s", backend="bad")
    with pytest.raises(ValidationError):
        HostGuardConfig(state_dir=tmp_path / "s", range_size=0)
    with pytest.raises(ValidationError):
        HostGuardConfig(state_dir=tmp_path / "s", subuid_path="relative")
    with pytest.raises(ValidationError):
        HostGuardConfig(
            state_dir=tmp_path / "s",
            systemd_run_path="relative",
        )
    with pytest.raises(ValidationError):
        HostGuardConfig(state_dir=tmp_path / "s", command_timeout=float("nan"))
    with pytest.raises(ValidationError):
        HostGuardConfig(
            state_dir=tmp_path / "s",
            host_user="bad user",
        )
    config = HostGuardConfig(
        state_dir=tmp_path / "s2",
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        range_size=123,
    )
    assert config.range_size == 123
    assert stat.S_IMODE(config.state_dir.stat().st_mode) == 0o700


def test_status_listing_includes_identities_and_workspaces(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    guard.prepare("ws_a", POLICY)
    guard.allocator.allocate("ws_id_only")
    listing = guard.status()
    assert "workspaces" in listing and "identities" in listing
    ids = {entry["public_id"]: entry for entry in listing["workspaces"]}
    assert ids["ws_a"]["state"] == "active"
    assert ids["ws_id_only"]["state"] == "allocated"
    assert {item["public_id"] for item in listing["identities"]} == {
        "ws_a",
        "ws_id_only",
    }
