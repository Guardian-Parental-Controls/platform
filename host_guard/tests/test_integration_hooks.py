"""Tests for HostGuard preflight and process attachment hooks."""

from __future__ import annotations

import pytest

from guardian_host_guard import HostGuard, HostGuardConfig, HostGuardStateError


POLICY = {
    "cpu_cores": 1,
    "memory_mb": 512,
    "pids": 64,
    "session_minutes": 15,
}


def _guard(tmp_path, subid_files, fake_systemd, fake_cgroup, **overrides):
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
    return HostGuard(HostGuardConfig(**params))


def test_host_guard_preflight_reports_backend_and_available_ranges(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    report = guard.preflight()
    assert report["ok"] is True
    assert report["backend"] == "systemd"
    assert report["backend_error"] is None
    assert report["host_user"] == "testuser"
    assert report["range_size"] == 1024
    assert report["subuid_available"] is True
    assert report["subgid_available"] is True
    assert report["subuid_start"] == 100000
    assert report["subgid_start"] == 100000
    assert report["active_identities"] == 0
    assert guard.allocator.get("ws_preflight") is None

    prepared = guard.prepare("ws_a", POLICY)
    after = guard.preflight()
    assert after["ok"] is True
    assert after["active_identities"] == 1
    assert after["subuid_start"] == prepared["identity"]["subuid_start"] + 1024

    too_large = _guard(
        tmp_path, subid_files, fake_systemd, fake_cgroup,
        state_dir=tmp_path / "guard-state-large", range_size=50000,
    )
    failed = too_large.preflight()
    assert failed["ok"] is False
    assert failed["subuid_available"] is False
    assert failed["subgid_available"] is False
    assert "Insufficient available subordinate UID IDs" in failed["subuid_error"]


def test_host_guard_preflight_reports_unavailable_backend(
    tmp_path, subid_files
):
    subuid, subgid, owner = subid_files.write()
    guard = HostGuard(HostGuardConfig(
        state_dir=tmp_path / "guard-state-no-backend",
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        range_size=1024,
        backend="systemd",
        systemd_run_path=tmp_path / "missing-systemd-run",
        systemctl_path=tmp_path / "missing-systemctl",
    ))
    report = guard.preflight()
    assert report["ok"] is False
    assert report["backend"] is None
    assert report["backend_error"]
    assert report["subuid_available"] is True


def test_host_guard_attach_requires_active_scope_and_attaches_pid(
    tmp_path, subid_files, fake_systemd, fake_cgroup
):
    guard = _guard(tmp_path, subid_files, fake_systemd, fake_cgroup)
    with pytest.raises(HostGuardStateError):
        guard.attach("ws_a", 4242)
    guard.prepare("ws_a", POLICY)
    scope = guard.attach("ws_a", 4242)
    assert scope.active is True
    unit = "guardian-workspace-ws_a.service"
    procs = fake_systemd.cgroup_mount / "fake.slice" / unit / "cgroup.procs"
    assert "4242" in procs.read_text(encoding="utf-8").splitlines()
    with pytest.raises(Exception):
        guard.attach("ws_a", 999999)
    fake_systemd.flag("status_inactive")
    with pytest.raises(HostGuardStateError):
        guard.attach("ws_a", 4343)
