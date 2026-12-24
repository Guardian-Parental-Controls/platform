"""Unit tests for CgroupLimits, policy mapping and systemd argv construction."""

from __future__ import annotations

import pytest

from guardian_host_guard import (
    CgroupLimits,
    HostGuardStateError,
    LimitError,
    ValidationError,
    build_systemd_run_argv,
    validate_unit_name,
    workspace_unit_name,
)


def test_cgroup_limits_defaults_and_derived_values():
    limits = CgroupLimits()
    assert limits.cpu_cores == 2
    assert limits.memory_mb == 4096
    assert limits.pids == 256
    assert limits.runtime_sec == 7200
    assert limits.cpu_quota_percent == 200
    assert limits.cpu_quota_micros == 200000
    assert limits.memory_max_bytes == 4096 * 1024 * 1024
    assert limits.systemd_properties() == (
        f"MemoryMax={4096 * 1024 * 1024}",
        "MemorySwapMax=0",
        "CPUQuota=200%",
        "TasksMax=256",
        "RuntimeMaxSec=7200",
    )
    assert CgroupLimits.from_dict(limits.to_dict()) == limits


@pytest.mark.parametrize(
    "kwargs",
    [
        {"cpu_cores": 0},
        {"cpu_cores": 5},
        {"cpu_cores": True},
        {"cpu_cores": 1.5},
        {"memory_mb": 511},
        {"memory_mb": 8193},
        {"memory_mb": False},
        {"pids": 0},
        {"pids": 257},
        {"pids": True},
        {"runtime_sec": 0},
        {"runtime_sec": 28801},
        {"runtime_sec": "60"},
    ],
)
def test_cgroup_limits_reject_out_of_policy_bounds(kwargs):
    with pytest.raises(LimitError):
        CgroupLimits(**kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"cpu_cores": 1, "memory_mb": 512, "pids": 1, "runtime_sec": 1},
        {"cpu_cores": 4, "memory_mb": 8192, "pids": 256, "runtime_sec": 28800},
    ],
)
def test_cgroup_limits_accept_policy_edges(kwargs):
    assert CgroupLimits(**kwargs).to_dict() == kwargs


def test_from_policy_mapping_and_session_minutes():
    limits = CgroupLimits.from_policy(
        {
            "cpu_cores": 1,
            "memory_mb": 512,
            "session_minutes": 15,
            "disk_mb": 4096,
        }
    )
    assert limits == CgroupLimits(cpu_cores=1, memory_mb=512, pids=256, runtime_sec=900)

    wrapped = CgroupLimits.from_policy(
        {
            "quotas": {
                "cpu_cores": 3,
                "memory_mb": 2048,
                "session_minutes": 480,
                "disk_mb": 100,
            },
            "network": {"mode": "gateway-only"},
        }
    )
    assert wrapped == CgroupLimits(cpu_cores=3, memory_mb=2048, pids=256, runtime_sec=28800)

    direct = CgroupLimits.from_policy(
        {"cpu_cores": 2, "memory_mb": 1024, "pids": 64, "runtime_sec": 60}
    )
    assert direct == CgroupLimits(cpu_cores=2, memory_mb=1024, pids=64, runtime_sec=60)
    existing = CgroupLimits(cpu_cores=1, memory_mb=512)
    assert CgroupLimits.from_policy(existing) is existing


@pytest.mark.parametrize(
    "policy",
    [
        None,
        "not-a-mapping",
        {},
        {"quotas": "bad"},
        {"cpu_cores": 2},
        {"memory_mb": 512},
        {"cpu_cores": 2, "memory_mb": 512, "session_minutes": 14},
        {"cpu_cores": 2, "memory_mb": 512, "session_minutes": 481},
        {"cpu_cores": 2, "memory_mb": 512, "session_minutes": True},
        {"cpu_cores": 9, "memory_mb": 512},
    ],
)
def test_from_policy_rejects_invalid_policies(policy):
    with pytest.raises(LimitError):
        CgroupLimits.from_policy(policy)


def test_from_dict_rejects_bad_records():
    with pytest.raises(HostGuardStateError):
        CgroupLimits.from_dict([])
    with pytest.raises(HostGuardStateError):
        CgroupLimits.from_dict({"cpu_cores": 1})
    with pytest.raises(HostGuardStateError):
        CgroupLimits.from_dict(
            {"cpu_cores": 9, "memory_mb": 512, "pids": 1, "runtime_sec": 1}
        )


def test_workspace_unit_name_and_validation():
    assert workspace_unit_name("ws_abc-123.x") == "guardian-workspace-ws_abc-123.x.service"
    with pytest.raises(ValidationError):
        workspace_unit_name("../escape")
    assert validate_unit_name("guardian-workspace-ws_a.service") == (
        "guardian-workspace-ws_a.service"
    )
    assert validate_unit_name("guardian-workspace-ws_a.scope", scope=True) == (
        "guardian-workspace-ws_a.scope"
    )
    with pytest.raises(ValidationError):
        validate_unit_name("bad name.service")
    with pytest.raises(ValidationError):
        validate_unit_name("guardian-workspace-ws_a.scope")

    with pytest.raises(ValidationError):
        validate_unit_name("guardian-workspace-ws_a.service", scope=True)


def test_build_systemd_run_argv_service_and_scope():
    limits = CgroupLimits(cpu_cores=1, memory_mb=512, pids=64, runtime_sec=30)
    command = ["/usr/bin/sleep", "infinity"]
    argv = build_systemd_run_argv(
        command,
        unit="guardian-workspace-ws_a.service",
        limits=limits,
    )
    assert argv == [
        "/usr/bin/systemd-run",
        "--user",
        "--unit=guardian-workspace-ws_a.service",
        "--property=MemoryMax=536870912",
        "--property=MemorySwapMax=0",
        "--property=CPUQuota=100%",
        "--property=TasksMax=64",
        "--property=RuntimeMaxSec=30",
        "--collect",
        "--",
        "/usr/bin/sleep",
        "infinity",
    ]

    wait_argv = build_systemd_run_argv(
        ["/bin/true"],
        unit="guardian-workspace-ws_a.service",
        limits=limits,
        wait=True,
        collect=False,
        working_directory="/tmp",
        systemd_run_path="/bin/systemd-run",
    )
    assert wait_argv[:2] == ["/bin/systemd-run", "--user"]
    assert "--collect" not in wait_argv
    assert "--wait" in wait_argv
    assert "--working-directory=/tmp" in wait_argv
    assert wait_argv[-2:] == ["--", "/bin/true"]

    scope_argv = build_systemd_run_argv(
        ["/bin/true"],
        unit="guardian-workspace-ws_a.scope",
        limits=limits,
        scope=True,
    )
    assert "--scope" in scope_argv
    assert "--unit=guardian-workspace-ws_a.scope" in scope_argv
    assert "--" in scope_argv


def test_build_systemd_run_argv_preserves_shell_metacharacters():
    limits = CgroupLimits(cpu_cores=1, memory_mb=512)
    argv = build_systemd_run_argv(
        ["/bin/echo", "hello; rm -rf /", "--not-an-option"],
        unit="guardian-workspace-ws_a.service",
        limits=limits,
    )
    separator = argv.index("--")
    assert argv[separator + 1 :] == ["/bin/echo", "hello; rm -rf /", "--not-an-option"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"command": []},
        {"command": "/bin/true"},
        {"command": ["/bin/echo", "a\x00b"]},
        {"command": ["", "arg"]},
        {"limits": "bad"},
        {"scope": True, "wait": True},
        {"unit": "bad unit.service"},
        {"unit": "guardian-workspace-ws_a.scope"},
        {"scope": True, "unit": "guardian-workspace-ws_a.service"},
        {"systemd_run_path": "systemd-run"},
        {"working_directory": "relative"},
    ],
)
def test_build_systemd_run_argv_rejects_invalid_inputs(kwargs):
    defaults = {
        "command": ["/bin/true"],
        "unit": "guardian-workspace-ws_a.service",
        "limits": CgroupLimits(cpu_cores=1, memory_mb=512),
    }
    defaults.update(kwargs)
    command = defaults.pop("command")
    with pytest.raises(ValidationError):
        build_systemd_run_argv(command, **defaults)
