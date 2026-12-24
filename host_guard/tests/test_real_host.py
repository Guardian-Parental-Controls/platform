"""Optional real-host verification.

These tests skip gracefully when Linux, systemd user manager, or delegated
cgroup v2 is unavailable.  They never use root and never signal unverified
PIDs; the direct cgroup test only kills processes placed in its own unique
cgroup via cgroup.kill.
"""

from __future__ import annotations

import os
import pwd
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from guardian_host_guard import (
    CgroupControlError,
    CgroupGuard,
    CgroupLimits,
    CgroupUnavailableError,
    HostGuard,
    HostGuardConfig,
    IdentityCollisionError,
    SubordinateIdAllocator,
    parse_owner_ranges,
    podman_gid_map_spec,
    podman_uid_map_spec,
    verify_process_identity,
)

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="rootless host identity/cgroup checks require Linux",
)

SYSTEMD_RUN = shutil.which("systemd-run") or "/usr/bin/systemd-run"
SYSTEMCTL = shutil.which("systemctl") or "/usr/bin/systemctl"


def _systemd_unavailable_reason() -> str | None:
    if not Path(SYSTEMD_RUN).is_file() or not os.access(SYSTEMD_RUN, os.X_OK):
        return f"systemd-run is not executable: {SYSTEMD_RUN}"
    if not Path(SYSTEMCTL).is_file() or not os.access(SYSTEMCTL, os.X_OK):
        return f"systemctl is not executable: {SYSTEMCTL}"
    try:
        result = subprocess.run(
            [SYSTEMCTL, "--user", "show-environment"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"systemd user manager probe failed: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[:200]
        return f"systemd user manager is unavailable: {detail}"
    return None


def _require_systemd_user() -> None:
    reason = _systemd_unavailable_reason()
    if reason is not None:
        pytest.skip(reason)


def _combined(result: subprocess.CompletedProcess[str]) -> str:
    return ((result.stdout or "") + "\n" + (result.stderr or "")).lower()


def _skip_if_env_error(combined: str) -> None:
    if any(
        token in combined
        for token in (
            "failed to connect to bus",
            "not been booted with systemd",
            "permission denied",
            "operation not permitted",
            "could not execute",
        )
    ):
        pytest.skip(f"systemd user environment unavailable: {combined.strip()[:200]}")


def _cleanup_unit(unit: str) -> None:
    try:
        subprocess.run(
            [SYSTEMCTL, "--user", "stop", unit],
            capture_output=True,
            timeout=5,
            check=False,
        )
        subprocess.run(
            [SYSTEMCTL, "--user", "reset-failed", unit],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def test_real_subuid_subgid_parse_and_allocation(tmp_path):
    subuid = Path("/etc/subuid")
    subgid = Path("/etc/subgid")
    if not subuid.is_file() or not subgid.is_file():
        pytest.skip("/etc/subuid or /etc/subgid is missing")
    username = pwd.getpwuid(os.geteuid()).pw_name
    try:
        uid_ranges = parse_owner_ranges(subuid, username)
        gid_ranges = parse_owner_ranges(subgid, username)
    except IdentityCollisionError as exc:
        pytest.skip(f"host subordinate ID files have collisions: {exc}")
    if not uid_ranges or not gid_ranges:
        pytest.skip(f"no subordinate UID/GID ranges configured for {username}")
    assert all(item.owner == username for item in uid_ranges + gid_ranges)

    max_uid = max(item.count for item in uid_ranges)
    max_gid = max(item.count for item in gid_ranges)
    range_size = min(1024, max_uid, max_gid)
    allocator = SubordinateIdAllocator(
        tmp_path / "real-state",
        host_user=username,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=range_size,
    )
    public_id = f"ws_real_{uuid.uuid4().hex[:10]}"
    identity = allocator.allocate(public_id)
    assert any(
        item.start <= identity.subuid_start
        and identity.subuid_end <= item.end
        for item in uid_ranges
    )
    assert any(
        item.start <= identity.subgid_start
        and identity.subgid_end <= item.end
        for item in gid_ranges
    )
    assert identity.subuid_count == range_size
    assert identity.subgid_count == range_size
    released = allocator.release(public_id)
    assert released is not None and released.state == "released"


def test_real_systemd_run_memory_and_runtime_limits():
    """Required probe: MemoryMax=64M + RuntimeMaxSec=1 must expire the unit."""

    _require_systemd_user()
    unit = f"guardian-host-guard-probe-{uuid.uuid4().hex[:12]}.service"
    argv = [
        SYSTEMD_RUN,
        "--user",
        f"--unit={unit}",
        "--collect",
        "--property=MemoryMax=64M",
        "--property=RuntimeMaxSec=1",
        "--wait",
        "/bin/sh",
        "-c",
        "exec /bin/sleep 10",
    ]
    started = time.monotonic()
    try:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"systemd-run probe unavailable: {exc}")
    finally:
        _cleanup_unit(unit)
    elapsed = time.monotonic() - started
    combined = _combined(result)
    _skip_if_env_error(combined)
    assert result.returncode != 0
    assert elapsed < 8.0
    assert "timeout" in combined, combined[:500]


def test_real_systemd_memory_max_oom_kill():
    """Optional stronger evidence: touched memory is OOM-killed at MemoryMax."""

    _require_systemd_user()
    python = "/usr/bin/python3" if Path("/usr/bin/python3").is_file() else sys.executable
    unit = f"guardian-host-guard-oom-{uuid.uuid4().hex[:12]}.service"
    script = (
        "a=bytearray(64*1024*1024); "
        "a[::4096]=b'x'*(64*1024*1024//4096); "
        "print('survived')"
    )
    argv = [
        SYSTEMD_RUN,
        "--user",
        f"--unit={unit}",
        "--collect",
        "--property=MemoryMax=32M",
        "--property=MemorySwapMax=0",
        "--property=RuntimeMaxSec=10",
        "--wait",
        python,
        "-c",
        script,
    ]
    try:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"systemd-run memory probe unavailable: {exc}")
    finally:
        _cleanup_unit(unit)
    combined = _combined(result)
    _skip_if_env_error(combined)
    if "unknown property" in combined or "not supported" in combined:
        pytest.skip("systemd user manager does not support MemorySwapMax in this environment")
    assert result.returncode != 0
    assert "oom-kill" in combined, combined[:500]
    assert "survived" not in combined


def test_real_cgroup_guard_systemd_timer():
    _require_systemd_user()
    public_id = f"ws_real_{uuid.uuid4().hex[:10]}"
    guard = CgroupGuard(backend="systemd")
    limits = CgroupLimits(cpu_cores=1, memory_mb=512, pids=64, runtime_sec=2)
    started = False
    try:
        try:
            status = guard.start(public_id, limits)
        except CgroupControlError as exc:
            if any(
                token in str(exc).lower()
                for token in ("permission denied", "bus", "not been booted", "operation not permitted")
            ):
                pytest.skip(f"systemd user units unavailable: {exc}")
            raise
        started = True
        assert status.active is True
        assert status.backend == "systemd"
        assert status.timer_enforced is True
        assert status.limits["cpu_quota_percent"] == 100
        assert status.limits["memory_max_bytes"] == 512 * 1024 * 1024
        assert status.limits["pids_max"] == 64
        assert status.limits["runtime_sec"] == 2

        deadline = time.monotonic() + 8.0
        current = status
        while time.monotonic() < deadline:
            current = guard.status(public_id)
            if not current.active:
                break
            time.sleep(0.2)
        assert current.active is False, "RuntimeMaxSec did not stop the workspace unit"
    finally:
        if started:
            guard.cleanup(public_id)
        else:
            _cleanup_unit(f"guardian-workspace-{public_id}.service")


def test_real_host_guard_prepare_timer_and_stale_cleanup(tmp_path, monkeypatch):
    _require_systemd_user()
    subuid = Path("/etc/subuid")
    subgid = Path("/etc/subgid")
    if not subuid.is_file() or not subgid.is_file():
        pytest.skip("/etc/subuid or /etc/subgid is missing")
    username = pwd.getpwuid(os.geteuid()).pw_name
    uid_ranges = parse_owner_ranges(subuid, username)
    gid_ranges = parse_owner_ranges(subgid, username)
    if not uid_ranges or not gid_ranges:
        pytest.skip(f"no subordinate UID/GID ranges configured for {username}")
    range_size = min(
        1024,
        max(item.count for item in uid_ranges),
        max(item.count for item in gid_ranges),
    )
    config = HostGuardConfig(
        state_dir=tmp_path / "real-guard-state",
        host_user=username,
        subuid_path=subuid,
        subgid_path=subgid,
        range_size=range_size,
        backend="systemd",
    )
    guard = HostGuard(config)
    public_id = f"ws_real_{uuid.uuid4().hex[:10]}"
    unit = f"guardian-workspace-{public_id}.service"
    try:
        try:
            prepared = guard.prepare(
                public_id,
                {"cpu_cores": 1, "memory_mb": 512, "pids": 64, "runtime_sec": 1},
            )
        except CgroupControlError as exc:
            if any(
                token in str(exc).lower()
                for token in ("permission denied", "bus", "not been booted", "operation not permitted")
            ):
                pytest.skip(f"systemd user units unavailable: {exc}")
            raise
        assert prepared["state"] == "active"
        assert prepared["scope"]["timer_enforced"] is True
        assert prepared["identity"]["subuid_count"] == range_size
        assert os.stat(guard.state_path).st_mode & 0o077 == 0

        deadline = time.monotonic() + 8.0
        status = prepared
        while time.monotonic() < deadline:
            status = guard.status(public_id)
            if status["state"] == "stale":
                break
            time.sleep(0.2)
        assert status["state"] == "stale"

        def fail_kill(*args, **kwargs):
            raise AssertionError("os.kill must not be called")

        monkeypatch.setattr(os, "kill", fail_kill)
        if hasattr(os, "killpg"):
            monkeypatch.setattr(os, "killpg", fail_kill)
        cleaned = guard.cleanup_stale()
        assert public_id in cleaned["cleaned"]
        assert guard.allocator.get(public_id) is None
        assert guard.status(public_id)["state"] == "released"
    finally:
        try:
            guard.cleanup(public_id)
        except Exception:
            pass
        _cleanup_unit(unit)


def test_real_cgroup_guard_delegated_direct():
    try:
        guard = CgroupGuard(backend="cgroup")
        backend = guard.backend
    except CgroupUnavailableError as exc:
        pytest.skip(f"no writable delegated cgroup v2 subtree: {exc}")
    assert backend == "cgroup"
    public_id = f"ws_real_{uuid.uuid4().hex[:10]}"
    limits = CgroupLimits(cpu_cores=1, memory_mb=512, pids=32, runtime_sec=2)
    child = None
    cgroup_path: str | None = None
    try:
        status = guard.start(public_id, limits)
        assert status.active is True
        assert status.backend == "cgroup"
        assert status.timer_enforced is False
        assert status.cgroup_path is not None
        cgroup_path = status.cgroup_path
        path = Path(cgroup_path)
        assert path.is_dir()
        assert (path / "memory.max").read_text(encoding="ascii").strip() == str(
            512 * 1024 * 1024
        )
        assert (path / "cpu.max").read_text(encoding="ascii").strip().startswith("100000 ")
        assert (path / "pids.max").read_text(encoding="ascii").strip() == "32"

        child = subprocess.Popen(
            ["/bin/sleep", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        attached = guard.attach(public_id, child.pid)
        assert str(child.pid) in attached.details["member_pids"]
        assert public_id in Path(f"/proc/{child.pid}/cgroup").read_text(encoding="utf-8")
        assert (path / "cgroup.procs").read_text(encoding="ascii").splitlines() == [
            str(child.pid)
        ]

        cleaned = guard.cleanup(public_id)
        assert cleaned.active is False
        assert not path.exists()
        child.wait(timeout=5)
        assert child.returncode is not None and child.returncode != 0
    finally:
        if child is not None and child.poll() is None:
            # Only used if guard cleanup itself failed; this is the test's own
            # verified child process.
            child.kill()
            child.wait(timeout=5)
        try:
            guard.cleanup(public_id)
        except Exception:
            pass


def _podman_safe_env() -> dict[str, str]:
    allowed = {
        "HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "TMPDIR",
        "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
        "DBUS_SESSION_BUS_ADDRESS", "SYSTEMD_USER_UNIT",
    }
    return {key: value for key, value in os.environ.items() if key in allowed}


def _find_local_podman_probe_image() -> str | None:
    podman = shutil.which("podman") or "/usr/bin/podman"
    for candidate in (
        "docker.io/library/python:3.11-slim",
        "docker.io/library/python:3.12-slim",
        "docker.io/library/alpine:3.20",
    ):
        try:
            result = subprocess.run(
                [podman, "image", "inspect", candidate, "--format", "{{.Id}}"],
                capture_output=True, text=True, timeout=15, check=False,
                env=_podman_safe_env(),
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0 and result.stdout.strip():
            return candidate
    return None


def test_real_podman_subuid_mapping_process_host_identity(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("rootless Podman identity mapping test requires a non-root user")
    podman = shutil.which("podman") or "/usr/bin/podman"
    if not Path(podman).is_file() or not os.access(podman, os.X_OK):
        pytest.skip("podman is unavailable")
    for tool in ("newuidmap", "newgidmap"):
        path = shutil.which(tool) or f"/usr/bin/{tool}"
        if not Path(path).is_file() or not os.access(path, os.X_OK):
            pytest.skip(f"{tool} is unavailable")
    env = _podman_safe_env()
    try:
        info = subprocess.run(
            [podman, "info", "--format", "{{.Host.Security.Rootless}}"],
            capture_output=True, text=True, timeout=15, check=False, env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"podman info probe failed: {exc}")
    if info.returncode != 0 or info.stdout.strip().lower() != "true":
        pytest.skip("Podman is not running rootless")
    image = _find_local_podman_probe_image()
    if image is None:
        pytest.skip("no local probe image is available for real-host Podman mapping")

    subuid = Path("/etc/subuid")
    subgid = Path("/etc/subgid")
    if not subuid.is_file() or not subgid.is_file():
        pytest.skip("/etc/subuid or /etc/subgid is missing")
    username = pwd.getpwuid(os.geteuid()).pw_name
    try:
        uid_ranges = parse_owner_ranges(subuid, username)
        gid_ranges = parse_owner_ranges(subgid, username)
    except IdentityCollisionError as exc:
        pytest.skip(f"host subordinate ID files have collisions: {exc}")
    if not uid_ranges or not gid_ranges:
        pytest.skip(f"no subordinate UID/GID ranges configured for {username}")
    range_size = min(
        1024,
        max(item.count for item in uid_ranges),
        max(item.count for item in gid_ranges),
    )
    allocator = SubordinateIdAllocator(
        tmp_path / "real-map-state",
        host_user=username,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=range_size,
    )
    public_id = f"ws_realmap_{uuid.uuid4().hex[:10]}"
    identity = allocator.allocate(public_id)
    container = f"guardian-hostguard-map-{uuid.uuid4().hex[:12]}"
    try:
        try:
            created = subprocess.run(
                [
                    podman, "run", "--detach",
                    "--name", container,
                    "--pull=never",
                    "--restart=no",
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--uidmap", podman_uid_map_spec(identity),
                    "--gidmap", podman_gid_map_spec(identity),
                    "--user", "0:0",
                    image, "sleep", "30",
                ],
                capture_output=True, text=True, timeout=60, check=False, env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            pytest.fail(f"real podman mapping launch failed to start: {exc}")
        if created.returncode != 0:
            detail = (created.stderr or created.stdout or "").strip()
            if any(
                token in detail.lower()
                for token in (
                    "permission denied", "operation not permitted",
                    "newuidmap", "newgidmap", "cannot clone",
                )
            ):
                pytest.skip(f"host rootless subordinate mapping unavailable: {detail[:300]}")
            raise AssertionError(f"podman mapping launch failed: {detail[:500]}")
        try:
            inspected = subprocess.run(
                [podman, "inspect", "--format", "{{.State.Pid}}", container],
                capture_output=True, text=True, timeout=15, check=False, env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            pytest.fail(f"could not inspect mapped container: {exc}")
        assert inspected.returncode == 0, inspected.stderr
        raw_pid = inspected.stdout.strip()
        assert raw_pid.isdigit(), raw_pid
        pid = int(raw_pid)
        assert pid > 1
        observed = verify_process_identity(
            pid, identity, host_uid=os.geteuid(), host_gid=os.getegid(),
        )
        assert observed.effective_uid == identity.subuid_start
        assert observed.effective_gid == identity.subgid_start
        assert observed.effective_uid != os.geteuid()
        assert observed.effective_gid != os.getegid()
        assert all(
            identity.subuid_start <= uid < identity.subuid_end
            for uid in observed.uids
        )
        assert all(
            identity.subgid_start <= gid < identity.subgid_end
            for gid in observed.gids
        )
        uid_map = Path(f"/proc/{pid}/uid_map").read_text(encoding="ascii")
        gid_map = Path(f"/proc/{pid}/gid_map").read_text(encoding="ascii")
        assert f"{identity.subuid_start}" in uid_map
        assert f"{identity.subgid_start}" in gid_map
    finally:
        try:
            subprocess.run(
                [podman, "rm", "--force", container],
                capture_output=True, text=True, timeout=30, check=False, env=env,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        allocator.release(public_id)
