"""Exact-PID process inspection and termination helpers using /proc."""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path

from .errors import NetworkEnforceError


def _stat_fields(pid: int) -> list[str] | None:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None
    try:
        data = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    end = data.rfind(")")
    if end < 0:
        return None
    rest = data[end + 2 :].split()
    if len(rest) < 20:
        return None
    return rest


def read_proc_state(pid: int) -> str | None:
    fields = _stat_fields(pid)
    if not fields:
        return None
    return fields[0]


def read_starttime(pid: int) -> int | None:
    """Return field 22 (starttime in clock ticks since boot) from /proc/pid/stat."""

    fields = _stat_fields(pid)
    if not fields:
        return None
    try:
        return int(fields[19])
    except (TypeError, ValueError):
        return None


def read_cmdline(pid: int) -> list[str] | None:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None
    if not raw:
        return []
    parts = raw.split(b"\0")
    if parts and parts[-1] == b"":
        parts.pop()
    return [os.fsdecode(part) for part in parts]


def read_ns_link(pid: int, namespace: str) -> str | None:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None
    try:
        return os.readlink(f"/proc/{pid}/ns/{namespace}")
    except OSError:
        return None


def is_live_with_starttime(pid: int, starttime: int) -> bool:
    state = read_proc_state(pid)
    if state is None or state in {"Z", "X", "x"}:
        return False
    return read_starttime(pid) == starttime


def process_matches(
    pid: int,
    starttime: int,
    cmdline: list[str] | tuple[str, ...] | None,
    *,
    netns_link: str | None = None,
    userns_link: str | None = None,
) -> bool:
    """Return True only if ``pid`` is the same live process we recorded."""

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1 or pid == os.getpid():
        return False
    if not is_live_with_starttime(pid, starttime):
        return False
    if cmdline is not None:
        actual = read_cmdline(pid)
        if actual is None or actual != list(cmdline):
            return False
    if netns_link is not None and read_ns_link(pid, "net") != netns_link:
        return False
    if userns_link is not None and read_ns_link(pid, "user") != userns_link:
        return False
    return True


def _try_reap(pid: int, popen=None) -> None:
    if popen is not None:
        try:
            popen.poll()
            if popen.returncode is not None:
                return
        except OSError:
            return
    try:
        waited, _status = os.waitpid(pid, os.WNOHANG)
        del waited
    except (ChildProcessError, OSError):
        pass


def terminate_verified_process(
    pid: int,
    starttime: int,
    cmdline: list[str] | tuple[str, ...],
    *,
    timeout: float,
    netns_link: str | None = None,
    userns_link: str | None = None,
    popen=None,
) -> bool:
    """Terminate exactly the verified process, never a reused/unrelated PID.

    Returns True when the recorded live process matched and termination was
    attempted, False when it was already gone or no longer matched.
    """

    if not process_matches(
        pid,
        starttime,
        cmdline,
        netns_link=netns_link,
        userns_link=userns_link,
    ):
        _try_reap(pid, popen)
        return False

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        _try_reap(pid, popen)
        return False
    except PermissionError as exc:
        raise NetworkEnforceError(f"Not permitted to terminate recorded process {pid}: {exc}") from exc

    wait_seconds = max(0.2, min(float(timeout), 5.0))
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if popen is not None:
            try:
                if popen.poll() is not None:
                    return True
            except OSError:
                pass
        _try_reap(pid, popen)
        if not is_live_with_starttime(pid, starttime):
            return True
        time.sleep(0.02)

    # Re-verify the exact process immediately before escalating.
    if process_matches(
        pid,
        starttime,
        cmdline,
        netns_link=netns_link,
        userns_link=userns_link,
    ):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            raise NetworkEnforceError(f"Not permitted to kill recorded process {pid}: {exc}") from exc
        kill_deadline = time.monotonic() + 1.0
        while time.monotonic() < kill_deadline:
            if popen is not None:
                try:
                    if popen.poll() is not None:
                        return True
                except OSError:
                    pass
            _try_reap(pid, popen)
            if not is_live_with_starttime(pid, starttime):
                return True
            time.sleep(0.02)
        raise NetworkEnforceError(f"Recorded process {pid} did not terminate after SIGKILL.")
    return True
