"""Validated per-workspace resource limits and policy mapping."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .errors import HostGuardStateError, LimitError

MIN_CPU_CORES = 1
MAX_CPU_CORES = 4
MIN_MEMORY_MB = 512
MAX_MEMORY_MB = 8192
MIN_PIDS = 1
MAX_PIDS = 256  # matches supervisor PIDS_LIMIT = 256
MIN_SESSION_MINUTES = 15
MAX_SESSION_MINUTES = 480
MIN_RUNTIME_SEC = 1
MAX_RUNTIME_SEC = MAX_SESSION_MINUTES * 60  # 28800

DEFAULT_CPU_CORES = 2
DEFAULT_MEMORY_MB = 4096
DEFAULT_PIDS = MAX_PIDS
DEFAULT_RUNTIME_SEC = 7200

CPU_PERIOD_USEC = 100_000
BYTES_PER_MB = 1024 * 1024


def _require_int(value: object, *, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LimitError(f"{field} must be an integer between {minimum} and {maximum}.")
    if not minimum <= value <= maximum:
        raise LimitError(f"{field} must be between {minimum} and {maximum}: {value}")
    return value


@dataclass(frozen=True)
class CgroupLimits:
    """Strict kernel cgroup bounds for one workspace.

    CPU is expressed in whole cores (1..4, matching the supervisor policy) and
    rendered as a systemd CPUQuota percentage / cgroup v2 cpu.max quota.
    Memory is 512..8192 MB.  PIDs are capped at 256 to match the supervisor
    container limit.  Runtime is 1..28800 seconds (the supervisor policy
    ceiling is 480 minutes); the supervisor normally passes 900..28800 via
    session_minutes, while short lifetimes are useful for enforcement probes.
    """

    cpu_cores: int = DEFAULT_CPU_CORES
    memory_mb: int = DEFAULT_MEMORY_MB
    pids: int = DEFAULT_PIDS
    runtime_sec: int = DEFAULT_RUNTIME_SEC

    def __post_init__(self) -> None:
        _require_int(
            self.cpu_cores, field="cpu_cores", minimum=MIN_CPU_CORES, maximum=MAX_CPU_CORES
        )
        _require_int(
            self.memory_mb, field="memory_mb", minimum=MIN_MEMORY_MB, maximum=MAX_MEMORY_MB
        )
        _require_int(self.pids, field="pids", minimum=MIN_PIDS, maximum=MAX_PIDS)
        _require_int(
            self.runtime_sec,
            field="runtime_sec",
            minimum=MIN_RUNTIME_SEC,
            maximum=MAX_RUNTIME_SEC,
        )

    @property
    def cpu_quota_percent(self) -> int:
        return self.cpu_cores * 100

    @property
    def cpu_quota_micros(self) -> int:
        return self.cpu_cores * CPU_PERIOD_USEC

    @property
    def memory_max_bytes(self) -> int:
        return self.memory_mb * BYTES_PER_MB

    def systemd_properties(self) -> tuple[str, ...]:
        return (
            f"MemoryMax={self.memory_max_bytes}",
            "MemorySwapMax=0",
            f"CPUQuota={self.cpu_quota_percent}%",
            f"TasksMax={self.pids}",
            f"RuntimeMaxSec={self.runtime_sec}",
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "cpu_cores": self.cpu_cores,
            "memory_mb": self.memory_mb,
            "pids": self.pids,
            "runtime_sec": self.runtime_sec,
        }

    @classmethod
    def from_dict(cls, data: object) -> "CgroupLimits":
        if not isinstance(data, Mapping):
            raise HostGuardStateError("Limits record must be a JSON object.")
        required = ("cpu_cores", "memory_mb", "pids", "runtime_sec")
        missing = [key for key in required if key not in data]
        if missing:
            raise HostGuardStateError(
                f"Limits record is missing fields: {', '.join(missing)}."
            )
        try:
            return cls(
                cpu_cores=data["cpu_cores"],
                memory_mb=data["memory_mb"],
                pids=data["pids"],
                runtime_sec=data["runtime_sec"],
            )
        except LimitError as exc:
            raise HostGuardStateError(f"Invalid persisted limits: {exc}") from exc

    @classmethod
    def from_policy(cls, policy: object) -> "CgroupLimits":
        """Build limits from a supervisor policy mapping or a CgroupLimits.

        Accepts either ``{"quotas": {...}, ...}`` or a bare quotas mapping with
        ``cpu_cores``, ``memory_mb`` and optional ``pids``, ``runtime_sec`` or
        ``session_minutes``.  When ``session_minutes`` is supplied it must obey
        the supervisor policy bounds 15..480.
        """

        if isinstance(policy, cls):
            return policy
        if not isinstance(policy, Mapping):
            raise LimitError("policy must be a CgroupLimits or a mapping with quotas.")
        quotas = policy.get("quotas") if "quotas" in policy else policy
        if not isinstance(quotas, Mapping):
            raise LimitError("policy['quotas'] must be a mapping.")
        if "cpu_cores" not in quotas:
            raise LimitError("policy is missing quotas.cpu_cores.")
        if "memory_mb" not in quotas:
            raise LimitError("policy is missing quotas.memory_mb.")

        pids = quotas.get("pids", DEFAULT_PIDS)
        if "runtime_sec" in quotas:
            runtime_sec = quotas["runtime_sec"]
        elif "session_minutes" in quotas:
            session_minutes = _require_int(
                quotas["session_minutes"],
                field="session_minutes",
                minimum=MIN_SESSION_MINUTES,
                maximum=MAX_SESSION_MINUTES,
            )
            runtime_sec = session_minutes * 60
        else:
            runtime_sec = DEFAULT_RUNTIME_SEC

        return cls(
            cpu_cores=quotas["cpu_cores"],
            memory_mb=quotas["memory_mb"],
            pids=pids,
            runtime_sec=runtime_sec,
        )
