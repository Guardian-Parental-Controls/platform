"""HostGuard orchestrator: identity allocation plus kernel cgroup scopes."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence

from .cgroup import CgroupGuard, ScopeStatus, validate_command_argv
from .errors import (
    CgroupError,
    CgroupUnavailableError,
    HostGuardError,
    HostGuardStateError,
    ValidationError,
)
from .fs import (
    atomic_write_private,
    ensure_private_dir,
    file_lock,
    read_private_file,
    validate_public_id,
)
from .identity import (
    DEFAULT_RANGE_SIZE,
    DEFAULT_SUBGID_PATH,
    DEFAULT_SUBUID_PATH,
    SubordinateIdAllocator,
    WorkspaceIdentity,
    current_host_user,
    validate_host_user,
    validate_range_size,
)
from .limits import CgroupLimits

STATE_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_abs_config_path(value: object, *, field: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise ValidationError(f"{field} must be an absolute path.")
    raw = os.fspath(value)
    if not isinstance(raw, str) or not raw or "\x00" in raw or not raw.startswith("/"):
        raise ValidationError(f"{field} must be an absolute path without NUL bytes.")
    return Path(raw)


@dataclass(frozen=True)
class HostGuardConfig:
    state_dir: Path
    host_user: str | None = None
    subuid_path: Path = DEFAULT_SUBUID_PATH
    subgid_path: Path = DEFAULT_SUBGID_PATH
    range_size: int = DEFAULT_RANGE_SIZE
    backend: str = "auto"
    systemd_run_path: Path = Path("/usr/bin/systemd-run")
    systemctl_path: Path = Path("/usr/bin/systemctl")
    cgroup_root: Path | None = None
    cgroup_mount: Path = Path("/sys/fs/cgroup")
    proc_root: Path = Path("/proc")
    command_timeout: float = 15.0

    def __post_init__(self) -> None:
        if not isinstance(self.state_dir, (str, os.PathLike)) or not os.fspath(self.state_dir):
            raise ValidationError("state_dir must be a directory path.")
        raw_state = Path(self.state_dir).expanduser()
        if not raw_state.is_absolute():
            raw_state = Path(os.path.abspath(raw_state))
        state_dir = ensure_private_dir(raw_state, create=True, parents=True)
        object.__setattr__(self, "state_dir", state_dir)
        object.__setattr__(
            self,
            "host_user",
            validate_host_user(current_host_user() if self.host_user is None else self.host_user),
        )
        object.__setattr__(
            self,
            "subuid_path",
            _validate_abs_config_path(self.subuid_path, field="subuid_path"),
        )
        object.__setattr__(
            self,
            "subgid_path",
            _validate_abs_config_path(self.subgid_path, field="subgid_path"),
        )
        object.__setattr__(self, "range_size", validate_range_size(self.range_size))
        if self.backend not in {"auto", "systemd", "cgroup"}:
            raise ValidationError("backend must be 'auto', 'systemd' or 'cgroup'.")
        object.__setattr__(
            self,
            "systemd_run_path",
            _validate_abs_config_path(self.systemd_run_path, field="systemd_run_path"),
        )
        object.__setattr__(
            self,
            "systemctl_path",
            _validate_abs_config_path(self.systemctl_path, field="systemctl_path"),
        )
        if self.cgroup_root is not None:
            object.__setattr__(
                self,
                "cgroup_root",
                _validate_abs_config_path(self.cgroup_root, field="cgroup_root"),
            )
        object.__setattr__(
            self,
            "cgroup_mount",
            _validate_abs_config_path(self.cgroup_mount, field="cgroup_mount"),
        )
        object.__setattr__(
            self,
            "proc_root",
            _validate_abs_config_path(self.proc_root, field="proc_root"),
        )
        if (
            isinstance(self.command_timeout, bool)
            or not isinstance(self.command_timeout, (int, float))
            or not math.isfinite(self.command_timeout)
            or self.command_timeout <= 0
        ):
            raise ValidationError("command_timeout must be a positive finite number.")
        object.__setattr__(self, "command_timeout", float(self.command_timeout))


class HostGuard:
    """Orchestrate persistent workspace identities and cgroup scopes."""

    def __init__(
        self,
        config: HostGuardConfig,
        *,
        cgroup_guard: CgroupGuard | None = None,
        allocator: SubordinateIdAllocator | None = None,
    ) -> None:
        if not isinstance(config, HostGuardConfig):
            raise ValidationError("config must be a HostGuardConfig instance.")
        self.config = config
        self.state_path = config.state_dir / "guard_state.json"
        self.lock_path = config.state_dir / ".guard.lock"
        self.allocator = (
            allocator
            if allocator is not None
            else SubordinateIdAllocator(
                config.state_dir,
                host_user=config.host_user,
                subuid_path=config.subuid_path,
                subgid_path=config.subgid_path,
                default_range_size=config.range_size,
            )
        )
        self.cgroup_guard = (
            cgroup_guard
            if cgroup_guard is not None
            else CgroupGuard(
                backend=config.backend,
                systemd_run_path=config.systemd_run_path,
                systemctl_path=config.systemctl_path,
                cgroup_root=config.cgroup_root,
                cgroup_mount=config.cgroup_mount,
                proc_root=config.proc_root,
                command_timeout=config.command_timeout,
            )
        )
        self._guard_cache: dict[str, CgroupGuard] = {}

    def _guard_for_backend(self, backend: str) -> CgroupGuard:
        if backend not in {"systemd", "cgroup"}:
            raise HostGuardStateError(f"Unknown backend in guard state: {backend!r}.")
        if backend == self.cgroup_guard.backend:
            return self.cgroup_guard
        cached = self._guard_cache.get(backend)
        if cached is not None:
            return cached
        guard = CgroupGuard(
            backend=backend,
            systemd_run_path=self.config.systemd_run_path,
            systemctl_path=self.config.systemctl_path,
            cgroup_root=self.config.cgroup_root,
            cgroup_mount=self.config.cgroup_mount,
            proc_root=self.config.proc_root,
            command_timeout=self.config.command_timeout,
        )
        self._guard_cache[backend] = guard
        return guard

    # -------------------------------------------------------------- state I/O

    def _load_state_unlocked(self) -> dict[str, object]:
        raw = read_private_file(self.state_path, missing_ok=True)
        if raw is None:
            return {"version": STATE_VERSION, "workspaces": {}}
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise HostGuardStateError(
                f"Guard state file {self.state_path} is not valid JSON."
            ) from exc
        if not isinstance(payload, dict) or payload.get("version") != STATE_VERSION:
            raise HostGuardStateError("Unsupported or invalid guard state version.")
        workspaces = payload.get("workspaces")
        if not isinstance(workspaces, dict):
            raise HostGuardStateError("Guard state 'workspaces' must be a JSON object.")
        validated: dict[str, dict[str, object]] = {}
        for key, raw_record in workspaces.items():
            public_id = validate_public_id(key)
            if not isinstance(raw_record, dict):
                raise HostGuardStateError(f"Guard record for {public_id!r} is not an object.")
            if raw_record.get("public_id") != public_id:
                raise HostGuardStateError(
                    f"Guard record key {public_id!r} does not match its public_id."
                )
            identity = WorkspaceIdentity.from_dict(raw_record.get("identity"))
            if identity.public_id != public_id:
                raise HostGuardStateError(
                    f"Workspace identity for {public_id!r} has a mismatched public_id."
                )
            if identity.host_user != self.allocator.host_user:
                raise HostGuardStateError(
                    f"Guard record {public_id!r} belongs to a different host_user."
                )
            limits = CgroupLimits.from_dict(raw_record.get("limits"))
            backend = raw_record.get("backend")
            if backend not in {"systemd", "cgroup"}:
                raise HostGuardStateError(
                    f"Guard record {public_id!r} has an invalid backend."
                )
            if raw_record.get("state") != "active":
                raise HostGuardStateError(
                    f"Guard record {public_id!r} has an unsupported state."
                )
            for field_name in ("created_at", "updated_at"):
                if not isinstance(raw_record.get(field_name), str):
                    raise HostGuardStateError(
                        f"Guard record {public_id!r} is missing {field_name}."
                    )
            validated[public_id] = {
                "public_id": public_id,
                "identity": identity.to_dict(),
                "limits": limits.to_dict(),
                "backend": backend,
                "state": "active",
                "created_at": raw_record["created_at"],
                "updated_at": raw_record["updated_at"],
            }
        return {"version": STATE_VERSION, "workspaces": validated}

    def _write_state_unlocked(self, state: dict[str, object]) -> None:
        text = json.dumps(state, sort_keys=True, indent=2) + "\n"
        atomic_write_private(self.state_path, text)

    @staticmethod
    def _identity_from_record(record: Mapping[str, object]) -> WorkspaceIdentity:
        return WorkspaceIdentity.from_dict(record["identity"])

    @staticmethod
    def _limits_from_record(record: Mapping[str, object]) -> CgroupLimits:
        return CgroupLimits.from_dict(record["limits"])

    def _payload_from_record(
        self,
        public_id: str,
        record: Mapping[str, object],
        scope: ScopeStatus,
        *,
        state: str = "active",
    ) -> dict[str, object]:
        return {
            "public_id": public_id,
            "state": state,
            "identity": dict(record["identity"]),
            "limits": dict(record["limits"]),
            "backend": scope.backend,
            "scope": scope.to_dict(),
            "created_at": record["created_at"],
            "updated_at": record["updated_at"],
        }

    # -------------------------------------------------------------- lifecycle

    def prepare(
        self,
        public_id: str,
        policy: CgroupLimits | Mapping[str, object],
        *,
        command: Sequence[str] | None = None,
        range_size: int | None = None,
    ) -> dict[str, object]:
        public_id = validate_public_id(public_id)
        limits = CgroupLimits.from_policy(policy)
        size = (
            self.config.range_size
            if range_size is None
            else validate_range_size(range_size)
        )
        command_argv = validate_command_argv(command) if command is not None else None

        with file_lock(self.lock_path):
            state = self._load_state_unlocked()
            records: dict[str, dict[str, object]] = state["workspaces"]  # type: ignore[assignment]
            existing = records.get(public_id)
            if existing is not None:
                rec_identity = self._identity_from_record(existing)
                active_identity = self.allocator.get(public_id)
                if active_identity is None or active_identity.to_dict() != rec_identity.to_dict():
                    old_guard = self._guard_for_backend(str(existing["backend"]))
                    old_guard.cleanup(public_id)
                    if active_identity is not None:
                        self.allocator.release(public_id)
                    records.pop(public_id, None)
                    self._write_state_unlocked(state)
                    existing = None
                else:
                    old_guard = self._guard_for_backend(str(existing["backend"]))
                    scope = old_guard.status(public_id)
                    if not scope.active:
                        old_guard.cleanup(public_id)
                        self.allocator.release(public_id)
                        records.pop(public_id, None)
                        self._write_state_unlocked(state)
                        existing = None
                    else:
                        old_limits = self._limits_from_record(existing)
                        identity = self.allocator.allocate(public_id, range_size=size)
                        if identity.to_dict() != rec_identity.to_dict():
                            raise HostGuardStateError(
                                f"Identity allocation for {public_id!r} changed unexpectedly."
                            )
                        if limits != old_limits:
                            try:
                                scope = old_guard.update(public_id, limits)
                            except Exception:
                                try:
                                    old_guard.cleanup(public_id)
                                except Exception:
                                    pass
                                self.allocator.release(public_id)
                                records.pop(public_id, None)
                                self._write_state_unlocked(state)
                                raise
                        existing["limits"] = limits.to_dict()
                        existing["backend"] = scope.backend
                        existing["updated_at"] = _now()
                        records[public_id] = existing
                        self._write_state_unlocked(state)
                        payload = self._payload_from_record(public_id, existing, scope)
                        payload["idempotent"] = True
                        return payload

            guard = self.cgroup_guard
            guard.cleanup(public_id)
            had_active_identity = self.allocator.get(public_id) is not None
            identity = self.allocator.allocate(public_id, range_size=size)
            try:
                scope = guard.start(public_id, limits, command=command_argv)
            except Exception:
                try:
                    guard.cleanup(public_id)
                except Exception:
                    pass
                if not had_active_identity:
                    try:
                        self.allocator.release(public_id)
                    except Exception:
                        pass
                raise
            timestamp = _now()
            record: dict[str, object] = {
                "public_id": public_id,
                "identity": identity.to_dict(),
                "limits": limits.to_dict(),
                "backend": scope.backend,
                "state": "active",
                "created_at": timestamp,
                "updated_at": timestamp,
            }
            records[public_id] = record
            try:
                self._write_state_unlocked(state)
            except Exception:
                try:
                    guard.cleanup(public_id)
                except Exception:
                    pass
                if not had_active_identity:
                    try:
                        self.allocator.release(public_id)
                    except Exception:
                        pass
                raise
            payload = self._payload_from_record(public_id, record, scope)
            payload["idempotent"] = False
            return payload

    def attach(self, public_id: str, pid: int) -> ScopeStatus:
        """Attach a verified runtime PID to an active workspace scope."""

        public_id = validate_public_id(public_id)
        status = self.status(public_id)
        if status.get("state") != "active":
            raise HostGuardStateError(
                f"Workspace {public_id!r} guard scope is not active "
                f"(state={status.get('state')!r})."
            )
        backend = status.get("backend")
        if not isinstance(backend, str):
            backend = self.cgroup_guard.backend
        return self._guard_for_backend(backend).attach(public_id, pid)

    def preflight(self) -> dict[str, object]:
        """Probe identity availability and cgroup backend without allocating or starting."""

        try:
            layout = self.allocator.available_layout(self.config.range_size)
        except HostGuardError as exc:
            layout = {
                "host_user": self.allocator.host_user,
                "range_size": self.config.range_size,
                "subuid_available": False,
                "subgid_available": False,
                "subuid_start": None,
                "subgid_start": None,
                "subuid_error": str(exc),
                "subgid_error": str(exc),
            }
        backend: str | None = None
        backend_error: str | None = None
        try:
            backend = self.cgroup_guard.backend
        except HostGuardError as exc:
            backend_error = str(exc)
        payload: dict[str, object] = {
            "ok": bool(
                layout.get("subuid_available")
                and layout.get("subgid_available")
                and backend is not None
            ),
            "configured_backend": self.config.backend,
            "backend": backend,
            "backend_error": backend_error,
            "state_dir": str(self.config.state_dir),
        }
        payload.update(layout)
        payload["range_size"] = self.config.range_size
        return payload

    def cleanup(self, public_id: str) -> dict[str, object]:
        public_id = validate_public_id(public_id)
        with file_lock(self.lock_path):
            state = self._load_state_unlocked()
            records: dict[str, dict[str, object]] = state["workspaces"]  # type: ignore[assignment]
            record = records.get(public_id)
            identity_before = self.allocator.get(public_id)
            scope: ScopeStatus | None = None
            scope_skipped = False
            if record is not None:
                guard = self._guard_for_backend(str(record["backend"]))
                scope = guard.cleanup(public_id)
            else:
                try:
                    scope = self.cgroup_guard.cleanup(public_id)
                except CgroupUnavailableError as exc:
                    scope_skipped = True
                    scope = None
                    del exc
            released_identity = self.allocator.release(public_id)
            changed = record is not None
            if record is not None:
                records.pop(public_id, None)
                self._write_state_unlocked(state)
            payload: dict[str, object] = {
                "public_id": public_id,
                "state": "released",
                "released": bool(record is not None or identity_before is not None),
                "identity": (
                    released_identity.to_dict() if released_identity is not None else None
                ),
                "scope": scope.to_dict() if scope is not None else None,
            }
            if scope_skipped:
                payload["scope_cleanup_skipped"] = True
            return payload

    def cleanup_stale(self) -> dict[str, object]:
        """Clean recorded workspaces whose scope is not active or inconsistent.

        Only the exact validated unit/cgroup target is cleaned through
        systemd/cgroup.kill/rmdir.  No stored PID is ever signaled.
        """

        with file_lock(self.lock_path):
            state = self._load_state_unlocked()
            records: dict[str, dict[str, object]] = state["workspaces"]  # type: ignore[assignment]
            cleaned: list[str] = []
            for public_id in sorted(list(records)):
                validate_public_id(public_id)
                record = records[public_id]
                guard = self._guard_for_backend(str(record["backend"]))
                identity_active = self.allocator.get(public_id)
                rec_identity = self._identity_from_record(record)
                inconsistent_identity = (
                    identity_active is None
                    or identity_active.to_dict() != rec_identity.to_dict()
                )
                if inconsistent_identity:
                    guard.cleanup(public_id)
                    if identity_active is not None:
                        self.allocator.release(public_id)
                    records.pop(public_id, None)
                    cleaned.append(public_id)
                    continue
                scope = guard.status(public_id)
                if not scope.active:
                    guard.cleanup(public_id)
                    self.allocator.release(public_id)
                    records.pop(public_id, None)
                    cleaned.append(public_id)
            if cleaned:
                self._write_state_unlocked(state)
            return {"cleaned": cleaned, "active": sorted(records.keys())}

    def _status_unlocked(
        self,
        state: Mapping[str, object],
        public_id: str,
    ) -> dict[str, object]:
        records: dict[str, dict[str, object]] = state["workspaces"]  # type: ignore[assignment]
        record = records.get(public_id)
        identity_any = self.allocator.get(public_id, include_released=True)
        identity_active = self.allocator.get(public_id)
        if record is None and identity_any is None:
            return {
                "public_id": public_id,
                "state": "absent",
                "identity": None,
                "scope": None,
            }
        if record is None:
            return {
                "public_id": public_id,
                "state": "allocated" if identity_active is not None else "released",
                "identity": identity_any.to_dict() if identity_any is not None else None,
                "scope": None,
            }
        guard = self._guard_for_backend(str(record["backend"]))
        scope = guard.status(public_id)
        rec_identity = self._identity_from_record(record)
        identity_matches = (
            identity_active is not None
            and identity_active.to_dict() == rec_identity.to_dict()
        )
        active = scope.active and identity_matches
        payload = {
            "public_id": public_id,
            "state": "active" if active else "stale",
            "identity": (
                identity_active.to_dict()
                if identity_active is not None
                else dict(record["identity"])
            ),
            "limits": dict(record["limits"]),
            "backend": record["backend"],
            "scope": scope.to_dict(),
            "created_at": record["created_at"],
            "updated_at": record["updated_at"],
        }
        return payload

    def status(self, public_id: str | None = None) -> dict[str, object]:
        with file_lock(self.lock_path):
            state = self._load_state_unlocked()
            if public_id is None:
                records: dict[str, dict[str, object]] = state["workspaces"]  # type: ignore[assignment]
                identities = self.allocator.list_records(include_released=True)
                ids = sorted(set(records) | {identity.public_id for identity in identities})
                return {
                    "workspaces": [
                        self._status_unlocked(state, workspace_id)
                        for workspace_id in ids
                    ],
                    "identities": [identity.to_dict() for identity in identities],
                }
            public_id = validate_public_id(public_id)
            return self._status_unlocked(state, public_id)
