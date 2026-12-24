"""Per-workspace subordinate UID/GID identity allocation.

The allocated ranges are subordinate host IDs from ``/etc/subuid`` and
``/etc/subgid``.  They can only be mapped into a rootless user namespace (for
example with newuidmap/newgidmap or Podman's ``--uidmap``/``--gidmap``); this
module never creates a host Linux account and the host user remains
unprivileged.
"""

from __future__ import annotations

import json
import os
import pwd
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

from .errors import (
    HostGuardStateError,
    IdentityCollisionError,
    IdentityError,
    IdentityMappingError,
    InsufficientSubordinateIdsError,
    ValidationError,
)
from .fs import (
    atomic_write_private,
    ensure_private_dir,
    file_lock,
    read_private_file,
    validate_public_id,
)

MAX_ID = 2**32
DEFAULT_SUBUID_PATH = Path("/etc/subuid")
DEFAULT_SUBGID_PATH = Path("/etc/subgid")
DEFAULT_RANGE_SIZE = 65536
STATE_VERSION = 1

_HOST_USER_RE = re.compile(r"^[^\s:\x00]+$")
_DECIMAL_RE = re.compile(r"^[0-9]+$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_host_user(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or not _HOST_USER_RE.fullmatch(value)
    ):
        raise ValidationError(
            "host_user must be a non-empty user name without whitespace, NUL or ':'."
        )
    return value


def validate_range_size(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("range_size must be an integer number of subordinate IDs.")
    if not 1 <= value < MAX_ID:
        raise ValidationError(f"range_size must be between 1 and {MAX_ID - 1}.")
    return value


def current_host_user() -> str:
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except (KeyError, OSError):
        user = os.environ.get("USER") or os.environ.get("LOGNAME")
        if not user:
            raise IdentityError("Could not determine the current host user name.")
        return validate_host_user(user)


@dataclass(frozen=True)
class SubordinateRange:
    owner: str
    start: int
    count: int

    def __post_init__(self) -> None:
        if not isinstance(self.owner, str) or not self.owner:
            raise IdentityError("Subordinate range owner must be a non-empty string.")
        if isinstance(self.start, bool) or not isinstance(self.start, int):
            raise IdentityError("Subordinate range start must be an integer.")
        if isinstance(self.count, bool) or not isinstance(self.count, int):
            raise IdentityError("Subordinate range count must be an integer.")
        if self.start < 1:
            raise IdentityError("Subordinate range start must be at least 1.")
        if self.count < 1:
            raise IdentityError("Subordinate range count must be at least 1.")
        if self.start + self.count > MAX_ID:
            raise IdentityError("Subordinate range exceeds the 32-bit UID/GID space.")

    @property
    def end(self) -> int:
        return self.start + self.count

    @property
    def interval(self) -> tuple[int, int]:
        return (self.start, self.end)


def parse_subordinate_file(path: Path | str) -> tuple[SubordinateRange, ...]:
    """Parse an /etc/subuid or /etc/subgid style file.

    Comments and blank lines are ignored.  Malformed lines and overlapping
    ranges (for the same or different owners) raise typed errors instead of
    guessing.
    """

    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IdentityError(f"Could not read subordinate ID file {path}: {exc}") from exc

    ranges: list[SubordinateRange] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) != 3:
            raise IdentityError(
                f"Malformed subordinate ID line {line_number} in {path}: expected owner:start:count."
            )
        owner, start_text, count_text = parts
        if not owner or not _HOST_USER_RE.fullmatch(owner):
            raise IdentityError(f"Invalid owner on line {line_number} in {path}.")
        if not _DECIMAL_RE.fullmatch(start_text) or not _DECIMAL_RE.fullmatch(count_text):
            raise IdentityError(
                f"Non-numeric subordinate ID range on line {line_number} in {path}."
            )
        try:
            start = int(start_text, 10)
            count = int(count_text, 10)
        except ValueError as exc:
            raise IdentityError(
                f"Invalid subordinate ID range on line {line_number} in {path}."
            ) from exc
        try:
            ranges.append(SubordinateRange(owner=owner, start=start, count=count))
        except IdentityError as exc:
            raise IdentityError(f"Invalid subordinate ID range on line {line_number} in {path}: {exc}") from exc

    ranges.sort(key=lambda item: (item.start, item.end, item.owner))
    for previous, current in zip(ranges, ranges[1:]):
        if current.start < previous.end:
            raise IdentityCollisionError(
                f"Overlapping subordinate ID ranges in {path}: "
                f"{previous.owner}:{previous.start}:{previous.count} and "
                f"{current.owner}:{current.start}:{current.count}."
            )
    return tuple(ranges)


def parse_owner_ranges(
    path: Path | str, owner: str
) -> tuple[SubordinateRange, ...]:
    owner = validate_host_user(owner)
    return tuple(
        item for item in parse_subordinate_file(path) if item.owner == owner
    )


@dataclass(frozen=True)
class WorkspaceIdentity:
    """Persistent per-workspace subordinate host identity record."""

    public_id: str
    host_user: str
    subuid_start: int
    subuid_count: int
    subgid_start: int
    subgid_count: int
    state: str = "active"
    created_at: str = ""
    updated_at: str = ""
    released_at: str | None = None

    def __post_init__(self) -> None:
        validate_public_id(self.public_id)
        validate_host_user(self.host_user)
        for name, value in (
            ("subuid_start", self.subuid_start),
            ("subuid_count", self.subuid_count),
            ("subgid_start", self.subgid_start),
            ("subgid_count", self.subgid_count),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"{name} must be an integer.")
        if self.subuid_start < 1 or self.subgid_start < 1:
            raise ValidationError("Subordinate UID/GID starts must be at least 1.")
        if self.subuid_count < 1 or self.subgid_count < 1:
            raise ValidationError("Subordinate UID/GID counts must be at least 1.")
        if self.subuid_start + self.subuid_count > MAX_ID:
            raise ValidationError("Subordinate UID range exceeds the 32-bit ID space.")
        if self.subgid_start + self.subgid_count > MAX_ID:
            raise ValidationError("Subordinate GID range exceeds the 32-bit ID space.")
        if self.state not in {"active", "released"}:
            raise ValidationError("Identity state must be 'active' or 'released'.")
        for name, value in (
            ("created_at", self.created_at),
            ("updated_at", self.updated_at),
        ):
            if not isinstance(value, str):
                raise ValidationError(f"{name} must be a string.")
        if self.released_at is not None and not isinstance(self.released_at, str):
            raise ValidationError("released_at must be a string or None.")

    @property
    def subuid_end(self) -> int:
        return self.subuid_start + self.subuid_count

    @property
    def subgid_end(self) -> int:
        return self.subgid_start + self.subgid_count

    @property
    def subuid_range(self) -> tuple[int, int]:
        return (self.subuid_start, self.subuid_end)

    @property
    def subgid_range(self) -> tuple[int, int]:
        return (self.subgid_start, self.subgid_end)

    def to_dict(self) -> dict[str, object]:
        return {
            "public_id": self.public_id,
            "host_user": self.host_user,
            "subuid_start": self.subuid_start,
            "subuid_count": self.subuid_count,
            "subgid_start": self.subgid_start,
            "subgid_count": self.subgid_count,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "released_at": self.released_at,
        }

    @classmethod
    def from_dict(cls, data: object) -> "WorkspaceIdentity":
        if not isinstance(data, Mapping):
            raise HostGuardStateError("Identity record must be a JSON object.")
        required = (
            "public_id",
            "host_user",
            "subuid_start",
            "subuid_count",
            "subgid_start",
            "subgid_count",
            "state",
            "created_at",
            "updated_at",
            "released_at",
        )
        missing = [key for key in required if key not in data]
        if missing:
            raise HostGuardStateError(
                f"Identity record is missing fields: {', '.join(missing)}."
            )
        try:
            return cls(
                public_id=data["public_id"],
                host_user=data["host_user"],
                subuid_start=data["subuid_start"],
                subuid_count=data["subuid_count"],
                subgid_start=data["subgid_start"],
                subgid_count=data["subgid_count"],
                state=data["state"],
                created_at=data["created_at"],
                updated_at=data["updated_at"],
                released_at=data["released_at"],
            )
        except (ValidationError, IdentityError) as exc:
            raise HostGuardStateError(f"Invalid identity record: {exc}") from exc


def _subtract_intervals(
    base: list[tuple[int, int]],
    blocked: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Subtract half-open blocked intervals from sorted half-open base intervals."""

    merged_blocked: list[tuple[int, int]] = []
    for start, end in sorted(blocked):
        if start >= end:
            continue
        if merged_blocked and start <= merged_blocked[-1][1]:
            merged_blocked[-1] = (
                merged_blocked[-1][0],
                max(merged_blocked[-1][1], end),
            )
        else:
            merged_blocked.append((start, end))

    available: list[tuple[int, int]] = []
    for low, high in sorted(base):
        if low >= high:
            continue
        cursor = low
        for blocked_start, blocked_end in merged_blocked:
            if blocked_end <= cursor:
                continue
            if blocked_start >= high:
                break
            if blocked_start > cursor:
                available.append((cursor, min(blocked_start, high)))
            cursor = max(cursor, blocked_end)
            if cursor >= high:
                break
        if cursor < high:
            available.append((cursor, high))
    return available


def _allocate_from_ranges(
    *,
    label: str,
    owner_ranges: tuple[SubordinateRange, ...],
    other_ranges: tuple[SubordinateRange, ...],
    active_intervals: list[tuple[int, int]],
    count: int,
) -> int:
    if not owner_ranges:
        raise InsufficientSubordinateIdsError(
            f"No subordinate {label} range is configured for this host user."
        )
    base = [item.interval for item in owner_ranges]
    blocked = [item.interval for item in other_ranges] + active_intervals
    available = _subtract_intervals(base, blocked)
    for start, end in available:
        if end - start >= count:
            return start
    total_available = sum(end - start for start, end in available)
    raise InsufficientSubordinateIdsError(
        f"Insufficient available subordinate {label} IDs: requested {count}, "
        f"available {total_available} in non-overlapping free intervals."
    )


def _validate_state_payload(payload: object, host_user: str) -> dict[str, object]:
    if not isinstance(payload, dict):
        raise HostGuardStateError("Identity state file must contain a JSON object.")
    if payload.get("version") != STATE_VERSION:
        raise HostGuardStateError("Unsupported identity state version.")
    if payload.get("host_user") != host_user:
        raise HostGuardStateError(
            "Identity state belongs to a different host_user; refusing to reuse it."
        )
    raw_records = payload.get("records")
    if not isinstance(raw_records, dict):
        raise HostGuardStateError("Identity state 'records' must be a JSON object.")
    records: dict[str, WorkspaceIdentity] = {}
    for key, raw in raw_records.items():
        public_id = validate_public_id(key)
        record = WorkspaceIdentity.from_dict(raw)
        if record.public_id != public_id:
            raise HostGuardStateError(
                f"Identity record key {public_id!r} does not match its public_id."
            )
        if record.host_user != host_user:
            raise HostGuardStateError(
                f"Identity record {public_id!r} belongs to a different host_user."
            )
        records[public_id] = record

    active = [record for record in records.values() if record.state == "active"]
    for label, start_attr, count_attr in (
        ("UID", "subuid_start", "subuid_count"),
        ("GID", "subgid_start", "subgid_count"),
    ):
        intervals = sorted(
            (getattr(record, start_attr), getattr(record, start_attr) + getattr(record, count_attr))
            for record in active
        )
        for previous, current in zip(intervals, intervals[1:]):
            if current[0] < previous[1]:
                raise IdentityCollisionError(
                    f"Active subordinate {label} allocations overlap: {previous} and {current}."
                )
    return {
        "version": STATE_VERSION,
        "host_user": host_user,
        "records": {key: record.to_dict() for key, record in records.items()},
    }


class SubordinateIdAllocator:
    """Deterministic, locked, persistent subordinate range allocator.

    Allocation is first-fit in ascending host ID order over the configured
    owner ranges after subtracting ranges assigned to other owners and active
    workspace allocations.  With a fixed input state the result is
    deterministic.  Released records remain in the state file for auditing but
    do not reserve IDs.
    """

    def __init__(
        self,
        state_dir: Path | str,
        *,
        host_user: str | None = None,
        subuid_path: Path | str = DEFAULT_SUBUID_PATH,
        subgid_path: Path | str = DEFAULT_SUBGID_PATH,
        default_range_size: int = DEFAULT_RANGE_SIZE,
    ) -> None:
        if not isinstance(state_dir, (str, os.PathLike)) or not os.fspath(state_dir):
            raise ValidationError("state_dir must be a directory path.")
        raw = Path(state_dir).expanduser()
        if not raw.is_absolute():
            raw = Path(os.path.abspath(raw))
        self.state_dir = ensure_private_dir(raw, create=True, parents=True)
        self.host_user = validate_host_user(
            current_host_user() if host_user is None else host_user
        )
        self.subuid_path = Path(subuid_path)
        self.subgid_path = Path(subgid_path)
        self.default_range_size = validate_range_size(default_range_size)
        self.state_path = self.state_dir / "identity_state.json"
        self.lock_path = self.state_dir / ".identity.lock"

    def _load_unlocked(self) -> dict[str, object]:
        raw = read_private_file(self.state_path, missing_ok=True)
        if raw is None:
            return {
                "version": STATE_VERSION,
                "host_user": self.host_user,
                "records": {},
            }
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise HostGuardStateError(
                f"Identity state file {self.state_path} is not valid JSON."
            ) from exc
        return _validate_state_payload(payload, self.host_user)

    def _write_unlocked(self, state: dict[str, object]) -> None:
        text = json.dumps(state, sort_keys=True, indent=2) + "\n"
        atomic_write_private(self.state_path, text)

    @staticmethod
    def _records_from_state(state: dict[str, object]) -> dict[str, WorkspaceIdentity]:
        return {
            key: WorkspaceIdentity.from_dict(value)
            for key, value in state["records"].items()  # type: ignore[union-attr]
        }

    def allocate(
        self,
        public_id: str,
        *,
        range_size: int | None = None,
    ) -> WorkspaceIdentity:
        public_id = validate_public_id(public_id)
        size = (
            self.default_range_size
            if range_size is None
            else validate_range_size(range_size)
        )
        with file_lock(self.lock_path):
            state = self._load_unlocked()
            records = self._records_from_state(state)
            existing = records.get(public_id)
            if existing is not None and existing.state == "active":
                if existing.subuid_count != size or existing.subgid_count != size:
                    raise IdentityError(
                        f"Workspace {public_id!r} is already allocated with range size "
                        f"{existing.subuid_count}; release it before changing range_size."
                    )
                return existing

            all_uid_ranges = parse_subordinate_file(self.subuid_path)
            all_gid_ranges = parse_subordinate_file(self.subgid_path)
            owner_uid_ranges = tuple(
                item for item in all_uid_ranges if item.owner == self.host_user
            )
            owner_gid_ranges = tuple(
                item for item in all_gid_ranges if item.owner == self.host_user
            )
            other_uid_ranges = tuple(
                item for item in all_uid_ranges if item.owner != self.host_user
            )
            other_gid_ranges = tuple(
                item for item in all_gid_ranges if item.owner != self.host_user
            )
            active = [record for record in records.values() if record.state == "active"]
            active_uid = [record.subuid_range for record in active]
            active_gid = [record.subgid_range for record in active]

            subuid_start = _allocate_from_ranges(
                label="UID",
                owner_ranges=owner_uid_ranges,
                other_ranges=other_uid_ranges,
                active_intervals=active_uid,
                count=size,
            )
            subgid_start = _allocate_from_ranges(
                label="GID",
                owner_ranges=owner_gid_ranges,
                other_ranges=other_gid_ranges,
                active_intervals=active_gid,
                count=size,
            )
            timestamp = _now()
            identity = WorkspaceIdentity(
                public_id=public_id,
                host_user=self.host_user,
                subuid_start=subuid_start,
                subuid_count=size,
                subgid_start=subgid_start,
                subgid_count=size,
                state="active",
                created_at=timestamp,
                updated_at=timestamp,
                released_at=None,
            )
            records[public_id] = identity
            state["records"] = {
                key: record.to_dict() for key, record in records.items()
            }
            self._write_unlocked(state)
            return identity

    # Common alias used by callers thinking in terms of reservations.
    reserve = allocate

    def release(self, public_id: str) -> WorkspaceIdentity | None:
        public_id = validate_public_id(public_id)
        with file_lock(self.lock_path):
            state = self._load_unlocked()
            records = self._records_from_state(state)
            existing = records.get(public_id)
            if existing is None:
                return None
            if existing.state == "released":
                return existing
            timestamp = _now()
            released = replace(
                existing,
                state="released",
                updated_at=timestamp,
                released_at=timestamp,
            )
            records[public_id] = released
            state["records"] = {
                key: record.to_dict() for key, record in records.items()
            }
            self._write_unlocked(state)
            return released

    def get(
        self,
        public_id: str,
        *,
        include_released: bool = False,
    ) -> WorkspaceIdentity | None:
        public_id = validate_public_id(public_id)
        with file_lock(self.lock_path):
            state = self._load_unlocked()
            records = self._records_from_state(state)
            record = records.get(public_id)
            if record is None:
                return None
            if record.state == "released" and not include_released:
                return None
            return record

    def list_records(
        self,
        *,
        include_released: bool = False,
    ) -> tuple[WorkspaceIdentity, ...]:
        with file_lock(self.lock_path):
            state = self._load_unlocked()
            records = self._records_from_state(state)
            result = [
                record
                for _, record in sorted(records.items())
                if include_released or record.state == "active"
            ]
            return tuple(result)

    def available_layout(self, range_size: int | None = None) -> dict[str, object]:
        """Inspect free subordinate ranges without reserving IDs or mutating state."""

        size = (
            self.default_range_size
            if range_size is None
            else validate_range_size(range_size)
        )
        with file_lock(self.lock_path):
            state = self._load_unlocked()
            records = self._records_from_state(state)
            all_uid_ranges = parse_subordinate_file(self.subuid_path)
            all_gid_ranges = parse_subordinate_file(self.subgid_path)
            owner_uid_ranges = tuple(
                item for item in all_uid_ranges if item.owner == self.host_user
            )
            owner_gid_ranges = tuple(
                item for item in all_gid_ranges if item.owner == self.host_user
            )
            other_uid_ranges = tuple(
                item for item in all_uid_ranges if item.owner != self.host_user
            )
            other_gid_ranges = tuple(
                item for item in all_gid_ranges if item.owner != self.host_user
            )
            active = [record for record in records.values() if record.state == "active"]
            active_uid = [record.subuid_range for record in active]
            active_gid = [record.subgid_range for record in active]

        layout: dict[str, object] = {
            "host_user": self.host_user,
            "range_size": size,
            "active_identities": len(active),
            "subuid_configured": sum(item.count for item in owner_uid_ranges),
            "subgid_configured": sum(item.count for item in owner_gid_ranges),
        }
        for label, owner_ranges, other_ranges, active_intervals, prefix in (
            ("UID", owner_uid_ranges, other_uid_ranges, active_uid, "subuid"),
            ("GID", owner_gid_ranges, other_gid_ranges, active_gid, "subgid"),
        ):
            try:
                start = _allocate_from_ranges(
                    label=label,
                    owner_ranges=owner_ranges,
                    other_ranges=other_ranges,
                    active_intervals=active_intervals,
                    count=size,
                )
            except IdentityError as exc:
                layout[f"{prefix}_available"] = False
                layout[f"{prefix}_start"] = None
                layout[f"{prefix}_error"] = str(exc)
            else:
                layout[f"{prefix}_available"] = True
                layout[f"{prefix}_start"] = start
                layout[f"{prefix}_error"] = None
        return layout


# ---------------------------------------------------------------------------
# Helpers for rootless user namespace mappings and per-identity backing paths.


def _validate_container_id(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer.")
    if not 0 <= value < MAX_ID:
        raise ValidationError(f"{field} must be a non-negative 32-bit ID.")
    return value


def uid_map_spec(identity: WorkspaceIdentity, *, container_uid: int = 0) -> str:
    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    container_uid = _validate_container_id(container_uid, field="container_uid")
    return f"{container_uid}:{identity.subuid_start}:{identity.subuid_count}"


def gid_map_spec(identity: WorkspaceIdentity, *, container_gid: int = 0) -> str:
    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    container_gid = _validate_container_id(container_gid, field="container_gid")
    return f"{container_gid}:{identity.subgid_start}:{identity.subgid_count}"


def uid_map_arguments(identity: WorkspaceIdentity, *, container_uid: int = 0) -> list[str]:
    """Return Podman ``--uidmap`` arguments for the workspace's subordinate UID range."""

    return ["--uidmap", uid_map_spec(identity, container_uid=container_uid)]


def gid_map_arguments(identity: WorkspaceIdentity, *, container_gid: int = 0) -> list[str]:
    """Return Podman ``--gidmap`` arguments for the workspace's subordinate GID range."""

    return ["--gidmap", gid_map_spec(identity, container_gid=container_gid)]


def idmap_arguments(
    identity: WorkspaceIdentity,
    *,
    container_uid: int = 0,
    container_gid: int = 0,
) -> list[str]:
    """Return the combined ``--uidmap``/``--gidmap`` argv fragment."""

    return uid_map_arguments(identity, container_uid=container_uid) + gid_map_arguments(
        identity, container_gid=container_gid
    )


def _validate_host_id(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer.")
    if not 0 <= value < MAX_ID:
        raise ValidationError(f"{field} must be a non-negative 32-bit ID.")
    return value


def podman_uid_map_spec(identity: WorkspaceIdentity, *, container_uid: int = 0) -> str:
    """Return a rootless-Podman UID map spec resolving the host subordinate ID.

    Rootless Podman inserts an intermediate user namespace.  Prefixing the host
    ID with ``@`` (supported by Podman 5+/6+) tells Podman to resolve that host
    ID through the intermediate namespace before building the workspace
    namespace, so the container ID maps to the allocated subordinate host UID.
    """

    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    container_uid = _validate_container_id(container_uid, field="container_uid")
    return f"{container_uid}:@{identity.subuid_start}:{identity.subuid_count}"


def podman_gid_map_spec(identity: WorkspaceIdentity, *, container_gid: int = 0) -> str:
    """Return a rootless-Podman GID map spec for the workspace subordinate GID range."""

    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    container_gid = _validate_container_id(container_gid, field="container_gid")
    return f"{container_gid}:@{identity.subgid_start}:{identity.subgid_count}"


def podman_uid_map_arguments(identity: WorkspaceIdentity, *, container_uid: int = 0) -> list[str]:
    """Return Podman ``--uidmap`` arguments for the allocated subordinate UID range."""

    return ["--uidmap", podman_uid_map_spec(identity, container_uid=container_uid)]


def podman_gid_map_arguments(identity: WorkspaceIdentity, *, container_gid: int = 0) -> list[str]:
    """Return Podman ``--gidmap`` arguments for the allocated subordinate GID range."""

    return ["--gidmap", podman_gid_map_spec(identity, container_gid=container_gid)]


def podman_idmap_arguments(
    identity: WorkspaceIdentity,
    *,
    container_uid: int = 0,
    container_gid: int = 0,
) -> list[str]:
    """Return the combined rootless-Podman ``--uidmap``/``--gidmap`` fragment."""

    return podman_uid_map_arguments(
        identity, container_uid=container_uid
    ) + podman_gid_map_arguments(identity, container_gid=container_gid)


def mapping_layout(
    identity: WorkspaceIdentity,
    *,
    host_uid: int | None = None,
    host_gid: int | None = None,
) -> dict[str, object]:
    """Describe the container-to-host mapping for one workspace identity."""

    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    supervisor_uid = _validate_host_id(
        os.geteuid() if host_uid is None else host_uid, field="host_uid"
    )
    supervisor_gid = _validate_host_id(
        os.getegid() if host_gid is None else host_gid, field="host_gid"
    )
    return {
        "public_id": identity.public_id,
        "container_uid": 0,
        "container_gid": 0,
        "workspace_uid_start": identity.subuid_start,
        "workspace_uid_count": identity.subuid_count,
        "workspace_gid_start": identity.subgid_start,
        "workspace_gid_count": identity.subgid_count,
        "expected_process_host_uid": identity.subuid_start,
        "expected_process_host_gid": identity.subgid_start,
        "supervisor_uid": supervisor_uid,
        "supervisor_gid": supervisor_gid,
        "podman_uidmap": podman_uid_map_spec(identity),
        "podman_gidmap": podman_gid_map_spec(identity),
        "podman_arguments": podman_idmap_arguments(identity),
        "idmapped_mounts": False,
    }


@dataclass(frozen=True)
class ProcessHostIdentity:
    """Host-visible UID/GID credentials read from /proc/<pid>/status."""

    pid: int
    real_uid: int
    effective_uid: int
    saved_uid: int
    fs_uid: int
    real_gid: int
    effective_gid: int
    saved_gid: int
    fs_gid: int

    @property
    def uids(self) -> tuple[int, int, int, int]:
        return (self.real_uid, self.effective_uid, self.saved_uid, self.fs_uid)

    @property
    def gids(self) -> tuple[int, int, int, int]:
        return (self.real_gid, self.effective_gid, self.saved_gid, self.fs_gid)


def _parse_proc_status_ids(text: str, pid: int) -> ProcessHostIdentity:
    uid_values: list[int] | None = None
    gid_values: list[int] | None = None
    for line in text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split(":", 1)[1].split()
            if len(parts) != 4 or not all(_DECIMAL_RE.fullmatch(part) for part in parts):
                raise IdentityMappingError(f"Malformed Uid line for process {pid}.")
            uid_values = [int(part, 10) for part in parts]
        elif line.startswith("Gid:"):
            parts = line.split(":", 1)[1].split()
            if len(parts) != 4 or not all(_DECIMAL_RE.fullmatch(part) for part in parts):
                raise IdentityMappingError(f"Malformed Gid line for process {pid}.")
            gid_values = [int(part, 10) for part in parts]
    if uid_values is None or gid_values is None:
        raise IdentityMappingError(f"Process {pid} status did not report UID/GID credentials.")
    return ProcessHostIdentity(
        pid=pid,
        real_uid=uid_values[0],
        effective_uid=uid_values[1],
        saved_uid=uid_values[2],
        fs_uid=uid_values[3],
        real_gid=gid_values[0],
        effective_gid=gid_values[1],
        saved_gid=gid_values[2],
        fs_gid=gid_values[3],
    )


def process_host_identity(pid: int, *, proc_root: Path | str = Path("/proc")) -> ProcessHostIdentity:
    """Read a process's host-visible UID/GID credentials from procfs."""

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        raise ValidationError("Process PID must be an integer greater than 1.")
    path = Path(proc_root) / str(pid) / "status"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IdentityMappingError(
            f"Could not read host identity for process {pid}: {exc}"
        ) from exc
    return _parse_proc_status_ids(text, pid)


def verify_process_identity(
    pid: int,
    identity: WorkspaceIdentity,
    *,
    host_uid: int | None = None,
    host_gid: int | None = None,
    proc_root: Path | str = Path("/proc"),
) -> ProcessHostIdentity:
    """Verify a process runs with the workspace's allocated subordinate host IDs.

    Every real/effective/saved/fs UID and GID must fall inside the allocated
    workspace ranges and the effective IDs must differ from the supervisor's
    host IDs.  Any mismatch raises ``IdentityMappingError`` (fail closed).
    """

    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    if identity.state != "active":
        raise IdentityMappingError(
            f"Workspace identity {identity.public_id!r} is not active."
        )
    supervisor_uid = _validate_host_id(
        os.geteuid() if host_uid is None else host_uid, field="host_uid"
    )
    supervisor_gid = _validate_host_id(
        os.getegid() if host_gid is None else host_gid, field="host_gid"
    )
    if identity.subuid_start <= supervisor_uid < identity.subuid_end:
        raise IdentityMappingError(
            "Allocated subordinate UID range overlaps the supervisor UID."
        )
    if identity.subgid_start <= supervisor_gid < identity.subgid_end:
        raise IdentityMappingError(
            "Allocated subordinate GID range overlaps the supervisor GID."
        )
    observed = process_host_identity(pid, proc_root=proc_root)
    if not all(
        identity.subuid_start <= uid < identity.subuid_end for uid in observed.uids
    ):
        raise IdentityMappingError(
            f"Process {pid} host UIDs {observed.uids} are outside the allocated "
            f"workspace UID range [{identity.subuid_start}, {identity.subuid_end})."
        )
    if not all(
        identity.subgid_start <= gid < identity.subgid_end for gid in observed.gids
    ):
        raise IdentityMappingError(
            f"Process {pid} host GIDs {observed.gids} are outside the allocated "
            f"workspace GID range [{identity.subgid_start}, {identity.subgid_end})."
        )
    if observed.effective_uid == supervisor_uid or observed.effective_gid == supervisor_gid:
        raise IdentityMappingError(
            f"Process {pid} still uses the supervisor host identity."
        )
    return observed


def backing_storage_dir(identity: WorkspaceIdentity, root: Path | str) -> Path:
    """Return the per-identity backing directory path without creating it."""

    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    return Path(root) / "identities" / identity.public_id


def ensure_identity_storage(identity: WorkspaceIdentity, root: Path | str) -> Path:
    """Create and validate a private 0700 backing directory for one identity."""

    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    root_path = ensure_private_dir(Path(root), create=True, parents=True)
    identities = ensure_private_dir(root_path / "identities", create=True)
    return ensure_private_dir(identities / identity.public_id, create=True)


def identity_environment(
    identity: WorkspaceIdentity,
    *,
    storage_root: Path | str | None = None,
) -> dict[str, str]:
    """Return non-secret environment values describing the workspace identity."""

    if not isinstance(identity, WorkspaceIdentity):
        raise ValidationError("identity must be a WorkspaceIdentity instance.")
    env = {
        "GUARDIAN_WORKSPACE_ID": identity.public_id,
        "GUARDIAN_HOST_USER": identity.host_user,
        "GUARDIAN_SUBUID_START": str(identity.subuid_start),
        "GUARDIAN_SUBUID_COUNT": str(identity.subuid_count),
        "GUARDIAN_SUBGID_START": str(identity.subgid_start),
        "GUARDIAN_SUBGID_COUNT": str(identity.subgid_count),
        "GUARDIAN_UIDMAP": uid_map_spec(identity),
        "GUARDIAN_GIDMAP": gid_map_spec(identity),
    }
    if storage_root is not None:
        env["GUARDIAN_IDENTITY_STORAGE"] = str(
            backing_storage_dir(identity, storage_root)
        )
    return env
