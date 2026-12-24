"""Unit tests for subordinate identity parsing, allocation and state safety."""

from __future__ import annotations

import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from guardian_host_guard import (
    HostGuardStateError,
    IdentityCollisionError,
    IdentityError,
    IdentityMappingError,
    InsufficientSubordinateIdsError,
    SubordinateIdAllocator,
    ValidationError,
    WorkspaceIdentity,
    backing_storage_dir,
    ensure_identity_storage,
    gid_map_arguments,
    gid_map_spec,
    idmap_arguments,
    identity_environment,
    mapping_layout,
    parse_owner_ranges,
    parse_subordinate_file,
    podman_gid_map_arguments,
    podman_gid_map_spec,
    podman_idmap_arguments,
    podman_uid_map_arguments,
    podman_uid_map_spec,
    process_host_identity,
    uid_map_arguments,
    uid_map_spec,
    verify_process_identity,
)


def _allocator(tmp_path: Path, subid_files, **kwargs):
    subuid, subgid, owner = subid_files.write()
    return SubordinateIdAllocator(
        tmp_path / "state",
        host_user=kwargs.pop("host_user", owner),
        subuid_path=subuid,
        subgid_path=subgid,
        **kwargs,
    )


def test_parse_subordinate_file_ignores_comments_and_sorts(tmp_path):
    path = tmp_path / "subuid"
    path.write_text(
        "# comment\n\nbob:300000:1000\n  alice:100000:2000  \ncarol:200000:500\n",
        encoding="utf-8",
    )
    ranges = parse_subordinate_file(path)
    assert [(r.owner, r.start, r.count) for r in ranges] == [
        ("alice", 100000, 2000),
        ("carol", 200000, 500),
        ("bob", 300000, 1000),
    ]
    assert parse_owner_ranges(path, "alice") == (ranges[0],)
    assert ranges[0].end == 102000


@pytest.mark.parametrize(
    "line",
    [
        "noseparators",
        "alice:1",
        "alice:1:2:3",
        "alice:abc:10",
        "alice:1:abc",
        "alice:-1:10",
        "alice:0:10",
        "alice:1:0",
        "alice:4294967295:2",
        ":1:10",
        "bad user:1:10",
    ],
)
def test_parse_subordinate_file_rejects_malformed_lines(tmp_path, line):
    path = tmp_path / "subuid"
    path.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(IdentityError):
        parse_subordinate_file(path)


def test_parse_subordinate_file_detects_overlaps(tmp_path):
    path = tmp_path / "subuid"
    path.write_text("alice:1000:100\nbob:1050:100\n", encoding="utf-8")
    with pytest.raises(IdentityCollisionError):
        parse_subordinate_file(path)
    path.write_text("alice:1000:100\nalice:1099:10\n", encoding="utf-8")
    with pytest.raises(IdentityCollisionError):
        parse_subordinate_file(path)


def test_parse_subordinate_file_missing_and_unreadable(tmp_path):
    with pytest.raises(IdentityError):
        parse_subordinate_file(tmp_path / "missing")
    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(IdentityError):
        parse_subordinate_file(directory)


def test_allocate_is_deterministic_and_non_overlapping(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=4096)
    first = allocator.allocate("ws_one")
    second = allocator.allocate("ws_two")
    assert first.subuid_start == 100000
    assert first.subgid_start == 100000
    assert second.subuid_start == 104096
    assert second.subgid_start == 104096
    assert first.subuid_count == first.subgid_count == 4096
    assert first.state == "active"
    assert first.host_user == "testuser"
    assert first.created_at and first.updated_at
    assert first.released_at is None
    assert allocator.allocate("ws_one") == first
    assert allocator.get("ws_one") == first
    assert allocator.get("ws_missing") is None
    records = allocator.list_records()
    assert [r.public_id for r in records] == ["ws_one", "ws_two"]


def test_allocate_respects_multiple_ranges_and_other_owners(tmp_path, subid_files):
    owner = subid_files.owner
    subuid, subgid, owner = subid_files.write(
        uid_text=(
            f"{owner}:100000:2000\n"
            "other:102000:500\n"
            f"{owner}:103000:3000\n"
        ),
        gid_text=f"{owner}:200000:5000\n",
    )
    allocator = SubordinateIdAllocator(
        tmp_path / "state",
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=1000,
    )
    one = allocator.allocate("ws_a")
    two = allocator.allocate("ws_b")
    three = allocator.allocate("ws_c")
    assert one.subuid_start == 100000
    assert two.subuid_start == 101000
    # Next 1000 IDs would hit other's range at 102000, so allocation jumps.
    assert three.subuid_start == 103000
    assert one.subgid_start == 200000
    assert two.subgid_start == 201000
    assert three.subgid_start == 202000


def test_allocate_respects_default_65536_and_insufficient_range(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=65536)
    subuid = allocator.subuid_path
    subgid = allocator.subgid_path
    subuid.write_text("testuser:100000:20000\n", encoding="utf-8")
    subgid.write_text("testuser:100000:20000\n", encoding="utf-8")
    with pytest.raises(InsufficientSubordinateIdsError):
        allocator.allocate("ws_big")


def test_allocate_insufficient_gid_leaves_state_untouched(tmp_path, subid_files):
    owner = subid_files.owner
    subuid, subgid, owner = subid_files.write(
        uid_text=f"{owner}:100000:5000\n", gid_text=f"{owner}:100000:200\n"
    )
    allocator = SubordinateIdAllocator(
        tmp_path / "state",
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=1000,
    )
    with pytest.raises(InsufficientSubordinateIdsError):
        allocator.allocate("ws_a")
    assert allocator.list_records() == ()
    assert not allocator.state_path.exists()


def test_allocate_missing_owner_raises_insufficient(tmp_path, subid_files):
    subuid, subgid, owner = subid_files.write(
        uid_text="someoneelse:100000:40000\n", gid_text="someoneelse:100000:40000\n"
    )
    allocator = SubordinateIdAllocator(
        tmp_path / "state",
        host_user=owner,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=1000,
    )
    with pytest.raises(InsufficientSubordinateIdsError):
        allocator.allocate("ws_a")


def test_release_frees_range_and_is_idempotent(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    one = allocator.allocate("ws_one")
    two = allocator.allocate("ws_two")
    assert two.subuid_start == one.subuid_start + 1000
    released = allocator.release("ws_one")
    assert released is not None
    assert released.state == "released"
    assert released.released_at is not None
    assert allocator.get("ws_one") is None
    assert allocator.get("ws_one", include_released=True).state == "released"
    again = allocator.release("ws_one")
    assert again == released
    assert allocator.release("ws_unknown") is None
    three = allocator.allocate("ws_three")
    assert three.subuid_start == one.subuid_start
    assert three.subgid_start == one.subgid_start
    # Re-allocating the same released public_id replaces the released record.
    four = allocator.allocate("ws_one")
    assert four.state == "active"
    assert four.public_id == "ws_one"


def test_allocate_existing_with_different_range_size_raises(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    allocator.allocate("ws_a")
    with pytest.raises(IdentityError):
        allocator.allocate("ws_a", range_size=2000)


def test_state_file_is_schema_valid_and_private(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    identity = allocator.allocate("ws_a")
    assert stat.S_IMODE(allocator.state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(allocator.state_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(allocator.lock_path.stat().st_mode) == 0o600
    payload = json.loads(allocator.state_path.read_text(encoding="utf-8"))
    assert payload["version"] == 1
    assert payload["host_user"] == "testuser"
    assert payload["records"]["ws_a"] == identity.to_dict()
    assert not list(allocator.state_dir.glob("*.tmp"))


def test_state_symlink_and_permissions_are_rejected(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    allocator.allocate("ws_a")
    target = tmp_path / "outside.json"
    target.write_text("{}", encoding="utf-8")
    allocator.state_path.unlink()
    allocator.state_path.symlink_to(target)
    with pytest.raises(HostGuardStateError):
        allocator.allocate("ws_b")

    allocator.state_path.unlink()
    allocator.allocate("ws_b")
    os.chmod(allocator.state_path, 0o644)
    with pytest.raises(HostGuardStateError):
        allocator.get("ws_b")


def test_state_dir_symlink_and_unsafe_mode_rejected(tmp_path, subid_files):
    subuid, subgid, owner = subid_files.write()
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(HostGuardStateError):
        SubordinateIdAllocator(link, host_user=owner, subuid_path=subuid, subgid_path=subgid)
    open_dir = tmp_path / "open"
    open_dir.mkdir(mode=0o755)
    with pytest.raises(HostGuardStateError):
        SubordinateIdAllocator(open_dir, host_user=owner, subuid_path=subuid, subgid_path=subgid)


def test_corrupt_state_json_is_rejected(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    allocator.allocate("ws_a")
    allocator.state_path.write_text("{not json", encoding="utf-8")
    with pytest.raises(HostGuardStateError):
        allocator.allocate("ws_b")


def test_state_host_user_mismatch_is_rejected(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    allocator.allocate("ws_a")
    subuid, subgid, _ = subid_files.write()
    other = SubordinateIdAllocator(
        tmp_path / "state",
        host_user="otheruser",
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=1000,
    )
    with pytest.raises(HostGuardStateError):
        other.allocate("ws_b")


def test_tampered_overlapping_active_state_raises_collision(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    first = allocator.allocate("ws_a")
    state = json.loads(allocator.state_path.read_text(encoding="utf-8"))
    second = first.to_dict()
    second["public_id"] = "ws_collision"
    state["records"]["ws_collision"] = second
    allocator.state_path.write_text(json.dumps(state), encoding="utf-8")
    with pytest.raises(IdentityCollisionError):
        allocator.allocate("ws_b")
    with pytest.raises(IdentityCollisionError):
        allocator.get("ws_a")


def test_tampered_record_key_mismatch_and_bad_version(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    identity = allocator.allocate("ws_a")
    state = json.loads(allocator.state_path.read_text(encoding="utf-8"))
    state["records"]["ws_other"] = identity.to_dict()
    allocator.state_path.write_text(json.dumps(state), encoding="utf-8")
    with pytest.raises(HostGuardStateError):
        allocator.allocate("ws_b")


def test_invalid_public_ids_and_range_sizes(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    for bad in ("", "../x", "a/b", ".", "..", "a..b", "-bad", "bad id", "x\n"):
        with pytest.raises(ValidationError):
            allocator.allocate(bad)
    with pytest.raises(ValidationError):
        allocator.allocate("ws_a", range_size=0)
    with pytest.raises(ValidationError):
        allocator.allocate("ws_a", range_size=True)
    with pytest.raises(ValidationError):
        allocator.allocate("ws_a", range_size=2**32)


def test_concurrent_allocations_do_not_overlap(tmp_path, subid_files):
    allocator = _allocator(tmp_path, subid_files, default_range_size=1000)
    ids = [f"ws_{index}" for index in range(6)]
    with ThreadPoolExecutor(max_workers=6) as pool:
        identities = list(pool.map(allocator.allocate, ids))
    uid_starts = {identity.subuid_start for identity in identities}
    gid_starts = {identity.subgid_start for identity in identities}
    assert len(uid_starts) == len(ids)
    assert len(gid_starts) == len(ids)
    for identity in identities:
        assert identity.subuid_count == 1000
        assert identity.subgid_count == 1000


def test_workspace_identity_validation_and_roundtrip():
    identity = WorkspaceIdentity(
        public_id="ws_a",
        host_user="alice",
        subuid_start=100000,
        subuid_count=1000,
        subgid_start=200000,
        subgid_count=1000,
        state="active",
        created_at="t0",
        updated_at="t0",
    )
    assert identity.subuid_end == 101000
    assert identity.subgid_range == (200000, 201000)
    assert WorkspaceIdentity.from_dict(identity.to_dict()) == identity
    with pytest.raises(ValidationError):
        WorkspaceIdentity(
            public_id="ws_a",
            host_user="alice",
            subuid_start=True,
            subuid_count=1,
            subgid_start=1,
            subgid_count=1,
        )
    with pytest.raises(ValidationError):
        WorkspaceIdentity(
            public_id="ws_a",
            host_user="alice",
            subuid_start=2**32 - 1,
            subuid_count=2,
            subgid_start=1,
            subgid_count=1,
        )
    with pytest.raises(HostGuardStateError):
        WorkspaceIdentity.from_dict({"public_id": "ws_a"})


def test_uid_gid_map_helpers_and_environment(tmp_path):
    identity = WorkspaceIdentity(
        public_id="ws_map",
        host_user="alice",
        subuid_start=524288,
        subuid_count=4096,
        subgid_start=624288,
        subgid_count=4096,
        state="active",
        created_at="t0",
        updated_at="t0",
    )
    assert uid_map_spec(identity) == "0:524288:4096"
    assert gid_map_spec(identity) == "0:624288:4096"
    assert uid_map_arguments(identity, container_uid=7) == ["--uidmap", "7:524288:4096"]
    assert gid_map_arguments(identity, container_gid=8) == ["--gidmap", "8:624288:4096"]
    assert idmap_arguments(identity) == [
        "--uidmap",
        "0:524288:4096",
        "--gidmap",
        "0:624288:4096",
    ]
    with pytest.raises(ValidationError):
        uid_map_spec(identity, container_uid=-1)
    with pytest.raises(ValidationError):
        gid_map_spec(identity, container_gid=True)

    env = identity_environment(identity, storage_root=tmp_path / "root")
    assert env["GUARDIAN_WORKSPACE_ID"] == "ws_map"
    assert env["GUARDIAN_UIDMAP"] == "0:524288:4096"
    assert env["GUARDIAN_GIDMAP"] == "0:624288:4096"
    assert env["GUARDIAN_IDENTITY_STORAGE"] == str(
        tmp_path / "root" / "identities" / "ws_map"
    )
    assert backing_storage_dir(identity, tmp_path / "root") == (
        tmp_path / "root" / "identities" / "ws_map"
    )
    storage = ensure_identity_storage(identity, tmp_path / "identity-root")
    assert storage.is_dir()
    assert stat.S_IMODE(storage.stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "identity-root").stat().st_mode) == 0o700


def test_podman_mapping_helpers_mapping_layout_and_validation():
    identity = WorkspaceIdentity(
        public_id="ws_map",
        host_user="alice",
        subuid_start=524288,
        subuid_count=4096,
        subgid_start=624288,
        subgid_count=4096,
        state="active",
        created_at="t0",
        updated_at="t0",
    )
    assert podman_uid_map_spec(identity) == "0:@524288:4096"
    assert podman_gid_map_spec(identity) == "0:@624288:4096"
    assert podman_uid_map_arguments(identity) == ["--uidmap", "0:@524288:4096"]
    assert podman_gid_map_arguments(identity) == ["--gidmap", "0:@624288:4096"]
    assert podman_idmap_arguments(identity) == [
        "--uidmap", "0:@524288:4096",
        "--gidmap", "0:@624288:4096",
    ]
    assert podman_uid_map_spec(identity, container_uid=7) == "7:@524288:4096"
    layout = mapping_layout(identity, host_uid=1000, host_gid=1000)
    assert layout["container_uid"] == 0
    assert layout["container_gid"] == 0
    assert layout["workspace_uid_start"] == 524288
    assert layout["workspace_uid_count"] == 4096
    assert layout["workspace_gid_start"] == 624288
    assert layout["expected_process_host_uid"] == 524288
    assert layout["expected_process_host_gid"] == 624288
    assert layout["supervisor_uid"] == 1000
    assert layout["supervisor_gid"] == 1000
    assert layout["podman_uidmap"] == "0:@524288:4096"
    assert layout["podman_gidmap"] == "0:@624288:4096"
    assert layout["podman_arguments"] == [
        "--uidmap", "0:@524288:4096", "--gidmap", "0:@624288:4096",
    ]
    assert layout["idmapped_mounts"] is False
    with pytest.raises(ValidationError):
        podman_uid_map_spec(identity, container_uid=-1)
    with pytest.raises(ValidationError):
        podman_gid_map_spec(identity, container_gid=True)
    with pytest.raises(ValidationError):
        mapping_layout(identity, host_uid=-1)
    with pytest.raises(ValidationError):
        mapping_layout(identity, host_gid=True)


def _write_proc_status(root, pid, uids, gids):
    proc_pid = root / str(pid)
    proc_pid.mkdir(parents=True, exist_ok=True)
    (proc_pid / "status").write_text(
        f"Name:\tfake\nUid:\t{uids[0]}\t{uids[1]}\t{uids[2]}\t{uids[3]}\n"
        f"Gid:\t{gids[0]}\t{gids[1]}\t{gids[2]}\t{gids[3]}\n",
        encoding="utf-8",
    )


def test_process_host_identity_and_verification_fail_closed(tmp_path):
    identity = WorkspaceIdentity(
        public_id="ws_proc",
        host_user="alice",
        subuid_start=524288,
        subuid_count=4096,
        subgid_start=624288,
        subgid_count=4096,
        state="active",
        created_at="t0",
        updated_at="t0",
    )
    proc_root = tmp_path / "proc"
    _write_proc_status(proc_root, 4242, (524288,) * 4, (624288,) * 4)
    observed = process_host_identity(4242, proc_root=proc_root)
    assert observed.pid == 4242
    assert observed.effective_uid == 524288
    assert observed.effective_gid == 624288
    assert observed.uids == (524288,) * 4
    assert observed.gids == (624288,) * 4
    verified = verify_process_identity(
        4242, identity, host_uid=1000, host_gid=1000, proc_root=proc_root,
    )
    assert verified == observed

    with pytest.raises(IdentityMappingError):
        verify_process_identity(
            4242, identity, host_uid=524288, host_gid=1000, proc_root=proc_root,
        )
    with pytest.raises(IdentityMappingError):
        verify_process_identity(
            4242, identity, host_uid=1000, host_gid=624288, proc_root=proc_root,
        )

    # Process still running as the supervisor UID is rejected.
    _write_proc_status(proc_root, 4243, (1000,) * 4, (1000,) * 4)
    with pytest.raises(IdentityMappingError):
        verify_process_identity(
            4243, identity, host_uid=1000, host_gid=1000, proc_root=proc_root,
        )
    # Partially mapped host IDs outside the allocated range are rejected.
    _write_proc_status(proc_root, 4244, (524288, 600000, 524288, 524288), (624288,) * 4)
    with pytest.raises(IdentityMappingError):
        verify_process_identity(
            4244, identity, host_uid=1000, host_gid=1000, proc_root=proc_root,
        )
    _write_proc_status(proc_root, 4245, (524288,) * 4, (624288, 1000, 624288, 624288))
    with pytest.raises(IdentityMappingError):
        verify_process_identity(
            4245, identity, host_uid=1000, host_gid=1000, proc_root=proc_root,
        )
    # Released identities cannot be verified as active.
    released = WorkspaceIdentity.from_dict(dict(identity.to_dict(), state="released"))
    with pytest.raises(IdentityMappingError):
        verify_process_identity(
            4242, released, host_uid=1000, host_gid=1000, proc_root=proc_root,
        )
    with pytest.raises(ValidationError):
        process_host_identity(1, proc_root=proc_root)
    with pytest.raises(IdentityMappingError):
        process_host_identity(999999, proc_root=proc_root)
    (proc_root / "4242" / "status").write_text("Name:\tfake\n", encoding="utf-8")
    with pytest.raises(IdentityMappingError):
        process_host_identity(4242, proc_root=proc_root)
