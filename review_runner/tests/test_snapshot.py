from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from guardian_review_runner.snapshot import (
    SnapshotError,
    SnapshotLimits,
    build_manifest,
    copy_regular_tree,
    diff_manifests,
    normalize_rel_path,
    read_snapshot_texts,
    snapshot_from_files,
)


def _hash_tree(root: Path) -> dict[str, tuple[int, str, int]]:
    result: dict[str, tuple[int, str, int]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            result[path.relative_to(root).as_posix()] = (
                len(data),
                hashlib.sha256(data).hexdigest(),
                path.stat().st_mode & 0o777,
            )
    return result


def test_snapshot_from_files_writes_normalized_tree_and_manifest(tmp_path: Path):
    dest = tmp_path / "snap"
    files = [
        {"path": "main.py", "content": "print('hi')\n"},
        {"path": "pkg/data.txt", "content": "abc"},
    ]
    manifest = snapshot_from_files(dest, files)

    assert (dest / "main.py").read_text() == "print('hi')\n"
    assert (dest / "pkg" / "data.txt").read_text() == "abc"
    assert (dest / "main.py").stat().st_mode & 0o777 == 0o644
    assert (dest / "pkg").stat().st_mode & 0o777 == 0o755
    assert manifest["algorithm"] == "sha256"
    assert manifest["file_count"] == 2
    assert manifest["total_bytes"] == len(b"print('hi')\n") + 3
    by_path = {entry["path"]: entry for entry in manifest["files"]}
    assert set(by_path) == {"main.py", "pkg/data.txt"}
    assert by_path["main.py"]["sha256"] == hashlib.sha256(b"print('hi')\n").hexdigest()
    assert len(manifest["manifest_sha256"]) == 64
    # Deterministic independent of input order.
    dest2 = tmp_path / "snap2"
    manifest2 = snapshot_from_files(dest2, list(reversed(files)))
    assert manifest == manifest2


def test_snapshot_from_files_accepts_bytes(tmp_path: Path):
    manifest = snapshot_from_files(tmp_path / "snap", [{"path": "a.bin", "content": b"\x00\x01"}])
    assert manifest["total_bytes"] == 2


@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd",
        "../secret.txt",
        "a/../../b",
        "a/./b",
        "./main.py",
        "a//b",
        "a\\b",
        "~/x",
        "",
        "a\x00b",
        "a\nb",
    ],
)
def test_normalize_rel_path_rejects_unsafe_paths(bad_path: str):
    with pytest.raises(SnapshotError):
        normalize_rel_path(bad_path)


def test_normalize_rel_path_length_limit():
    with pytest.raises(SnapshotError):
        normalize_rel_path("a" * 20, max_path_length=10)
    assert normalize_rel_path("pkg/main.py") == "pkg/main.py"


def test_snapshot_from_files_enforces_caps(tmp_path: Path):
    with pytest.raises(SnapshotError, match="too many files"):
        snapshot_from_files(
            tmp_path / "a",
            [{"path": "a.txt", "content": "1"}, {"path": "b.txt", "content": "2"}],
            limits=SnapshotLimits(max_files=1),
        )
    with pytest.raises(SnapshotError, match="per-file"):
        snapshot_from_files(
            tmp_path / "b",
            [{"path": "a.txt", "content": "12345"}],
            limits=SnapshotLimits(max_file_bytes=4),
        )
    with pytest.raises(SnapshotError, match="total snapshot bytes"):
        snapshot_from_files(
            tmp_path / "c",
            [{"path": "a.txt", "content": "123"}, {"path": "b.txt", "content": "456"}],
            limits=SnapshotLimits(max_file_bytes=4, max_total_bytes=5),
        )
    with pytest.raises(SnapshotError, match="depth"):
        snapshot_from_files(
            tmp_path / "d",
            [{"path": "a/b/c.txt", "content": "x"}],
            limits=SnapshotLimits(max_depth=2),
        )


def test_snapshot_from_files_rejects_duplicates_and_bad_entries(tmp_path: Path):
    with pytest.raises(SnapshotError, match="duplicate"):
        snapshot_from_files(
            tmp_path / "dup",
            [{"path": "a.txt", "content": "1"}, {"path": "a.txt", "content": "2"}],
        )
    with pytest.raises(SnapshotError, match="unsupported fields"):
        snapshot_from_files(
            tmp_path / "field", [{"path": "a.txt", "content": "", "mode": "0777"}]
        )
    with pytest.raises(SnapshotError, match="content"):
        snapshot_from_files(tmp_path / "content", [{"path": "a.txt", "content": 5}])
    with pytest.raises(SnapshotError, match="must be a string"):
        snapshot_from_files(tmp_path / "path", [{"path": 5, "content": "x"}])


def test_snapshot_from_files_requires_empty_destination(tmp_path: Path):
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "existing.txt").write_text("keep")
    with pytest.raises(SnapshotError, match="empty"):
        snapshot_from_files(dest, [{"path": "a.txt", "content": "x"}])
    assert (dest / "existing.txt").read_text() == "keep"


def test_copy_regular_tree_preserves_source_and_normalizes_modes(tmp_path: Path):
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    (source / "main.py").write_text("print(1)\n")
    (source / "sub" / "data.txt").write_text("data")
    (source / "main.py").chmod(0o600)
    (source / "sub" / "data.txt").chmod(0o755)
    before = _hash_tree(source)
    source_mtime = (source / "main.py").stat().st_mtime_ns

    dest = tmp_path / "dest"
    manifest = copy_regular_tree(source, dest)

    assert _hash_tree(source) == before
    assert (source / "main.py").stat().st_mtime_ns == source_mtime
    assert (source / "main.py").stat().st_mode & 0o777 == 0o600
    assert (dest / "main.py").read_text() == "print(1)\n"
    assert (dest / "main.py").stat().st_mode & 0o777 == 0o644
    assert (dest / "sub" / "data.txt").stat().st_mode & 0o777 == 0o644
    assert (dest / "sub").stat().st_mode & 0o777 == 0o755
    assert {entry["path"] for entry in manifest["files"]} == {"main.py", "sub/data.txt"}


def test_copy_regular_tree_rejects_symlinks(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    (source / "link.txt").symlink_to(outside)
    with pytest.raises(SnapshotError, match="symlink"):
        copy_regular_tree(source, tmp_path / "dest")

    source2 = tmp_path / "source2"
    source2.mkdir()
    (source2 / "real").mkdir()
    (source2 / "dirlink").symlink_to(source2 / "real", target_is_directory=True)
    with pytest.raises(SnapshotError, match="symlink"):
        copy_regular_tree(source2, tmp_path / "dest2")

    root_link = tmp_path / "rootlink"
    root_link.symlink_to(source2, target_is_directory=True)
    with pytest.raises(SnapshotError, match="symlink"):
        copy_regular_tree(root_link, tmp_path / "dest3")


def test_copy_regular_tree_rejects_special_files(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo unavailable")
    os.mkfifo(source / "pipe")
    with pytest.raises(SnapshotError, match="special file"):
        copy_regular_tree(source, tmp_path / "dest")


def test_copy_regular_tree_enforces_caps(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.txt").write_text("12345")
    with pytest.raises(SnapshotError, match="per-file"):
        copy_regular_tree(source, tmp_path / "d1", limits=SnapshotLimits(max_file_bytes=4))
    with pytest.raises(SnapshotError, match="too many"):
        (source / "b.txt").write_text("x")
        copy_regular_tree(source, tmp_path / "d2", limits=SnapshotLimits(max_files=1))
    with pytest.raises(SnapshotError, match="total snapshot bytes"):
        copy_regular_tree(
            source,
            tmp_path / "d3",
            limits=SnapshotLimits(max_file_bytes=10, max_total_bytes=5),
        )


def test_copy_regular_tree_rejects_non_directory_source(tmp_path: Path):
    file_path = tmp_path / "file.txt"
    file_path.write_text("x")
    with pytest.raises(SnapshotError, match="directory"):
        copy_regular_tree(file_path, tmp_path / "dest")


def test_build_manifest_and_diff(tmp_path: Path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "keep.txt").write_text("same")
    (tree / "mod.txt").write_text("before")
    (tree / "gone.txt").write_text("bye")
    before = build_manifest(tree)

    (tree / "mod.txt").write_text("after!")
    (tree / "sub").mkdir()
    (tree / "sub" / "new.txt").write_text("new")
    (tree / "gone.txt").unlink()
    after = build_manifest(tree)

    diff = diff_manifests(before, after)
    assert [e["path"] for e in diff["created"]] == ["sub/new.txt"]
    assert diff["created"][0]["size"] == 3
    assert diff["created"][0]["sha256"] == hashlib.sha256(b"new").hexdigest()
    assert [e["path"] for e in diff["modified"]] == ["mod.txt"]
    assert diff["modified"][0]["size"] == 6
    assert diff["modified"][0]["sha256"] == hashlib.sha256(b"after!").hexdigest()
    assert diff["modified"][0]["previous_size"] == 6
    assert diff["modified"][0]["previous_sha256"] == hashlib.sha256(b"before").hexdigest()
    assert [e["path"] for e in diff["deleted"]] == ["gone.txt"]
    assert diff["deleted"][0]["sha256"] == hashlib.sha256(b"bye").hexdigest()


def test_build_manifest_rejects_symlink_after(tmp_path: Path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "link").symlink_to("/etc/passwd")
    with pytest.raises(SnapshotError, match="symlink"):
        build_manifest(tree)


def test_read_snapshot_texts_reads_text_and_skips_binary(tmp_path: Path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "main.py").write_text("print('x')\n")
    (tree / "binary.dat").write_bytes(b"\x00\x01\x02")
    (tree / "latin.txt").write_bytes(b"\xff\xfe")
    texts = read_snapshot_texts(tree)
    assert texts == {"main.py": "print('x')\n"}
