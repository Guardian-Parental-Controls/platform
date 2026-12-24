"""CLI tests for guardian_host_guard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from guardian_host_guard.cli import main


def _files(tmp_path: Path):
    subuid = tmp_path / "subuid"
    subgid = tmp_path / "subgid"
    subuid.write_text("testuser:100000:10000\n", encoding="utf-8")
    subgid.write_text("testuser:100000:10000\n", encoding="utf-8")
    return subuid, subgid


def _cgroup_root(tmp_path: Path) -> Path:
    root = tmp_path / "fake-cgroup-cli"
    root.mkdir(mode=0o700)
    (root / "cgroup.controllers").write_text("cpu memory pids\n", encoding="utf-8")
    (root / "cgroup.subtree_control").write_text("cpu memory pids\n", encoding="utf-8")
    return root


def _base(tmp_path: Path, subuid: Path, subgid: Path, cgroup_root: Path):
    return [
        "--state-dir",
        str(tmp_path / "cli-state"),
        "--host-user",
        "testuser",
        "--subuid-file",
        str(subuid),
        "--subgid-file",
        str(subgid),
        "--range-size",
        "1000",
        "--backend",
        "cgroup",
        "--cgroup-root",
        str(cgroup_root),
    ]


def test_cli_allocate_status_release(tmp_path, capsys):
    subuid, subgid = _files(tmp_path)
    root = _cgroup_root(tmp_path)
    base = _base(tmp_path, subuid, subgid, root)

    assert main(["allocate", "--public-id", "ws_cli", *base]) == 0
    allocated = json.loads(capsys.readouterr().out)
    assert allocated["public_id"] == "ws_cli"
    assert allocated["state"] == "active"
    assert allocated["subuid_start"] == 100000
    assert allocated["subuid_count"] == 1000

    assert main(["allocate", "--public-id", "ws_cli", *base]) == 0
    again = json.loads(capsys.readouterr().out)
    assert again == allocated

    assert main(["status", "--public-id", "ws_cli", *base]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["state"] == "allocated"
    assert status["identity"] == allocated
    assert status["scope"] is None

    assert main(["status", "--public-id", "ws_missing", *base]) == 0
    absent = json.loads(capsys.readouterr().out)
    assert absent["state"] == "absent"

    assert main(["status", *base]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert [item["public_id"] for item in listing["identities"]] == ["ws_cli"]

    assert main(["release", "--public-id", "ws_cli", *base]) == 0
    released = json.loads(capsys.readouterr().out)
    assert released["state"] == "released"
    assert released["released"] is True
    assert released["identity"]["state"] == "released"

    assert main(["release", "--public-id", "ws_cli", *base]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["released"] is False

    assert main(["status", "--public-id", "ws_cli", *base]) == 0
    after = json.loads(capsys.readouterr().out)
    assert after["state"] == "released"


def test_cli_errors_return_nonzero(tmp_path, capsys):
    subuid, subgid = _files(tmp_path)
    root = _cgroup_root(tmp_path)
    base = _base(tmp_path, subuid, subgid, root)
    assert main(["allocate", "--public-id", "../bad", *base]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error:" in captured.err
    assert (
        main(
            [
                "prepare",
                "--public-id",
                "ws_bad",
                "--cpu-cores",
                "9",
                "--memory-mb",
                "512",
                *base,
            ]
        )
        == 2
    )
    captured = capsys.readouterr()
    assert "cpu_cores" in captured.err


def test_cli_module_entrypoint_subprocess(tmp_path):
    subuid, subgid = _files(tmp_path)
    package_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = (
        str(package_root)
        + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    )
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "guardian_host_guard",
            "allocate",
            "--public-id",
            "ws_proc",
            "--state-dir",
            str(tmp_path / "proc-state"),
            "--host-user",
            "testuser",
            "--subuid-file",
            str(subuid),
            "--subgid-file",
            str(subgid),
            "--range-size",
            "512",
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
        env=env,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["public_id"] == "ws_proc"
    assert payload["subuid_count"] == 512
    assert completed.stderr == ""
