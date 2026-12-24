"""Shared fixtures and fakes for guardian_host_guard tests."""

from __future__ import annotations

import errno
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest


@dataclass
class FakeSystemd:
    root: Path
    systemd_run: Path
    systemctl: Path
    control: Path
    log: Path
    units: Path
    cgroup_mount: Path

    def events(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [
            json.loads(line)
            for line in self.log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def flag(self, name: str) -> None:
        (self.control / name).write_text("1\n", encoding="utf-8")

    def clear_flag(self, name: str) -> None:
        try:
            (self.control / name).unlink()
        except FileNotFoundError:
            pass


def _write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


@pytest.fixture
def fake_systemd(tmp_path: Path) -> FakeSystemd:
    root = tmp_path / "fake-systemd-tools"
    root.mkdir(mode=0o700)
    control = tmp_path / "fake-systemd-control"
    control.mkdir(mode=0o700)
    units = control / "units"
    units.mkdir(mode=0o700)
    cgroup_mount = tmp_path / "fake-cgroup-mount"
    cgroup_mount.mkdir(mode=0o700)
    (cgroup_mount / "fake.slice").mkdir(mode=0o700)
    log = tmp_path / "fake-systemd-events.jsonl"
    python = sys.executable

    systemd_run = root / "systemd-run"
    _write_executable(
        systemd_run,
        f"""#!{python}
import json, os, pathlib, shutil, sys
args = sys.argv[1:]
log = pathlib.Path({str(log)!r})
with open(log, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"prog": "systemd-run", "argv": args}}) + "\\n")
control = pathlib.Path({str(control)!r})
units = pathlib.Path({str(units)!r})
mount = pathlib.Path({str(cgroup_mount)!r})
unit = None
props = {{}}
command = []
index = 0
while index < len(args):
    arg = args[index]
    if arg == "--":
        command = args[index + 1:]
        break
    if arg.startswith("--unit="):
        unit = arg.split("=", 1)[1]
    elif arg.startswith("--property="):
        key, _, value = arg.split("=", 1)[1].partition("=")
        props[key] = value
    index += 1
if (control / "fail_start").exists():
    sys.stderr.write("fake systemd-run failure\\n")
    raise SystemExit(1)
if (control / "start_inactive").exists():
    sys.stdout.write(f"Running as unit: {{unit}}\\n")
    raise SystemExit(0)
if not unit:
    sys.stderr.write("fake systemd-run missing unit\\n")
    raise SystemExit(2)
state = {{
    "LoadState": "loaded",
    "ActiveState": "active",
    "SubState": "running",
    "ControlGroup": f"/fake.slice/{{unit}}",
    "MemoryMax": props.get("MemoryMax", ""),
    "MemorySwapMax": props.get("MemorySwapMax", ""),
    "CPUQuotaPerSecUSec": "",
    "TasksMax": props.get("TasksMax", ""),
    "RuntimeMaxUSec": "",
    "Result": "success",
}}
if "CPUQuota" in props:
    pct = int(props["CPUQuota"].rstrip("%"))
    state["CPUQuotaPerSecUSec"] = f"{{pct * 10}}ms"
if "RuntimeMaxSec" in props:
    state["RuntimeMaxUSec"] = f"{{int(props['RuntimeMaxSec'])}}s"
(units / f"{{unit}}.json").write_text(json.dumps(state), encoding="utf-8")
cg_dir = mount / "fake.slice" / unit
cg_dir.mkdir(parents=True, exist_ok=True)
(cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
sys.stdout.write(f"Running as unit: {{unit}}\\n")
""",
    )

    systemctl = root / "systemctl"
    _write_executable(
        systemctl,
        f"""#!{python}
import json, pathlib, shutil, sys
raw_args = sys.argv[1:]
log = pathlib.Path({str(log)!r})
with open(log, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"prog": "systemctl", "argv": raw_args}}) + "\\n")
args = raw_args[1:] if raw_args and raw_args[0] == "--user" else raw_args
control = pathlib.Path({str(control)!r})
units = pathlib.Path({str(units)!r})
mount = pathlib.Path({str(cgroup_mount)!r})
if not args:
    raise SystemExit(2)
command = args[0]
if command == "show-environment":
    if (control / "show_env_fail").exists():
        sys.stderr.write("Failed to connect to bus\\n")
        raise SystemExit(1)
    sys.stdout.write("XDG_RUNTIME_DIR=/run/user/fake\\n")
    raise SystemExit(0)
if command == "show":
    if len(args) < 2:
        raise SystemExit(2)
    unit = args[1]
    keys = []
    i = 2
    while i < len(args):
        if args[i] == "-p" and i + 1 < len(args):
            keys.append(args[i + 1])
            i += 2
        else:
            i += 1
    state_path = units / f"{{unit}}.json"
    state = None
    if state_path.exists() and not (control / "hide_unit").exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if (control / "status_inactive").exists():
            state["ActiveState"] = "inactive"
            state["SubState"] = "dead"
    if state is None:
        defaults = {{
            "LoadState": "not-found",
            "ActiveState": "inactive",
            "SubState": "dead",
            "ControlGroup": "",
            "Result": "success",
            "MemoryMax": "",
            "MemorySwapMax": "",
            "CPUQuotaPerSecUSec": "",
            "TasksMax": "",
            "RuntimeMaxUSec": "",
        }}
        for key in keys:
            sys.stdout.write(f"{{key}}={{defaults.get(key, '')}}\\n")
        raise SystemExit(0)
    for key in keys:
        sys.stdout.write(f"{{key}}={{state.get(key, '')}}\\n")
    raise SystemExit(0)
if command == "set-property":
    if len(args) < 3:
        raise SystemExit(2)
    unit = args[1]
    state_path = units / f"{{unit}}.json"
    if (control / "fail_set_property").exists() or not state_path.exists():
        sys.stderr.write("Failed to set unit properties: fake failure\\n")
        raise SystemExit(1)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    for assignment in args[2:]:
        key, _, value = assignment.partition("=")
        if key == "MemoryMax":
            state["MemoryMax"] = value
        elif key == "MemorySwapMax":
            state["MemorySwapMax"] = value
        elif key == "CPUQuota":
            pct = int(value.rstrip("%"))
            state["CPUQuotaPerSecUSec"] = f"{{pct * 10}}ms"
        elif key == "TasksMax":
            state["TasksMax"] = value
        elif key == "RuntimeMaxSec":
            sys.stderr.write("Cannot set property RuntimeMaxUSec, or unknown property.\\n")
            raise SystemExit(1)
        else:
            sys.stderr.write(f"Unknown property {{key}}\\n")
            raise SystemExit(1)
    state_path.write_text(json.dumps(state), encoding="utf-8")
    raise SystemExit(0)
if command == "stop":
    if len(args) < 2:
        raise SystemExit(2)
    unit = args[1]
    state_path = units / f"{{unit}}.json"
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["ActiveState"] = "inactive"
        state["SubState"] = "dead"
        state["Result"] = "success"
        state_path.write_text(json.dumps(state), encoding="utf-8")
        shutil.rmtree(mount / "fake.slice" / unit, ignore_errors=True)
    raise SystemExit(0)
if command == "reset-failed":
    if len(args) < 2:
        raise SystemExit(2)
    unit = args[1]
    state_path = units / f"{{unit}}.json"
    if state_path.exists():
        state_path.unlink()
    shutil.rmtree(mount / "fake.slice" / unit, ignore_errors=True)
    raise SystemExit(0)
sys.stderr.write(f"fake systemctl unsupported command: {{command}}\\n")
raise SystemExit(1)
""",
    )

    return FakeSystemd(
        root=root,
        systemd_run=systemd_run,
        systemctl=systemctl,
        control=control,
        log=log,
        units=units,
        cgroup_mount=cgroup_mount,
    )


class FakeCgroupFS:
    """In-memory duck-typed CgroupFS for hermetic direct-backend tests."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.dirs: set[Path] = {root}
        self.owners: dict[Path, int] = {root: os.geteuid()}
        self.symlinks: set[Path] = set()
        self.unwritable: set[Path] = set()
        self.fail_writes: set[str] = set()
        self.killed: list[str] = []
        self.attach_history: list[tuple[str, str]] = []
        self.files: dict[Path, str] = {
            root / "cgroup.controllers": "cpu memory pids\n",
            root / "cgroup.subtree_control": "cpu memory pids\n",
        }

    def lexists(self, path: Path) -> bool:
        return path in self.dirs or path in self.files or path in self.symlinks

    def is_symlink(self, path: Path) -> bool:
        return path in self.symlinks

    def is_dir(self, path: Path) -> bool:
        return path in self.dirs and path not in self.symlinks

    def owner_uid(self, path: Path) -> int | None:
        if not self.lexists(path):
            return None
        return self.owners.get(path, os.geteuid())

    def is_writable(self, path: Path) -> bool:
        if path in self.unwritable:
            return False
        return path in self.dirs or path in self.files

    def mkdir(self, path: Path) -> None:
        if self.lexists(path):
            raise FileExistsError(errno.EEXIST, "File exists", str(path))
        self.dirs.add(path)
        self.owners[path] = os.geteuid()
        for name, content in (
            ("memory.max", "max\n"),
            ("memory.swap.max", "max\n"),
            ("cpu.max", "max 100000\n"),
            ("pids.max", "max\n"),
            ("cgroup.procs", ""),
            ("cgroup.kill", ""),
        ):
            self.files[path / name] = content

    def rmdir(self, path: Path) -> None:
        if path not in self.dirs:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))
        procs = self.files.get(path / "cgroup.procs", "")
        if procs.strip():
            raise OSError(errno.EBUSY, "Device or resource busy", str(path))
        for file_path in [p for p in self.files if p.parent == path]:
            del self.files[file_path]
        self.dirs.remove(path)

    def read(self, path: Path) -> str | None:
        if path in self.symlinks:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links", str(path))
        return self.files.get(path)

    def write(self, path: Path, data: str) -> None:
        if path.name in self.fail_writes:
            raise OSError(errno.EACCES, "Permission denied", str(path))
        if path in self.symlinks:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links", str(path))
        if path.parent not in self.dirs or path not in self.files:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))
        if path.name == "cgroup.kill" and data.strip() == "1":
            procs_path = path.parent / "cgroup.procs"
            pids = [
                line.strip()
                for line in self.files.get(procs_path, "").splitlines()
                if line.strip()
            ]
            self.killed.extend(pids)
            self.files[procs_path] = ""
            self.files[path] = "1\n"
            return
        if path.name == "cgroup.procs":
            existing = self.files.get(path, "")
            pid = data.strip()
            if pid and pid not in existing.splitlines():
                self.files[path] = existing + f"{pid}\n"
                self.attach_history.append((str(path.parent), pid))
            return
        self.files[path] = data


@pytest.fixture
def fake_cgroup(tmp_path: Path):
    root = Path("/fake-cgroup-root")
    fs = FakeCgroupFS(root)
    proc_root = tmp_path / "fake-proc"
    proc_root.mkdir(mode=0o700)
    for pid in ("4242", "4343", "999999"):
        if pid != "999999":
            (proc_root / pid).mkdir()
    return SimpleNamespace(root=root, fs=fs, proc_root=proc_root)


@pytest.fixture
def subid_files(tmp_path: Path):
    subuid = tmp_path / "subuid"
    subgid = tmp_path / "subgid"
    owner = "testuser"

    def write(uid_text: str | None = None, gid_text: str | None = None) -> tuple[Path, Path, str]:
        subuid.write_text(
            uid_text if uid_text is not None else f"{owner}:100000:40000\n",
            encoding="utf-8",
        )
        subgid.write_text(
            gid_text if gid_text is not None else f"{owner}:100000:40000\n",
            encoding="utf-8",
        )
        return subuid, subgid, owner

    return SimpleNamespace(subuid=subuid, subgid=subgid, owner=owner, write=write)
