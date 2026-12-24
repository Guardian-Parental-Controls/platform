"""Shared fixtures for guardian_net_enforce tests."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest


@dataclass
class FakeTools:
    root: Path
    unshare: Path
    pasta: Path
    nft: Path
    nsenter: Path
    log: Path
    control: Path
    last_rules: Path


def _write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


def read_events(log_path: Path) -> list[dict]:
    if not log_path.exists():
        return []
    events = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


@pytest.fixture
def fake_tools(tmp_path: Path) -> FakeTools:
    root = tmp_path / "tools"
    root.mkdir(mode=0o700)
    control = tmp_path / "control"
    control.mkdir(mode=0o700)
    log = tmp_path / "events.jsonl"
    last_rules = tmp_path / "last_rules.nft"
    real_unshare = shutil.which("unshare") or "/usr/bin/unshare"

    unshare = root / "unshare"
    _write_executable(
        unshare,
        f"""#!/usr/bin/python3
import json, os, sys
with open({str(log)!r}, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"prog": "unshare", "argv": sys.argv, "pid": os.getpid()}}) + "\\n")
os.execv({real_unshare!r}, ["unshare", *sys.argv[1:]])
""",
    )

    nsenter = root / "nsenter"
    _write_executable(
        nsenter,
        f"""#!/usr/bin/python3
import json, os, subprocess, sys
args = sys.argv[1:]
with open({str(log)!r}, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"prog": "nsenter", "argv": sys.argv, "pid": os.getpid()}}) + "\\n")
if "--preserve-credentials" not in args:
    sys.stderr.write("fake nsenter missing --preserve-credentials\\n")
    raise SystemExit(97)
index = args.index("--preserve-credentials")
command = args[index + 1:]
if not command:
    raise SystemExit(98)
if os.path.basename(command[0]) == "ip":
    raise SystemExit(0)
completed = subprocess.run(command, shell=False)
raise SystemExit(completed.returncode)
""",
    )

    nft = root / "nft"
    _write_executable(
        nft,
        f"""#!/usr/bin/python3
import json, pathlib, sys
args = sys.argv[1:]
control = pathlib.Path({str(control)!r})
last_rules = pathlib.Path({str(last_rules)!r})
stdin_data = None
if "-f" in args:
    stdin_data = sys.stdin.buffer.read().decode("utf-8")
with open({str(log)!r}, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"prog": "nft", "argv": sys.argv, "stdin": stdin_data}}) + "\\n")
if "-c" in args:
    if (control / "check_fail").exists():
        sys.stderr.write("fake nft check failure\\n")
        raise SystemExit(1)
    raise SystemExit(0)
if "-f" in args:
    if stdin_data is not None:
        last_rules.write_text(stdin_data, encoding="utf-8")
    if (control / "apply_fail").exists():
        sys.stderr.write("fake nft apply failure\\n")
        raise SystemExit(1)
    raise SystemExit(0)
if "list" in args:
    if (control / "list_fail").exists():
        sys.stderr.write("fake nft list failure\\n")
        raise SystemExit(1)
    if last_rules.exists():
        sys.stdout.write(last_rules.read_text(encoding="utf-8"))
    else:
        sys.stdout.write("table inet guardian_net {{ chain output {{ policy drop; }} }}\\n")
    raise SystemExit(0)
raise SystemExit(0)
""",
    )

    pasta = root / "pasta"
    _write_executable(
        pasta,
        f"""#!/usr/bin/python3
import json, os, pathlib, sys, time
args = sys.argv[1:]
with open({str(log)!r}, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"prog": "pasta", "argv": sys.argv, "pid": os.getpid()}}) + "\\n")
control = pathlib.Path({str(control)!r})
if (control / "pasta_fail").exists():
    sys.stderr.write("fake pasta failure\\n")
    raise SystemExit(1)
ready = None
if "--pid" in args:
    index = args.index("--pid")
    if index + 1 < len(args):
        ready = args[index + 1]
if ready is None:
    sys.stderr.write("fake pasta missing --pid\\n")
    raise SystemExit(2)
pathlib.Path(ready).write_text(str(os.getpid()), encoding="utf-8")
time.sleep(120)
""",
    )

    return FakeTools(
        root=root,
        unshare=unshare,
        pasta=pasta,
        nft=nft,
        nsenter=nsenter,
        log=log,
        control=control,
        last_rules=last_rules,
    )


@pytest.fixture(scope="session")
def real_unshare_available() -> str:
    unshare = shutil.which("unshare")
    if not unshare:
        pytest.skip("unshare is not installed; cannot create a user+net namespace")
    sleep = "/usr/bin/sleep" if Path("/usr/bin/sleep").exists() else "/bin/sleep"
    try:
        completed = subprocess.run(
            [unshare, "--user", "--map-root-user", "--net", sleep, "0"],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"unprivileged user+net namespaces unavailable: {exc}")
    if completed.returncode != 0:
        reason = (completed.stderr or completed.stdout or b"").decode("utf-8", "replace").strip()
        pytest.skip(f"unprivileged user+net namespaces unavailable: {reason or 'unshare failed'}")
    return unshare
