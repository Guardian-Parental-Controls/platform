"""Optional real QEMU/KVM + cloud-image guest execution tests.

Skipped unless ``GUARDIAN_VM_TEST_IMAGE`` points at an existing read-only qcow2
Linux cloud image with cloud-init and Python 3 (for example the verified Alpine
3.21 cloud image). Optional ``GUARDIAN_VM_TEST_IMAGE_SHA256`` pins its digest.
No image binary is committed or downloaded by the normal test suite.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

from guardian_review_runner.runner import run_analysis
from guardian_review_runner.sinkhole import SyntheticSinkhole
from guardian_review_runner.vm_backend import (
    VM_NETWORK_MODE,
    VM_SINKHOLE_NETWORK_MODE,
    VMReviewRuntime,
)

QEMU_SYSTEM = shutil.which("qemu-system-x86_64")
QEMU_IMG = shutil.which("qemu-img")
MKISOFS = shutil.which("mkisofs")

REAL_HOST_READY = (
    os.name == "posix"
    and Path("/dev/kvm").exists()
    and os.access("/dev/kvm", os.R_OK | os.W_OK)
    and bool(QEMU_SYSTEM)
    and bool(QEMU_IMG)
    and bool(MKISOFS)
    and Path("/usr/bin/nc").exists()
    and os.access("/usr/bin/nc", os.X_OK)
    and (os.geteuid() != 0)
)

IMAGE_ENV = os.environ.get("GUARDIAN_VM_TEST_IMAGE")
IMAGE_SHA_ENV = os.environ.get("GUARDIAN_VM_TEST_IMAGE_SHA256")
SANDBOX = Path(os.environ.get("GUARDIAN_VM_TEST_SANDBOX", "/tmp/opencode/vm-review")).resolve()
IMAGE_PATH: Path | None = None
if IMAGE_ENV:
    candidate = Path(IMAGE_ENV).expanduser()
    try:
        info = os.lstat(candidate)
    except OSError:
        info = None
    if (
        info is not None
        and stat.S_ISREG(info.st_mode)
        and not stat.S_ISLNK(info.st_mode)
        and os.access(candidate, os.R_OK)
    ):
        IMAGE_PATH = candidate.resolve()

skip_reason = "real VM test requires non-root user, /dev/kvm r/w, qemu-system-x86_64, qemu-img, mkisofs, /usr/bin/nc and GUARDIAN_VM_TEST_IMAGE pointing at a regular qcow2 cloud image"
pytestmark = pytest.mark.skipif(not (REAL_HOST_READY and IMAGE_PATH is not None), reason=skip_reason)


@pytest.fixture
def short_state_dir():
    # Unix QMP socket paths have a 108-byte limit; keep the state root short.
    path = Path(tempfile.mkdtemp(prefix="gvm-test-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _runtime(state_dir: Path, **kwargs) -> VMReviewRuntime:
    assert IMAGE_PATH is not None
    options = {
        "base_image": IMAGE_PATH,
        "state_dir": state_dir,
        "guest_runner": "cloud-init",
        "boot_timeout": 60.0,
    }
    if IMAGE_SHA_ENV:
        options["base_sha256"] = IMAGE_SHA_ENV
    options.update(kwargs)
    return VMReviewRuntime(**options)


def test_real_cloud_image_guest_executes_review_command(short_state_dir: Path):
    runtime = _runtime(short_state_dir)
    payload = {
        "files": [
            {
                "path": "main.py",
                "content": (
                    "from pathlib import Path\n"
                    "Path('/output/artifact.txt').write_text('from-guest\\n')\n"
                    "Path('/workspace/guest-created.txt').write_text('guest-workspace\\n')\n"
                    "print('GUEST_HELLO_OK')\n"
                ),
            }
        ],
        "command": ["python3", "main.py"],
        "timeout": 20,
    }
    result = run_analysis(payload, runtime=runtime)
    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert "GUEST_HELLO_OK" in result["stdout"]
    assert result["metadata"]["network"] == VM_NETWORK_MODE
    output_created = [item["path"] for item in result["filesystem_diff"]["output"]["created"]]
    workspace_created = [item["path"] for item in result["filesystem_diff"]["workspace"]["created"]]
    assert "artifact.txt" in output_created
    assert "guest-created.txt" in workspace_created
    assert not any(path.startswith(".guardian-") for path in output_created)
    assert not any(path.startswith(".guardian-") for path in workspace_created)


def test_real_cloud_image_sinkhole_reachable_and_internet_blocked(short_state_dir: Path):
    with SyntheticSinkhole(port=0) as sinkhole:
        runtime = _runtime(short_state_dir, sinkhole_port=sinkhole.port)
        guest_script = (
            "import json, pathlib, urllib.request\n"
            "out = {}\n"
            "try:\n"
            "    with urllib.request.urlopen('http://sinkhole.guardian.invalid:8080/login', timeout=5) as r:\n"
            "        out['sinkhole_status'] = r.status\n"
            "        body = r.read(200).decode('utf-8', 'replace')\n"
            "        out['sinkhole_has_fake_login'] = 'Guardian synthetic sinkhole' in body\n"
            "except Exception as exc:\n"
            "    out['sinkhole_error'] = type(exc).__name__ + ': ' + str(exc)\n"
            "try:\n"
            "    with urllib.request.urlopen('http://sinkhole.guardian.invalid:8080/api/records', timeout=5) as r:\n"
            "        out['records_status'] = r.status\n"
            "        records = json.loads(r.read().decode('utf-8'))\n"
            "        out['records_synthetic'] = records.get('synthetic') is True\n"
            "except Exception as exc:\n"
            "    out['records_error'] = type(exc).__name__ + ': ' + str(exc)\n"
            "try:\n"
            "    with urllib.request.urlopen('http://1.1.1.1/', timeout=3) as r:\n"
            "        out['external_status'] = r.status\n"
            "except Exception as exc:\n"
            "    out['external_error'] = type(exc).__name__ + ': ' + str(exc)\n"
            "pathlib.Path('/output/sinkhole-check.json').write_text(json.dumps(out, sort_keys=True))\n"
            "print(json.dumps(out, sort_keys=True))\n"
        )
        payload = {
            "files": [{"path": "main.py", "content": guest_script}],
            "command": ["python3", "main.py"],
            "timeout": 30,
        }
        result = run_analysis(payload, runtime=runtime)
        assert result["status"] == "completed"
        assert result["exit_code"] == 0
        summary = json.loads(result["stdout"].strip().splitlines()[-1])
        assert summary["sinkhole_status"] == 200
        assert summary["sinkhole_has_fake_login"] is True
        assert summary["records_status"] == 200
        assert summary["records_synthetic"] is True
        assert "external_status" not in summary
        assert "external_error" in summary
        assert (
            "Network is unreachable" in summary["external_error"]
            or "urlopen error" in summary["external_error"].lower()
        )
        assert result["metadata"]["network"] == VM_SINKHOLE_NETWORK_MODE
        observations = [
            item for item in result["observations"] if item["kind"] == "network_policy"
        ]
        assert len(observations) == 1
        assert observations[0]["severity"] == "warning"
        assert "sinkhole" in observations[0]["message"]
        recorded_paths = [record["path"].split("?", 1)[0] for record in sinkhole.records()]
        assert "/login" in recorded_paths
        assert "/api/records" in recorded_paths
