"""Tests for scripts/workspace_release_check.py (no full-suite recursion)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "workspace_release_check.py"
PLATFORM_ROOT = Path(__file__).resolve().parents[2]


def _load_module():
    spec = importlib.util.spec_from_file_location("workspace_release_check", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


release_check = _load_module()


def test_static_checks_pass_on_real_repo():
    summary = release_check.run_release_check(PLATFORM_ROOT, skip_tests=True)

    assert summary["ok"] is True
    assert summary["gate"] == release_check.GATE_NAME
    assert summary["mode"] == "static"
    assert summary["failed"] == 0
    assert summary["static_checks"]["failed"] == 0
    assert summary["test_suites"]["ran"] is False
    assert summary["test_suites"]["total"] == 0
    assert all(item["ok"] for item in summary["checks"])
    check_ids = {item["id"] for item in summary["checks"]}
    assert {
        "required_paths",
        "boundary_invariants",
        "migration_head",
        "runtime_fixed_flags",
        "component_surfaces",
        "python_compile",
        "translations_optional",
    } <= check_ids
    assert "not a claim of complete isolation" in summary["note"]


def test_json_output_shape(capsys):
    exit_code = release_check.main(["--skip-tests", "--json"])
    captured = capsys.readouterr()

    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["mode"] == "static"
    assert payload["passed"] == payload["static_checks"]["passed"]
    assert payload["failed"] == 0
    assert isinstance(payload["checks"], list) and payload["checks"]
    assert isinstance(payload["suites"], list)
    assert payload["test_suites"]["ran"] is False
    assert "isolation" in payload["note"]
    for item in payload["checks"]:
        assert {"id", "ok", "detail"} <= set(item)


def test_detects_missing_required_file(monkeypatch):
    monkeypatch.setattr(
        release_check,
        "REQUIRED_PATHS",
        release_check.REQUIRED_PATHS + ["docs/guardian-workspaces-missing.md"],
    )
    summary = release_check.run_release_check(PLATFORM_ROOT, skip_tests=True)

    assert summary["ok"] is False
    required = next(item for item in summary["checks"] if item["id"] == "required_paths")
    assert required["ok"] is False
    assert "guardian-workspaces-missing.md" in required["detail"]


def test_detects_tampered_boundary_invariant(tmp_path):
    policy_source = (PLATFORM_ROOT / "server/src/workspaces/policy.py").read_text(encoding="utf-8")
    supervisor_source = (PLATFORM_ROOT / "supervisor/guardian_supervisor/supervisor.py").read_text(
        encoding="utf-8"
    )
    policy_path = tmp_path / "server/src/workspaces/policy.py"
    supervisor_path = tmp_path / "supervisor/guardian_supervisor/supervisor.py"
    policy_path.parent.mkdir(parents=True)
    supervisor_path.parent.mkdir(parents=True)
    policy_path.write_text(
        policy_source.replace("'lan_access': False", "'lan_access': True", 1),
        encoding="utf-8",
    )
    supervisor_path.write_text(supervisor_source, encoding="utf-8")

    result = release_check.check_boundary_invariants(tmp_path)

    assert result["ok"] is False
    assert "BOUNDARY_INVARIANTS" in result["detail"]


def test_detects_supervisor_boundary_disagreement(tmp_path):
    policy_source = (PLATFORM_ROOT / "server/src/workspaces/policy.py").read_text(encoding="utf-8")
    supervisor_source = (PLATFORM_ROOT / "supervisor/guardian_supervisor/supervisor.py").read_text(
        encoding="utf-8"
    )
    policy_path = tmp_path / "server/src/workspaces/policy.py"
    supervisor_path = tmp_path / "supervisor/guardian_supervisor/supervisor.py"
    policy_path.parent.mkdir(parents=True)
    supervisor_path.parent.mkdir(parents=True)
    policy_path.write_text(policy_source, encoding="utf-8")
    supervisor_path.write_text(
        supervisor_source.replace("'package_gate_required': True", "'package_gate_required': False", 1),
        encoding="utf-8",
    )

    result = release_check.check_boundary_invariants(tmp_path)

    assert result["ok"] is False
    assert "REQUIRED_BOUNDARY" in result["detail"] or "do not agree" in result["detail"]


def test_detects_migration_tamper(tmp_path):
    source = (
        PLATFORM_ROOT / "server/migrations/versions/z6a1b2c3d4e5_add_workspace_experience.py"
    ).read_text(encoding="utf-8")
    target = tmp_path / "server/migrations/versions/z6a1b2c3d4e5_add_workspace_experience.py"
    target.parent.mkdir(parents=True)
    target.write_text(source.replace("revision = 'z6a1b2c3d4e5'", "revision = 'wrong'"), encoding="utf-8")

    result = release_check.check_migration_head(tmp_path)

    assert result["ok"] is False
    assert "revision" in result["detail"].lower()


def test_detects_missing_runtime_flag(tmp_path):
    source = (PLATFORM_ROOT / "supervisor/guardian_supervisor/runtime.py").read_text(encoding="utf-8")
    target = tmp_path / "supervisor/guardian_supervisor/runtime.py"
    target.parent.mkdir(parents=True)
    target.write_text(source.replace("--network=none", "--network=bridge"), encoding="utf-8")
    # Provide the other checked files unchanged so only the tampered flag fails.
    for rel in ("review_runner/guardian_review_runner/runtime.py", "images/guardian_images/builder.py"):
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text((PLATFORM_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    result = release_check.check_runtime_flags(tmp_path)

    assert result["ok"] is False
    assert "--network=none" in result["detail"]


def test_fake_runner_failure_leads_nonzero():
    calls = []

    def fake_runner(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="simulated pytest failure")

    exit_code = release_check.main(["--json"], runner=fake_runner)

    assert exit_code == 1
    assert calls
    assert all(call[0][1] == "-m" and call[0][2] == "pytest" for call in calls)
    assert all(call[1]["timeout"] == 300 for call in calls)


def test_fake_runner_exception_fails_closed():
    def exploding_runner(command, **kwargs):
        raise OSError("pytest executable unavailable")

    suites = [{
        "name": "fake-explode",
        "cwd": str(PLATFORM_ROOT),
        "args": ["tests/fake.py"],
        "env": {},
        "timeout": 5,
    }]
    summary = release_check.run_release_check(
        PLATFORM_ROOT,
        python="python3",
        runner=exploding_runner,
        suites=suites,
    )

    assert summary["ok"] is False
    assert summary["test_suites"]["failed"] == 1
    assert summary["suites"][0]["ok"] is False
    assert "runner error" in summary["suites"][0]["detail"]
