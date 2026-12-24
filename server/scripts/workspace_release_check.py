#!/usr/bin/env python3
"""Readiness gate for the Guardian Workspaces local MVP.

This stdlib-only CLI verifies required local components/docs, fixed isolation
boundary agreement, migration head presence, fail-closed runtime flags, Python
compilation and (unless --skip-tests) the workspace/component test suites.

Passing this gate means the local MVP is ready for the checked scenarios. It
is NOT a claim of complete isolation or that any workspace/content is "safe".
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_ROOT = SCRIPT_PATH.parents[2]  # platform/

GATE_NOTE = (
    "Readiness gate for the local Guardian Workspaces MVP. Passing is not a "
    "claim of complete isolation and never means any workspace or content is safe."
)
GATE_NAME = "guardian-workspaces-local-mvp-readiness"

EXPECTED_BOUNDARY = {
    "host_home_mounted": False,
    "host_device_access": False,
    "container_socket": False,
    "lan_access": False,
    "metadata_access": False,
    "direct_registry_egress": False,
    "package_gate_required": True,
    "gpu_access": False,
    "usb_access": False,
    "privilege_escalation": False,
    "raw_sockets": False,
    "nested_virtualization": False,
    "public_network_bypass": False,
}

REQUIRED_PATHS = ['docs/guardian-workspaces-mvp.md',
 'docs/guardian-workspaces-operations.md',
 'docs/guardian-workspaces-pilot.md',
 'server/app.py',
 'server/requirements.txt',
 'server/migrations/versions/y5z0a1b2c3d4_add_workspaces.py',
 'server/migrations/versions/z6a1b2c3d4e5_add_workspace_experience.py',
 'server/src/workspaces/policy.py',
 'server/src/workspaces/audit.py',
 'server/src/workspaces/packages.py',
 'server/src/workspaces/review.py',
 'server/src/workspaces/service.py',
 'server/src/workspaces/security.py',
 'server/src/blueprints/api/workspaces.py',
 'server/src/blueprints/api/workspace_supervisor.py',
 'server/scripts/workspace_simulator.py',
 'supervisor/README.md',
 'supervisor/pyproject.toml',
 'supervisor/guardian_supervisor/preflight.py',
 'supervisor/guardian_supervisor/catalogue_tool.py',
 'supervisor/guardian_supervisor/runtime.py',
 'supervisor/guardian_supervisor/supervisor.py',
 'supervisor/systemd/guardian-workspace-supervisor@.service',
 'gateway/README.md',
 'gateway/pyproject.toml',
 'gateway/guardian_gateway/gateway.py',
 'package_gate/README.md',
 'package_gate/pyproject.toml',
 'package_gate/guardian_package_gate/server.py',
 'review_runner/README.md',
 'review_runner/pyproject.toml',
 'review_runner/guardian_review_runner/runtime.py',
 'viewer/README.md',
 'viewer/pyproject.toml',
 'viewer/guardian_viewer/cli.py',
 'transfer/README.md',
 'transfer/pyproject.toml',
 'transfer/guardian_transfer/cli.py',
 'images/README.md',
 'images/pyproject.toml',
 'images/guardian_images/builder.py',
 'registry_mirror/README.md',
 'registry_mirror/pyproject.toml',
 'registry_mirror/mirror_config_example.json',
 'server/src/workspaces/control_signing.py',
 'vm_runtime/README.md',
 'vm_runtime/pyproject.toml',
 'vm_runtime/guardian_vm_runtime/runtime.py',
 'net_enforce/README.md',
 'net_enforce/pyproject.toml',
 'net_enforce/guardian_net_enforce/enforcer.py',
 'windows_supervisor/README.md',
 'windows_supervisor/pyproject.toml',
 'windows_supervisor/guardian_windows_supervisor/supervisor.py',
 'review_runner/guardian_review_runner/worker.py',
 'supervisor/guardian_supervisor/vm_images.py',
 'supervisor/guardian_supervisor/vm_catalogue.py',
 'host_guard/README.md',
 'host_guard/pyproject.toml',
 'host_guard/guardian_host_guard/hostguard.py',
 'review_runner/guardian_review_runner/analyzers.py',
 'review_runner/guardian_review_runner/sinkhole.py',
 'review_runner/guardian_review_runner/vm_backend.py',
 'supervisor/guardian_supervisor/companions.py',
 'vm_runtime/tests/test_sinkhole_network.py',
 'review_runner/guardian_review_runner/guest_agent.py',
 'supervisor/guardian_supervisor/mount_acl.py']

RUNTIME_FLAG_FILES = {'supervisor/guardian_supervisor/runtime.py': ['--network=none',
                                               '--pull=never',
                                               '--cap-drop=ALL',
                                               '--security-opt=no-new-privileges',
                                               '--read-only',
                                               '--security-opt=seccomp=default'],
 'review_runner/guardian_review_runner/runtime.py': ['--network=none',
                                                     '--pull=never',
                                                     '--cap-drop=ALL',
                                                     '--security-opt=no-new-privileges'],
 'images/guardian_images/builder.py': ['--network=none',
                                       '--pull=never',
                                       '--cap-drop=ALL',
                                       '--security-opt=no-new-privileges']}

EXPECTED_MIGRATION_REVISION = "z6a1b2c3d4e5"
EXPECTED_MIGRATION_DOWN = "y5z0a1b2c3d4"
CURRENT_MIGRATION_FILE = "server/migrations/versions/z6a1b2c3d4e5_add_workspace_experience.py"

SERVER_TEST_FILES = ['tests/test_workspaces_core.py',
 'tests/test_workspaces_audit.py',
 'tests/test_workspaces_packages.py',
 'tests/test_workspaces_reviews.py',
 'tests/test_workspaces_api.py',
 'tests/test_workspaces_simulator.py',
 'tests/test_workspaces_experience.py',
 'tests/test_workspace_ai_summary.py',
 'tests/test_workspace_supervisor_integration.py',
 'tests/test_spa.py',
 'tests/test_workspace_control_signing.py',
 'tests/test_workspace_dynamic_analysis.py',
 'tests/test_workspace_release_check.py']

COMPONENT_SUITES = [('supervisor', 'supervisor', 'supervisor/tests'),
 ('gateway', 'gateway', 'gateway/tests'),
 ('package_gate', 'package_gate', 'package_gate/tests'),
 ('viewer', 'viewer', 'viewer/tests'),
 ('transfer', 'transfer', 'transfer/tests'),
 ('review_runner', 'review_runner', 'review_runner/tests'),
 ('images', 'images', 'images/tests'),
 ('registry_mirror', 'registry_mirror', 'registry_mirror/tests'),
 ('vm_runtime', 'vm_runtime', 'vm_runtime/tests'),
 ('net_enforce', 'net_enforce', 'net_enforce/tests'),
 ('windows_supervisor', 'windows_supervisor', 'windows_supervisor/tests')]


def _check(check_id, ok, detail):
    return {"id": check_id, "ok": bool(ok), "detail": detail}


def check_required_paths(root, required_paths=None):
    root = Path(root)
    paths = REQUIRED_PATHS if required_paths is None else required_paths
    missing = [str(rel) for rel in paths if not (root / rel).exists()]
    if missing:
        return _check(
            "required_paths",
            False,
            f"{len(missing)} required path(s) missing: {', '.join(missing[:8])}"
            + ("..." if len(missing) > 8 else ""),
        )
    return _check("required_paths", True, f"{len(paths)} required files/directories present.")


def _dict_assignment(path, name):
    source = Path(path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    value = ast.literal_eval(node.value)
                    if not isinstance(value, dict):
                        raise ValueError(f"{name} is not a dict literal")
                    return value
    raise ValueError(f"{name} assignment not found")


def check_boundary_invariants(root):
    root = Path(root)
    policy_path = root / "server/src/workspaces/policy.py"
    supervisor_path = root / "supervisor/guardian_supervisor/supervisor.py"
    try:
        server_boundary = _dict_assignment(policy_path, "BOUNDARY_INVARIANTS")
        supervisor_boundary = _dict_assignment(supervisor_path, "REQUIRED_BOUNDARY")
    except (OSError, SyntaxError, ValueError) as exc:
        return _check("boundary_invariants", False, f"Could not read boundary invariants: {exc}")
    problems = []
    if server_boundary != EXPECTED_BOUNDARY:
        problems.append("server BOUNDARY_INVARIANTS differ from expected fixed boundary")
    if supervisor_boundary != EXPECTED_BOUNDARY:
        problems.append("supervisor REQUIRED_BOUNDARY differs from expected fixed boundary")
    if server_boundary != supervisor_boundary:
        problems.append("server and supervisor boundaries do not agree")
    if problems:
        return _check("boundary_invariants", False, "; ".join(problems))
    return _check(
        "boundary_invariants",
        True,
        f"server/supervisor agree on {len(EXPECTED_BOUNDARY)} fixed boundary invariants.",
    )


def check_migration_head(root):
    root = Path(root)
    migration = root / CURRENT_MIGRATION_FILE
    if not migration.is_file():
        return _check("migration_head", False, f"Missing migration file {CURRENT_MIGRATION_FILE}")
    try:
        tree = ast.parse(migration.read_text(encoding="utf-8"), filename=str(migration))
    except (OSError, SyntaxError) as exc:
        return _check("migration_head", False, f"Could not parse migration: {exc}")
    values = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"revision", "down_revision"}:
                try:
                    values[name] = ast.literal_eval(node.value)
                except ValueError:
                    pass
    if values.get("revision") != EXPECTED_MIGRATION_REVISION:
        return _check(
            "migration_head",
            False,
            f"Migration revision is {values.get('revision')!r}, expected {EXPECTED_MIGRATION_REVISION!r}.",
        )
    if values.get("down_revision") != EXPECTED_MIGRATION_DOWN:
        return _check(
            "migration_head",
            False,
            f"Migration down_revision is {values.get('down_revision')!r}, expected {EXPECTED_MIGRATION_DOWN!r}.",
        )
    parent = root / "server/migrations/versions/y5z0a1b2c3d4_add_workspaces.py"
    if not parent.is_file():
        return _check("migration_head", False, "Workspace base migration y5z0a1b2c3d4 is missing.")
    return _check(
        "migration_head",
        True,
        f"Migration {EXPECTED_MIGRATION_REVISION} present and chains from {EXPECTED_MIGRATION_DOWN}.",
    )


def check_runtime_flags(root):
    root = Path(root)
    missing = []
    for rel, flags in RUNTIME_FLAG_FILES.items():
        path = root / rel
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            missing.append(f"{rel} (file missing)")
            continue
        for flag in flags:
            if flag not in text:
                missing.append(f"{rel}: {flag}")
    if missing:
        return _check("runtime_fixed_flags", False, "Missing fixed runtime flags: " + ", ".join(missing))
    return _check(
        "runtime_fixed_flags",
        True,
        "Supervisor, review runner and image builder contain fixed no-network/pull/privilege flags.",
    )


def check_gateway_and_gate_surfaces(root):
    root = Path(root)
    required = {
        "gateway/guardian_gateway/gateway.py": ["create_admin_server", "create_proxy_server"],
        "gateway/guardian_gateway/netguard.py": ["resolve_destination"],
        "package_gate/guardian_package_gate/server.py": ["PackageGateService"],
        "package_gate/guardian_package_gate/gate.py": ["Gate"],
        "viewer/guardian_viewer/cli.py": ["display-port"],
        "registry_mirror/guardian_registry_mirror/server.py": ["MirrorService"],
    }
    problems = []
    for rel, needles in required.items():
        path = root / rel
        if not path.is_file():
            problems.append(f"{rel} missing")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for needle in needles:
            if needle not in text:
                problems.append(f"{rel} lacks {needle}")
    if problems:
        return _check("component_surfaces", False, "; ".join(problems))
    return _check("component_surfaces", True, "Gateway, package gate, viewer display and registry mirror surfaces present.")


def _python_modules(root):
    root = Path(root)
    files = []
    files.extend(sorted((root / "server/src/workspaces").glob("*.py")))
    files.extend([
        root / "server/app.py",
        root / "server/scripts/workspace_simulator.py",
        root / "server/scripts/workspace_release_check.py",
    ])
    for component in (
        "supervisor/guardian_supervisor",
        "gateway/guardian_gateway",
        "package_gate/guardian_package_gate",
        "review_runner/guardian_review_runner",
        "viewer/guardian_viewer",
        "transfer/guardian_transfer",
        "images/guardian_images",
        "registry_mirror/guardian_registry_mirror",
    ):
        package_dir = root / component
        if package_dir.is_dir():
            files.extend(sorted(package_dir.glob("*.py")))
    return [path for path in files if path.is_file()]


def check_python_compile(root):
    import py_compile

    files = _python_modules(root)
    if not files:
        return _check("python_compile", False, "No Python modules found to compile.")
    failures = []
    with tempfile.TemporaryDirectory(prefix="guardian-release-compile-") as tmp:
        for index, path in enumerate(files):
            cfile = Path(tmp) / f"module_{index}.pyc"
            try:
                py_compile.compile(str(path), cfile=str(cfile), doraise=True)
            except py_compile.PyCompileError as exc:
                failures.append(f"{path.relative_to(Path(root))}: {exc.msg.splitlines()[0] if exc.msg else exc}")
            except OSError as exc:
                failures.append(f"{path.relative_to(Path(root))}: {exc}")
    if failures:
        return _check("python_compile", False, "Compile failures: " + "; ".join(failures[:5]))
    return _check("python_compile", True, f"Compiled {len(files)} Python modules with py_compile.")


def check_optional_translations(root):
    root = Path(root)
    candidates = [
        root / "i18n/en/server.yaml",
        root / "translations/i18n/en/server.yaml",
        root.parent / "translations/i18n/en/server.yaml",
    ]
    present = next((path for path in candidates if path.is_file()), None)
    return {
        **_check(
            "translations_optional",
            True,
            f"Translations catalog found at {present}." if present
            else "Sibling translations repo/catalog not present in this checkout (optional, not a failure).",
        ),
        "optional": True,
    }


def run_static_checks(root):
    root = Path(root)
    checks = [
        check_required_paths(root),
        check_boundary_invariants(root),
        check_migration_head(root),
        check_runtime_flags(root),
        check_gateway_and_gate_surfaces(root),
        check_python_compile(root),
        check_optional_translations(root),
    ]
    return checks


def default_suites(root):
    root = Path(root)
    suites = []
    for rel in SERVER_TEST_FILES:
        suites.append({
            "name": f"server:{Path(rel).stem}",
            "cwd": str(root / "server"),
            "args": [rel],
            "env": {"TESTING": "True", "PYTHONPATH": str(root / "server")},
            "timeout": 300,
        })
    for name, component, tests_rel in COMPONENT_SUITES:
        suites.append({
            "name": f"component:{name}",
            "cwd": str(root),
            "args": [tests_rel],
            "env": {"PYTHONPATH": str(root / component)},
            "timeout": 300,
        })
    return suites


def _suite_env(extra):
    env = dict(os.environ)
    for key, value in extra.items():
        if key == "PYTHONPATH":
            existing = env.get("PYTHONPATH", "")
            env[key] = value + (os.pathsep + existing if existing else "")
        else:
            env[key] = value
    return env


def run_test_suites(root, *, python=None, suites=None, runner=subprocess.run):
    root = Path(root)
    python = python or sys.executable
    suite_list = default_suites(root) if suites is None else suites
    results = []
    for suite in suite_list:
        command = [python, "-m", "pytest", "-q", "--disable-warnings", *suite["args"]]
        start = time.monotonic()
        returncode = None
        detail = ""
        try:
            completed = runner(
                command,
                cwd=suite["cwd"],
                env=_suite_env(suite.get("env", {})),
                capture_output=True,
                text=True,
                timeout=suite.get("timeout", 300),
            )
            returncode = completed.returncode
            output = (completed.stderr or "") + (completed.stdout or "")
            if returncode == 0:
                detail = "passed"
            else:
                tail = " | ".join(line.strip() for line in output.strip().splitlines()[-3:])
                detail = f"pytest exited {returncode}" + (f": {tail[:300]}" if tail else "")
        except subprocess.TimeoutExpired:
            detail = f"timed out after {suite.get('timeout', 300)}s"
        except Exception as exc:  # runner/OS failure must fail closed
            detail = f"runner error: {exc}"
        duration = round(time.monotonic() - start, 3)
        results.append({
            "name": suite["name"],
            "ok": returncode == 0,
            "returncode": returncode,
            "duration_seconds": duration,
            "detail": detail,
        })
    return results


def run_release_check(root=None, *, skip_tests=False, python=None, runner=subprocess.run, suites=None):
    root = Path(root) if root is not None else DEFAULT_ROOT
    checks = run_static_checks(root)
    static_passed = sum(1 for item in checks if item["ok"])
    static_failed = len(checks) - static_passed
    suite_results = []
    if not skip_tests:
        suite_results = run_test_suites(root, python=python, suites=suites, runner=runner)
    suites_passed = sum(1 for item in suite_results if item["ok"])
    suites_failed = len(suite_results) - suites_passed
    passed = static_passed + suites_passed
    failed = static_failed + suites_failed
    return {
        "gate": GATE_NAME,
        "ok": failed == 0,
        "mode": "static" if skip_tests else "full",
        "note": GATE_NOTE,
        "root": str(root),
        "checks": checks,
        "suites": suite_results,
        "passed": passed,
        "failed": failed,
        "static_checks": {
            "passed": static_passed,
            "failed": static_failed,
            "total": len(checks),
        },
        "test_suites": {
            "ran": not skip_tests,
            "passed": suites_passed,
            "failed": suites_failed,
            "total": len(suite_results),
        },
    }


def format_human(summary):
    lines = [
        "Guardian Workspaces local MVP readiness gate",
        f"Root: {summary['root']}",
        f"Note: {summary['note']}",
        f"Static checks: {summary['static_checks']['passed']} passed, "
        f"{summary['static_checks']['failed']} failed",
    ]
    for item in summary["checks"]:
        marker = "PASS" if item["ok"] else "FAIL"
        optional = " (optional)" if item.get("optional") else ""
        lines.append(f"  [{marker}] {item['id']}{optional}: {item['detail']}")
    if summary["test_suites"]["ran"]:
        lines.append(
            f"Test suites: {summary['test_suites']['passed']} passed, "
            f"{summary['test_suites']['failed']} failed"
        )
        for item in summary["suites"]:
            marker = "PASS" if item["ok"] else "FAIL"
            lines.append(
                f"  [{marker}] {item['name']} ({item['duration_seconds']}s): {item['detail']}"
            )
    else:
        lines.append("Test suites: skipped (--skip-tests)")
    lines.append(
        f"Result: {'PASS' if summary['ok'] else 'FAIL'} "
        f"({summary['passed']} passed, {summary['failed']} failed)"
    )
    return "\n".join(lines)


def main(argv=None, *, runner=subprocess.run):
    parser = argparse.ArgumentParser(
        description="Guardian Workspaces local MVP readiness gate (not a complete-isolation claim)."
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON summary.")
    parser.add_argument("--skip-tests", action="store_true", help="Run only static checks.")
    parser.add_argument("--root", default=None, help="Platform root (defaults to this checkout).")
    args = parser.parse_args(argv)
    summary = run_release_check(
        args.root,
        skip_tests=args.skip_tests,
        python=sys.executable,
        runner=runner,
    )
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(format_human(summary))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
