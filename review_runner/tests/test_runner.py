from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from guardian_review_runner.runner import ANALYZER_VERSION, ValidationError, run_analysis
from guardian_review_runner.runtime import RuntimeResult
from guardian_review_runner.snapshot import SnapshotLimits


def _result(**overrides) -> RuntimeResult:
    values = {
        "exit_code": 0,
        "timed_out": False,
        "stdout": "",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "duration_ms": 15,
        "container_name": "fake-container",
        "runtime_kind": "fake-disposable-runtime",
        "timed_out_phase": None,
    }
    values.update(overrides)
    return RuntimeResult(**values)


def _payload(**overrides):
    base = {
        "files": [
            {"path": "main.py", "content": "print('hello')\n"},
            {"path": "data.txt", "content": "keep"},
        ],
        "command": ["python3", "main.py"],
        "timeout": 10,
    }
    base.update(overrides)
    return base


def test_run_analysis_captures_diff_and_observations(tmp_path: Path, fake_runtime_factory):
    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        (prepared.workspace / "main.py").write_text("print('changed')\n")
        (prepared.workspace / "new.txt").write_text("new file")
        (prepared.workspace / "data.txt").unlink()
        (prepared.output / "report.txt").write_text("report")
        return _result(stdout="hello\n", stderr="", exit_code=0)

    runtime = fake_runtime_factory(behavior)
    result = run_analysis(_payload(), runtime=runtime)

    assert result["analyzer_version"] == ANALYZER_VERSION
    assert result["analyzer"]["name"] == "guardian-review-runner"
    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert result["timed_out"] is False
    assert result["stdout"] == "hello\n"
    assert result["command"] == ["python3", "main.py"]
    assert result["timeout_seconds"] == 10.0
    assert result["metadata"]["host_execution"] is False
    assert result["metadata"]["network"] == "disabled_by_construction"
    assert result["metadata"]["isolation"] == "os_level_rootless_container_prototype_not_vm"
    assert runtime.jobs[0].command == ("python3", "main.py")
    assert runtime.run_calls == 1
    assert runtime.cleaned_roots == runtime.prepared_roots
    for root in runtime.prepared_roots:
        assert not root.exists()

    source_manifest = result["source_manifest"]
    assert {entry["path"] for entry in source_manifest["files"]} == {"main.py", "data.txt"}
    assert result["filesystem_diff"]["errors"] == []
    workspace_diff = result["filesystem_diff"]["workspace"]
    assert [entry["path"] for entry in workspace_diff["created"]] == ["new.txt"]
    assert workspace_diff["created"][0]["size"] == 8
    assert workspace_diff["created"][0]["sha256"] == hashlib.sha256(b"new file").hexdigest()
    assert [entry["path"] for entry in workspace_diff["modified"]] == ["main.py"]
    assert workspace_diff["modified"][0]["sha256"] == hashlib.sha256(
        b"print('changed')\n"
    ).hexdigest()
    assert workspace_diff["modified"][0]["previous_sha256"] == hashlib.sha256(
        b"print('hello')\n"
    ).hexdigest()
    assert [entry["path"] for entry in workspace_diff["deleted"]] == ["data.txt"]
    assert workspace_diff["deleted"][0]["sha256"] == hashlib.sha256(b"keep").hexdigest()
    output_diff = result["filesystem_diff"]["output"]
    assert [entry["path"] for entry in output_diff["created"]] == ["report.txt"]
    assert output_diff["created"][0]["size"] == 6

    observation_kinds = [obs["kind"] for obs in result["observations"]]
    assert observation_kinds[0] == "network_policy"
    assert "file_created" in observation_kinds
    assert "file_modified" in observation_kinds
    assert "file_deleted" in observation_kinds
    assert all(
        obs["id"] == f"obs-{index + 1:04d}"
        for index, obs in enumerate(result["observations"])
    )

    assert result["contextual_provider"] == "template"
    assert result["contextual_notes"]
    for note in result["contextual_notes"]:
        assert note["advisory_only"] is True
        assert note["citations"]
    note_by_kind = {note["category"]: note for note in result["contextual_notes"]}
    assert "network_policy" in note_by_kind
    assert note_by_kind["network_policy"]["citations"][0]["observation_id"] == "obs-0001"
    assert "file_created" in note_by_kind
    assert "not a verdict" in result["disclaimer"]
    # Result must be JSON serializable.
    json.dumps(result)


def test_network_indicators_are_reported_without_claiming_connection(fake_runtime_factory):
    stderr = (
        "starting\n"
        "traceback line\n"
        "requests.get('https://example.com/api')\n"
        "OSError: Network is unreachable\n"
    )

    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        return _result(exit_code=1, stderr=stderr)

    runtime = fake_runtime_factory(behavior)
    result = run_analysis(_payload(), runtime=runtime)

    indicators = [o for o in result["observations"] if o["kind"] == "network_indicator"]
    assert len(indicators) == 2
    assert indicators[0]["evidence"][0]["source"] == "stderr"
    assert indicators[0]["evidence"][0]["line"] == 3
    assert "https://example.com/api" in indicators[0]["evidence"][0]["excerpt"]
    assert indicators[1]["evidence"][0]["line"] == 4
    assert all("does not show that a connection occurred" in o["message"] for o in indicators)

    network_policy = [o for o in result["observations"] if o["kind"] == "network_policy"]
    assert len(network_policy) == 1
    assert "--network=none" in network_policy[0]["message"]

    nonzero = [o for o in result["observations"] if o["kind"] == "nonzero_exit"]
    assert len(nonzero) == 1
    assert nonzero[0]["evidence"][0]["line"] == 4

    network_notes = [
        n for n in result["contextual_notes"] if n["category"] == "network_indicator"
    ]
    assert len(network_notes) == 2
    for note in network_notes:
        assert "does not show external communication occurred" in note["text"]
        assert "example.com" not in note["text"]
        assert note["citations"][0]["source"] == "observation"
        assert note["citations"][0]["line"] in (3, 4)


def test_timeout_and_truncation_observations(fake_runtime_factory):
    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        return _result(
            exit_code=None,
            timed_out=True,
            timed_out_phase="container_run",
            stdout="x" * 10,
            stderr="",
            stdout_truncated=True,
            stderr_truncated=False,
        )

    runtime = fake_runtime_factory(behavior)
    result = run_analysis(_payload(timeout=5), runtime=runtime)
    assert result["status"] == "timed_out"
    assert result["timed_out"] is True
    assert result["timed_out_phase"] == "container_run"
    assert result["stdout_truncated"] is True
    kinds = {obs["kind"] for obs in result["observations"]}
    assert "timeout" in kinds
    assert "output_truncated" in kinds
    assert any(n["category"] == "timeout" for n in result["contextual_notes"])
    assert any(n["category"] == "output_truncated" for n in result["contextual_notes"])


def test_diff_error_when_workspace_has_symlink(fake_runtime_factory):
    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        (prepared.workspace / "link").symlink_to("/etc/passwd")
        return _result()

    runtime = fake_runtime_factory(behavior)
    result = run_analysis(_payload(), runtime=runtime)
    assert result["filesystem_diff"]["errors"]
    assert any("symlink" in error for error in result["filesystem_diff"]["errors"])
    assert result["filesystem_diff"]["workspace"] == {
        "created": [],
        "modified": [],
        "deleted": [],
    }
    assert any(obs["kind"] == "diff_error" for obs in result["observations"])
    assert any(n["category"] == "diff_error" for n in result["contextual_notes"])


@pytest.mark.parametrize(
    "command,expected",
    [
        (["python3", "main.py"], ("python3", "main.py")),
        (["python3", "pkg/app.py", "arg1", "x/y"], ("python3", "pkg/app.py", "arg1", "x/y")),
    ],
)
def test_command_allowlist_accepts_expected_commands(
    command, expected, fake_runtime_factory
):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    result = run_analysis(_payload(command=command), runtime=runtime)
    assert tuple(result["command"]) == expected


@pytest.mark.parametrize(
    "command",
    [
        "python3 main.py",
        ["bash", "main.py"],
        ["sh", "-c", "id"],
        ["python3", "-c", "print(1)"],
        ["python3", "../escape.py"],
        ["python3", "/abs/main.py"],
        ["python3", "main.txt"],
        ["python3", "main.py", "-x"],
        ["python3", "main.py", "../../secret"],
        ["python3", "main.py", "bad;arg"],
        ["python3"],
        [],
        ["python3", "main.py", "a", "b", "c", "d", "e", "f", "g", "h"],
    ],
)
def test_command_allowlist_rejects_others(command, fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    with pytest.raises(ValidationError):
        run_analysis(_payload(command=command), runtime=runtime)
    assert runtime.jobs == []


def test_payload_validation_rejects_bad_requests(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    bad_payloads = [
        "not-an-object",
        _payload(unknown="x"),
        {"files": [{"path": "main.py", "content": "x"}], "source_dir": "somewhere"},
        {"command": ["python3", "main.py"]},
        _payload(files=[]),
        _payload(files="nope"),
        _payload(files=[{"path": "main.py"}]),
        _payload(files=[{"path": "main.py", "content": "x", "mode": "0777"}]),
        _payload(
            files=[
                {"path": "main.py", "content": "x"},
                {"path": "main.py", "content": "y"},
            ]
        ),
        _payload(files=[{"path": "../main.py", "content": "x"}]),
        _payload(timeout=1),
        _payload(timeout=121),
        _payload(timeout=True),
        _payload(timeout="10"),
        _payload(timeout=float("nan")),
        _payload(timeout=float("inf")),
        _payload(limits={"max_files": 0}),
        _payload(limits={"max_files": 999}),
        _payload(limits={"unknown": 1}),
        _payload(limits="nope"),
        _payload(static_findings="nope"),
        _payload(static_findings=["not-a-dict"]),
        _payload(static_findings=[{}] * 201),
        _payload(source_dir=str(Path("/tmp"))),
    ]
    for payload in bad_payloads:
        with pytest.raises(ValidationError):
            run_analysis(payload, runtime=runtime)
    assert runtime.jobs == []


def test_request_limits_are_applied_and_cannot_exceed_server_limits(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    with pytest.raises(ValidationError, match="per-file"):
        run_analysis(_payload(limits={"max_file_bytes": 5}), runtime=runtime)
    server_limits = SnapshotLimits(max_files=2, max_file_bytes=50, max_total_bytes=100)
    with pytest.raises(ValidationError, match="must not exceed server maximum"):
        run_analysis(
            _payload(limits={"max_files": 3}), runtime=runtime, limits=server_limits
        )
    result = run_analysis(
        _payload(
            files=[{"path": "main.py", "content": "print(1)\n"}],
            limits={"max_files": 1, "max_file_bytes": 50, "max_total_bytes": 50},
        ),
        runtime=runtime,
        limits=server_limits,
    )
    assert result["exit_code"] == 0


def test_source_dir_mode_copies_without_modifying_source(
    tmp_path: Path, fake_runtime_factory
):
    allowed_root = tmp_path / "root"
    project = allowed_root / "project"
    project.mkdir(parents=True)
    (project / "main.py").write_text("print('source')\n")
    original_mtime = (project / "main.py").stat().st_mtime_ns

    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        assert (prepared.workspace / "main.py").read_text() == "print('source')\n"
        (prepared.workspace / "scratch.txt").write_text("generated")
        return _result()

    runtime = fake_runtime_factory(behavior)
    result = run_analysis(
        {"source_dir": "project", "command": ["python3", "main.py"], "timeout": 10},
        runtime=runtime,
        allowed_source_root=allowed_root,
    )
    assert result["exit_code"] == 0
    assert {e["path"] for e in result["source_manifest"]["files"]} == {"main.py"}
    assert (project / "main.py").read_text() == "print('source')\n"
    assert (project / "main.py").stat().st_mtime_ns == original_mtime
    assert not (project / "scratch.txt").exists()


def test_source_dir_mode_rejects_escape_symlinks_and_missing_root(
    tmp_path: Path, fake_runtime_factory
):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    allowed = tmp_path / "allowed"
    project = allowed / "project"
    project.mkdir(parents=True)
    (project / "main.py").write_text("print(1)\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "main.py").write_text("print(2)\n")

    payload = {"source_dir": "project", "command": ["python3", "main.py"], "timeout": 10}
    with pytest.raises(ValidationError, match="no allowed source root"):
        run_analysis(payload, runtime=runtime)
    with pytest.raises(ValidationError, match="allowed source root"):
        run_analysis(
            {**payload, "source_dir": str(outside)},
            runtime=runtime,
            allowed_source_root=allowed,
        )
    with pytest.raises(ValidationError, match="allowed source root"):
        run_analysis(
            {**payload, "source_dir": "../outside"},
            runtime=runtime,
            allowed_source_root=allowed,
        )
    with pytest.raises(ValidationError):
        run_analysis(
            {**payload, "source_dir": "missing"},
            runtime=runtime,
            allowed_source_root=allowed,
        )

    link_dir = allowed / "link-project"
    link_dir.symlink_to(project, target_is_directory=True)
    with pytest.raises(ValidationError, match="symlink"):
        run_analysis(
            {**payload, "source_dir": "link-project"},
            runtime=runtime,
            allowed_source_root=allowed,
        )

    (project / "link.txt").symlink_to("/etc/passwd")
    with pytest.raises(ValidationError, match="snapshot rejected"):
        run_analysis(payload, runtime=runtime, allowed_source_root=allowed)
    assert runtime.jobs == []


def test_source_dir_mode_respects_request_limits(tmp_path: Path, fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    allowed = tmp_path / "allowed"
    project = allowed / "project"
    project.mkdir(parents=True)
    (project / "main.py").write_text("print('too long')\n")
    with pytest.raises(ValidationError, match="snapshot rejected"):
        run_analysis(
            {
                "source_dir": "project",
                "command": ["python3", "main.py"],
                "timeout": 10,
                "limits": {"max_file_bytes": 5},
            },
            runtime=runtime,
            allowed_source_root=allowed,
        )
    assert runtime.jobs == []


def test_static_findings_flow_into_contextual_notes(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    findings = [
        {
            "id": "f1",
            "title": "Uses requests library",
            "severity": "medium",
            "path": "main.py",
            "line": 1,
            "snippet": "import requests",
        }
    ]
    result = run_analysis(_payload(static_findings=findings), runtime=runtime)
    static_notes = [
        n for n in result["contextual_notes"] if n["kind"] == "static_finding_context"
    ]
    assert len(static_notes) == 1
    note = static_notes[0]
    assert note["related_finding_id"] == "f1"
    assert note["citations"][0]["source"] == "static_finding"
    assert note["citations"][0]["finding_id"] == "f1"
    assert note["citations"][0]["path"] == "main.py"
    assert note["citations"][0]["line"] == 1
    assert "requests" not in note["text"]


def test_teaching_matches_flow_into_result(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    files = [
        {
            "path": "main.py",
            "content": "import http.server\nADDR = '127.0.0.1'\n",
        }
    ]
    result = run_analysis(_payload(files=files), runtime=runtime)
    pattern_ids = {m["pattern_id"] for m in result["teaching_matches"]}
    assert "loopback_address" in pattern_ids
    assert "local_server_pattern" in pattern_ids
    teaching_notes = [n for n in result["contextual_notes"] if n["kind"] == "teaching_hint"]
    assert teaching_notes
    assert all(n["citations"][0]["source"] == "source_file" for n in teaching_notes)
