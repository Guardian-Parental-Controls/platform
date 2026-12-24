from __future__ import annotations

import json
from pathlib import Path

import pytest

from guardian_review_runner.contextual import ContextualNoteError
from guardian_review_runner.runner import ANALYZER_VERSION, ValidationError
from guardian_review_runner.runtime import RuntimeResult
from guardian_review_runner.service import ReviewRunnerService
from guardian_review_runner.snapshot import SnapshotError, SnapshotLimits


def _result() -> RuntimeResult:
    return RuntimeResult(
        exit_code=0,
        timed_out=False,
        stdout="ok\n",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
        duration_ms=5,
        container_name="fake-container",
        runtime_kind="fake-disposable-runtime",
    )


def test_service_analyze_delegates_and_health_reports_metadata(fake_runtime_factory):
    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        (prepared.output / "out.txt").write_text("artifact")
        return _result()

    runtime = fake_runtime_factory(behavior)
    service = ReviewRunnerService(runtime=runtime, allowed_source_root=None)
    health = service.health()
    assert health == {
        "status": "ok",
        "service": "guardian-review-runner",
        "analyzer_version": ANALYZER_VERSION,
        "runtime_kind": "fake-disposable-runtime",
    }
    payload = {
        "files": [{"path": "main.py", "content": "print('ok')\n"}],
        "command": ["python3", "main.py"],
        "timeout": 10,
    }
    result = service.analyze(payload)
    json.dumps(result)
    assert result["exit_code"] == 0
    assert result["stdout"] == "ok\n"
    assert [entry["path"] for entry in result["filesystem_diff"]["output"]["created"]] == [
        "out.txt"
    ]
    assert runtime.run_calls == 1


def test_service_rejects_invalid_payload_before_runtime_runs(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(runtime=runtime)
    with pytest.raises(ValidationError):
        service.analyze({"files": []})
    with pytest.raises(ValidationError, match="no allowed source root"):
        service.analyze(
            {"source_dir": "project", "command": ["python3", "main.py"], "timeout": 10}
        )
    assert runtime.jobs == []
    assert runtime.run_calls == 0


def test_service_source_dir_allowed_root(tmp_path: Path, fake_runtime_factory):
    root = tmp_path / "root"
    project = root / "project"
    project.mkdir(parents=True)
    (project / "main.py").write_text("print('hey')\n")
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(runtime=runtime, allowed_source_root=root)
    result = service.analyze(
        {"source_dir": "project", "command": ["python3", "main.py"], "timeout": 10}
    )
    assert result["exit_code"] == 0
    assert [e["path"] for e in result["source_manifest"]["files"]] == ["main.py"]


def test_service_configuration_validation(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    with pytest.raises(ValidationError):
        ReviewRunnerService(runtime=runtime, default_timeout=1)
    with pytest.raises(ValidationError):
        ReviewRunnerService(runtime=runtime, default_timeout=121)
    with pytest.raises(ValidationError):
        ReviewRunnerService(runtime=runtime, stdout_limit=0)
    with pytest.raises(ValidationError):
        ReviewRunnerService(runtime=runtime, stderr_limit=1_048_577)
    with pytest.raises(SnapshotError):
        ReviewRunnerService(runtime=runtime, limits=SnapshotLimits(max_files=0))


def test_service_default_runtime_is_podman_prototype():
    service = ReviewRunnerService()
    health = service.health()
    assert health["runtime_kind"] == "podman-rootless-disposable-prototype"


def test_service_custom_explainer_errors_propagate(fake_runtime_factory):
    class BadProvider:
        name = "bad"

        def provide(self, bundle):
            return [{"text": "This should be blocked.", "citations": []}]

    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(
        runtime=runtime,
        explainer=__import__(
            "guardian_review_runner.contextual", fromlist=["ContextualExplainer"]
        ).ContextualExplainer(provider=BadProvider()),
    )
    with pytest.raises(ContextualNoteError):
        service.analyze(
            {
                "files": [{"path": "main.py", "content": "print(1)\n"}],
                "command": ["python3", "main.py"],
                "timeout": 10,
            }
        )
