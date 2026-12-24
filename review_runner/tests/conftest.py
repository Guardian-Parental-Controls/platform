from __future__ import annotations

import shutil
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

import pytest

from guardian_review_runner.runtime import PreparedWorkspace, RuntimeResult
from guardian_review_runner.snapshot import copy_regular_tree


class FakeRuntime:
    """In-memory runtime used to exercise the runner without containers."""

    runtime_kind = "fake-disposable-runtime"

    def __init__(self, behavior: Callable[..., RuntimeResult]) -> None:
        self.behavior = behavior
        self.jobs: list[Any] = []
        self.prepared_roots: list[Path] = []
        self.cleaned_roots: list[Path] = []
        self.last_prepared: PreparedWorkspace | None = None
        self.run_calls = 0

    @contextmanager
    def prepare(self, job: Any, project_dir: Path):
        self.jobs.append(job)
        root = Path(tempfile.mkdtemp(prefix="fake-review-runtime-"))
        workspace = root / "workspace"
        output = root / "output"
        output.mkdir(parents=True)
        try:
            manifest = copy_regular_tree(project_dir, workspace)
            prepared = PreparedWorkspace(
                root=root,
                workspace=workspace,
                output=output,
                source_manifest=manifest,
            )
            self.prepared_roots.append(root)
            self.last_prepared = prepared
            yield prepared
        finally:
            self.cleaned_roots.append(root)
            shutil.rmtree(root, ignore_errors=True)

    def run(
        self,
        job: Any,
        prepared: PreparedWorkspace,
        *,
        stdout_limit: int,
        stderr_limit: int,
    ) -> RuntimeResult:
        self.run_calls += 1
        return self.behavior(
            job, prepared, stdout_limit=stdout_limit, stderr_limit=stderr_limit
        )


def make_result(
    *,
    exit_code: int | None = 0,
    timed_out: bool = False,
    stdout: str = "",
    stderr: str = "",
    stdout_truncated: bool = False,
    stderr_truncated: bool = False,
    duration_ms: int = 12,
    container_name: str = "fake-container",
    timed_out_phase: str | None = None,
    runtime_kind: str = "fake-disposable-runtime",
) -> RuntimeResult:
    return RuntimeResult(
        exit_code=exit_code,
        timed_out=timed_out,
        stdout=stdout,
        stderr=stderr,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
        duration_ms=duration_ms,
        container_name=container_name,
        runtime_kind=runtime_kind,
        timed_out_phase=timed_out_phase,
    )


@pytest.fixture
def fake_runtime_factory():
    def factory(behavior: Callable[..., RuntimeResult]) -> FakeRuntime:
        return FakeRuntime(behavior)

    return factory


@pytest.fixture
def write_fake_podman(tmp_path: Path):
    counter = {"n": 0}

    def writer(body: str, name: str | None = None) -> Path:
        counter["n"] += 1
        script_path = tmp_path / (name or f"fake-podman-{counter['n']}.py")
        script_path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
        script_path.chmod(0o755)
        return script_path

    return writer
