"""Service facade for the Guardian review runner."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from .contextual import ContextualExplainer
from .runner import (
    ANALYZER_NAME,
    ANALYZER_VERSION,
    DEFAULT_STDERR_LIMIT,
    DEFAULT_STDOUT_LIMIT,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    ValidationError,
    run_analysis,
)
from .runtime import DEFAULT_IMAGE, RUNTIME_KIND, DisposableRuntime, PodmanRuntime
from .snapshot import SnapshotLimits


class ReviewRunnerService:
    """Local service API around :func:`run_analysis`."""

    service_name = ANALYZER_NAME

    def __init__(
        self,
        *,
        runtime: DisposableRuntime | None = None,
        podman: str = "podman",
        image: str = DEFAULT_IMAGE,
        temp_base: str | None = None,
        allowed_source_root: str | Path | None = None,
        limits: SnapshotLimits | None = None,
        default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
        stdout_limit: int = DEFAULT_STDOUT_LIMIT,
        stderr_limit: int = DEFAULT_STDERR_LIMIT,
        explainer: ContextualExplainer | None = None,
    ) -> None:
        self.runtime: DisposableRuntime = runtime or PodmanRuntime(
            podman=podman, image=image, temp_base=temp_base
        )
        self.allowed_source_root = (
            Path(allowed_source_root) if allowed_source_root is not None else None
        )
        self.limits = limits or SnapshotLimits()
        self.limits.validate()
        if isinstance(default_timeout, bool) or not isinstance(default_timeout, (int, float)):
            raise ValidationError("default_timeout must be a number")
        if not MIN_TIMEOUT_SECONDS <= float(default_timeout) <= MAX_TIMEOUT_SECONDS:
            raise ValidationError("default_timeout is outside configured bounds")
        for name, value in (("stdout_limit", stdout_limit), ("stderr_limit", stderr_limit)):
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 1_048_576:
                raise ValidationError(f"{name} must be between 1 and 1048576")
        self.default_timeout = float(default_timeout)
        self.stdout_limit = stdout_limit
        self.stderr_limit = stderr_limit
        self.explainer = explainer or ContextualExplainer()

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": self.service_name,
            "analyzer_version": ANALYZER_VERSION,
            "runtime_kind": getattr(self.runtime, "runtime_kind", RUNTIME_KIND),
        }

    def analyze(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return run_analysis(
            payload,
            runtime=self.runtime,
            allowed_source_root=self.allowed_source_root,
            limits=self.limits,
            default_timeout=self.default_timeout,
            stdout_limit=self.stdout_limit,
            stderr_limit=self.stderr_limit,
            explainer=self.explainer,
        )
