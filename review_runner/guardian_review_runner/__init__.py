"""Guardian Review Runner - dynamic/contextual analysis prototype."""

from .bridge import (
    ReviewBridgeError,
    SupervisorReviewClient,
    build_analysis_payload,
    build_failed_analysis_payload,
    read_token_file,
    resolve_workspace_token,
    sanitize_error_message,
)
from .contextual import (
    ContextBundle,
    ContextProvider,
    ContextualExplainer,
    TemplateContextProvider,
    TeachingExerciseMatcher,
)
from .runner import ANALYZER_VERSION, ValidationError, run_analysis
from .runtime import PodmanRuntime, RuntimeJob, RuntimeResult, RuntimeValidationError
from .service import ReviewRunnerService
from .worker import ReviewAnalysisWorker

__all__ = [
    "ANALYZER_VERSION",
    "ReviewAnalysisWorker",
    "ReviewBridgeError",
    "SupervisorReviewClient",
    "ContextBundle",
    "ContextProvider",
    "ContextualExplainer",
    "PodmanRuntime",
    "ReviewRunnerService",
    "RuntimeJob",
    "RuntimeResult",
    "RuntimeValidationError",
    "TeachingExerciseMatcher",
    "TemplateContextProvider",
    "ValidationError",
    "build_analysis_payload",
    "build_failed_analysis_payload",
    "read_token_file",
    "resolve_workspace_token",
    "sanitize_error_message",
    "run_analysis",
]
