"""Guardian Review Runner - dynamic/contextual analysis prototype."""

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

__all__ = [
    "ANALYZER_VERSION",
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
    "run_analysis",
]
