"""Guardian Review Runner - dynamic/contextual analysis prototype."""

from .analyzers import AGE_PROFILES, AgeProfileError, normalize_age_profile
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
from .guest_agent import (
    CloudInitGuestRunner,
    GuestAgentError,
    build_nocloud_seed_iso,
    build_nocloud_user_data,
)
from .sinkhole import SINKHOLE_ISOLATION_NOTE, SyntheticSinkhole
from .vm_backend import (
    VM_SINKHOLE_NETWORK_MODE,
    VMReviewBackend,
    VMReviewRuntime,
    VMReviewUnavailable,
    VMReviewValidationError,
)
from .worker import ReviewAnalysisWorker

__all__ = [
    "AGE_PROFILES",
    "ANALYZER_VERSION",
    "AgeProfileError",
    "ReviewAnalysisWorker",
    "ReviewBridgeError",
    "SINKHOLE_ISOLATION_NOTE",
    "SupervisorReviewClient",
    "SyntheticSinkhole",
    "CloudInitGuestRunner",
    "GuestAgentError",
    "VMReviewBackend",
    "VMReviewRuntime",
    "VMReviewUnavailable",
    "VMReviewValidationError",
    "VM_SINKHOLE_NETWORK_MODE",
    "build_nocloud_seed_iso",
    "build_nocloud_user_data",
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
    "normalize_age_profile",
    "read_token_file",
    "resolve_workspace_token",
    "sanitize_error_message",
    "run_analysis",
]
