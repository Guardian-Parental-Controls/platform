"""Guardian Workspaces package gate core.

Stdlib-only pull-through package gate for PyPI and npm with quarantine,
hash verification, pluggable scanning/feed adapters, policy decisions,
content-addressed caching, SQLite inventory/SBOM records and append-only events.
"""

from .config import GateConfig
from .errors import (
    ArchiveLimitError,
    CacheCapacityError,
    ConfigError,
    FeedUnavailable,
    GateError,
    ScannerUnavailable,
    TokenError,
    UpstreamError,
)
from .gate import Gate
from .models import (
    ArtifactInfo,
    ArtifactRequest,
    ArtifactResult,
    Decision,
    FeedSnapshot,
    MaliciousFinding,
    Remediation,
    ScanReport,
    VulnerabilityFinding,
)
from .scanner import (
    EmptyFeedProvider,
    FailClosedScanner,
    FeedBasedScanner,
    FeedProvider,
    JsonFeedProvider,
    Scanner,
    StaticFeedProvider,
)
from .server import PackageGateService
from .signing import SignedToken

__all__ = [
    "ArchiveLimitError",
    "ArtifactInfo",
    "ArtifactRequest",
    "ArtifactResult",
    "CacheCapacityError",
    "ConfigError",
    "Decision",
    "EmptyFeedProvider",
    "FailClosedScanner",
    "FeedBasedScanner",
    "FeedProvider",
    "FeedSnapshot",
    "FeedUnavailable",
    "Gate",
    "GateConfig",
    "GateError",
    "JsonFeedProvider",
    "MaliciousFinding",
    "PackageGateService",
    "Remediation",
    "ScanReport",
    "Scanner",
    "ScannerUnavailable",
    "SignedToken",
    "StaticFeedProvider",
    "TokenError",
    "UpstreamError",
    "VulnerabilityFinding",
]
