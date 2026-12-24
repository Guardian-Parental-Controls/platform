"""Guardian Workspaces package gate core.

Pull-through package gate for PyPI, npm and optional Debian-style apt with
quarantine, hash verification, pluggable real scanner adapters and TUF-signed
advisory feeds, policy decisions, provenance metadata, content-addressed
caching, SQLite inventory/SBOM records and append-only events.

Runtime dependencies: Python standard library plus ``cryptography`` (Ed25519
verification for TUF metadata).
"""

from .config import GateConfig
from .errors import (
    AptDenied,
    ArchiveLimitError,
    CacheCapacityError,
    ConfigError,
    FeedUnavailable,
    GateError,
    ScannerUnavailable,
    TokenError,
    UpstreamError,
)
from .gate import GATE_VERSION, Gate, build_provenance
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
from .scanners import (
    ChainedScanner,
    ClamAVScanner,
    CompositeScanner,
    ExternalYaraScanner,
    YaraScanner,
)
from .server import PackageGateService
from .signing import SignedToken
from .tuf import (
    HttpTufFetcher,
    LocalTufFetcher,
    TufError,
    TufFeedProvider,
    TufNotFound,
    TufRepository,
    TufSigningKey,
    TufVerificationError,
    create_tuf_repository,
    generate_ed25519_key,
    load_tuf_repository,
    sign_metadata,
    write_tuf_repository,
)

__all__ = [
    "AptDenied",
    "ArchiveLimitError",
    "ArtifactInfo",
    "ArtifactRequest",
    "ArtifactResult",
    "CacheCapacityError",
    "ChainedScanner",
    "ClamAVScanner",
    "CompositeScanner",
    "ConfigError",
    "Decision",
    "EmptyFeedProvider",
    "ExternalYaraScanner",
    "FailClosedScanner",
    "FeedBasedScanner",
    "FeedProvider",
    "FeedSnapshot",
    "FeedUnavailable",
    "GATE_VERSION",
    "Gate",
    "GateConfig",
    "GateError",
    "HttpTufFetcher",
    "JsonFeedProvider",
    "LocalTufFetcher",
    "MaliciousFinding",
    "PackageGateService",
    "Remediation",
    "ScanReport",
    "Scanner",
    "ScannerUnavailable",
    "SignedToken",
    "StaticFeedProvider",
    "TokenError",
    "TufError",
    "TufFeedProvider",
    "TufNotFound",
    "TufRepository",
    "TufSigningKey",
    "TufVerificationError",
    "UpstreamError",
    "VulnerabilityFinding",
    "YaraScanner",
    "build_provenance",
    "create_tuf_repository",
    "generate_ed25519_key",
    "load_tuf_repository",
    "sign_metadata",
    "write_tuf_repository",
]
