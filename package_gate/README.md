# Guardian Workspaces package gate core

Standalone package gate implementation for Guardian Workspaces (pull-through
mirror/security boundary). It is intended to be reviewed/imported by the parent
platform; it does not modify `platform/server/`.

The gate sits outside the workspace, fetches public package artifacts into
quarantine, verifies integrity, invokes pluggable scanner/feed adapters,
applies the same decision rules as `server/src/workspaces/packages.py`, serves
accepted artifacts from a content-addressed cache and records workspace
inventory/SBOM decisions, deterministic provenance metadata and an append-only
event chain in SQLite. It never installs or executes a package and has no
shell/code-execution endpoint.

Runtime dependencies are the Python standard library plus `cryptography`
(Ed25519 verification for TUF metadata). No `python-tuf` dependency is used.

## Implemented here

### Protocols and HTTP service

`guardian_package_gate` runs a stdlib `ThreadingHTTPServer` (bound to
`127.0.0.1` by default):

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Local health, gate version, apt flag, cache stats, applied policy/feed versions |
| `GET`/`HEAD` | `/pypi/simple/` | Translated PEP 503 root index |
| `GET`/`HEAD` | `/pypi/simple/<project>/` | Translated PEP 503 project page |
| `GET`/`HEAD` | `/pypi/files/<filename>?token=...` | Verified, scanned PyPI artifact |
| `GET`/`HEAD` | `/npm/<package>` (including `@scope%2Fpkg`) | Translated npm packument metadata |
| `GET`/`HEAD` | `/npm/<package>/-/<filename>?token=...` | Verified, scanned npm tarball |
| `GET`/`HEAD` | `/apt/dists/<suite>/InRelease` or `Release` | Verified/allowlisted apt release metadata pass-through |
| `GET`/`HEAD` | `/apt/dists/<suite>/<component>/binary-<arch>/Packages[.gz]` | Apt package index (verified against Release when listed) |
| `GET`/`HEAD` | `/apt/pool/<component>/.../<file>.deb` | Apt package validated against configured metadata and scanned |
| `GET` | `/admin/v1/cache` | Read-only cache metadata/stats |
| `GET` | `/admin/v1/decisions?workspace=...` | Read-only decisions including provenance |
| `GET` | `/admin/v1/inventory?workspace=...` | Read-only workspace SBOM/inventory including provenance |
| `GET` | `/admin/v1/events?workspace=...` | Read-only append-only event records including provenance |
| `POST` | `/admin/v1/rescan` | Trigger advisory/malicious feed rescan |

PyPI translation:
- validates and PEP 503-normalizes project names;
- fetches only configured upstream simple URLs and file URLs in the origin
  allowlist;
- rewrites anchors to gate file URLs carrying HMAC-signed tokens (the token
  binds upstream URL, filename, expected hashes and source-verified flag);
- preserves `data-requires-python`, `data-yanked` and related PEP 503 attributes;
- propagates `#sha256=...` fragments so pip also verifies them;
- supports the PEP 503 root index and project pages (HTML only; no PEP 691 JSON
  index is served).

npm translation:
- validates package names (unscoped and `@scope/name`);
- fetches configured registry metadata;
- rewrites `versions[*].dist.tarball` to signed gate tarball URLs while leaving
  `dist.integrity`/`dist.shasum` intact for clients;
- validates package/version/filename values and bounds metadata size.

### Quarantine, verification and scanning

- Every upstream artifact fetch streams into a private temp file under
  `<data_dir>/quarantine` with a timeout and hard byte limit
  (`max_artifact_bytes`). Nothing is ever written to a package-manager path or
  extracted to the filesystem.
- Upstream URL safety: configured origin allowlist only, no userinfo, HTTPS
  required for public upstreams, redirects revalidated and capped, resolved
  addresses must be globally routable unless `allow_private_upstreams=True`
  is set explicitly for local tests/fixtures. Client requests cannot supply a
  URL; PyPI/npm rewritten links use HMAC-signed tokens and are revalidated
  against the allowlist.
- Expected hashes are verified when present:
  - PyPI link `#sha256=...` fragments;
  - npm SRI `dist.integrity` (sha512/sha256/etc.) and `dist.shasum` (sha1);
  - apt `Packages` `SHA256`/`SHA512` plus exact `Size` (`expected_size`).
  Every expected hash must match. Missing expected hashes cause new artifacts
  to be held (`signature_not_verified`) rather than treated as verified.
- The gate always computes the SHA-256 content digest. Hash and size mismatches
  are rejected, recorded as held decisions/events with provenance, and never
  cached.
- Archive structure is inspected with entry-count and uncompressed-size limits
  (`archive_safety.py`: zip/whl, tar.gz/tgz/tar and minimal `.deb` ar/tar
  metadata only). Suspicious member names (`..`, absolute paths, links/device
  nodes) are reported in decision findings; nothing is extracted. Archives
  exceeding limits are held before scanning. `.deb` inspection validates the
  `ar` container and inspects `*.tar[.gz|.bz2|.xz]` members when present; it is
  a safety/metadata check, not a full Debian control parser (e.g. `zstd` data
  members are counted as opaque members).
- Before calling the scanner, the artifact is passed as an `ArtifactInfo`
  value object whose `path` is only the quarantine file. `Scanner.scan()` and
  `FeedProvider.snapshot()` are runtime-checkable Protocols. Exceptions from
  either adapter fail closed: new artifacts are held, previously checked cached
  artifacts remain usable.

### Real scanner adapters (`guardian_package_gate.scanners`)

The built-in fixture `FeedBasedScanner` stays a deterministic feed lookup
only (it does not inspect bytes). Real adapters are exported from the package:

- `ClamAVScanner(..., unix_socket=... | socket_path=... | host=..., port=...)`
  speaks the real clamd `zINSTREAM` protocol (Unix socket or TCP, bounded
  `timeout`, `max_chunk`, `max_response_bytes`). It streams bytes from the
  quarantined artifact path, never writes or executes them, and parses replies
  strictly: `stream: OK` -> completed clean report (worded "clean", never
  "safe"); `stream: <signature> FOUND` -> malicious finding with signature
  name; errors, malformed/oversized/truncated replies, timeouts and connection
  failures -> `ScannerUnavailable` (fail-closed).
- `YaraScanner` / `ExternalYaraScanner` runs a configured `yara` executable
  with `subprocess` argv-only (`shell=False`) and fixed flags
  `-w -f <trusted-rules-file> <artifact-path>`. Configuration validates that
  the executable exists/is executable and the rule file is a regular file (a
  symlinked rule file is rejected); timeout and output-size caps are enforced
  and the child is killed on timeout/overflow. Matches become malicious
  findings (`yara:<rule>`, bounded line snippet); no output is a clean
  completed report; spawn errors, nonzero exit, timeout, malformed output or
  output cap overflow -> `ScannerUnavailable`.
- `CompositeScanner` / `ChainedScanner` runs several scanners in configured
  order. Any malicious finding is reported; vulnerabilities accumulate
  (deduplicated); any `ScannerUnavailable`, exception or non-completed child
  report raises `ScannerUnavailable`; engine names are deterministic
  (`a+b+c` or an explicit `engine_name`).

Default behavior is unchanged: without an explicit scanner (or CLI scanner
flags), `Gate` uses `FailClosedScanner`, which holds every new artifact. The
CLI wires `--clamd-socket`/`--clamd-host`+`--clamd-port` and `--yara-rules` /
`--yara-executable` (combined with `CompositeScanner` when both are set).

### TUF-signed advisory feed (`guardian_package_gate.tuf`)

This is a real TUF metadata verifier for a local directory and/or allowlisted
HTTP repository, not a live Guardian feed:

- Metadata support: `root.json`, `timestamp.json`, `snapshot.json`,
  `targets.json`, Ed25519 keys with TUF-style keyids, signature thresholds per
  role, canonical JSON signing payload (sorted keys, compact UTF-8), expiry
  checks, version rollups (`timestamp.snapshot_meta.version == snapshot.version`,
  `snapshot.meta["targets.json"].version == targets.version`), optional
  length/hash checks on metadata and targets, safe target paths, target
  `length` + `hashes` verification (SHA-256 required; SHA-512/SHA-384 also
  checked when listed), and consistent-snapshot target layout.
- Root trust/rotation: `TufRepository(directory_or_url, trusted_root=...)`
  accepts the initial signed root metadata as a path, bytes or parsed envelope;
  if omitted, `root.json` from the repository is the bootstrap root (TOFU
  initial root file). Root rotation verifies that the new root is signed by
  both the current trusted root role and the new root role, increments version
  by exactly one, and honors numbered `N.root.json` files (and one-step
  unnumbered `root.json` rotation when using an explicit trusted root).
- Rollback protection: version rollups are always checked; pass `state_path`
  to persist monotonic root/timestamp/snapshot/targets versions across process
  restarts. Without `state_path`, rollback protection is in-memory per
  repository instance.
- HTTP fetching (`HttpTufFetcher` / URL passed to `TufRepository`) requires an
  allowlisted base origin, HTTPS unless `allow_private=True` (CLI
  `--tuf-allow-private-http`/`--allow-private-upstreams`), no redirects,
  finite timeout and bounded reads.
- Public API: `TufSigningKey.generate()`, `load_tuf_repository(...)`,
  `TufRepository.load()/refresh()/get_target(name)/metadata_versions()`,
  `TufFeedProvider(repository, target_name="advisories.json")` implementing
  `FeedProvider`, and signing/generation helpers (`sign_metadata`,
  `write_tuf_repository`/`create_tuf_repository`, `generate_ed25519_key`).
  `python -m guardian_package_gate.tuf_repo --directory DIR --target
  advisories.json=PATH [--consistent-snapshot]` generates a signed local
  repository fixture with fresh keys; production operators should provision
  their trusted root out-of-band and keep signing keys offline.

Feed target schema (same as the local fixture feed):
```json
{
  "advisory_version": "2026-01",
  "malicious_version": "2026-01",
  "malicious": [
    {"ecosystem": "apt", "name": "evil", "versions": ["1.0"],
     "id": "MAL-1", "summary": "known malicious package"}
  ],
  "advisories": [
    {"ecosystem": "pypi", "name": "demo", "versions": ["1.0.0"],
     "id": "CVE-2026-1", "severity": "high",
     "fixed_versions": ["1.0.1"], "summary": "known vulnerability"}
  ]
}
```
`TufFeedProvider.snapshot()` loads/verifies metadata and target bytes and
converts any TUF, hash, expiry, rollup, signature, target or parse error into
`FeedUnavailable` (fail-closed). Verified feed provenance (target hash,
metadata versions) is attached to `FeedSnapshot.feed_provenance` and flows into
decision/event provenance. This is a real verifier for an operator-signed TUF
repository; it does not imply a live Guardian-hosted feed exists.

### apt / Debian package pull-through

apt support is disabled by default (`apt_upstream_url=None`). Configure:

```python
GateConfig(
    data_dir=...,
    apt_upstream_url="https://deb.example.invalid/debian",  # base with dists/ and pool/
    apt_distributions=("bookworm",),          # suite allowlist (required when enabled)
    apt_architectures=("amd64",),             # binary-<arch> allowlist
    apt_components=("main",),                 # component allowlist
    # optional operator trust anchor for the exact upstream Release/InRelease bytes:
    apt_trusted_release_sha256={"bookworm/InRelease": "<64-hex>"},
    apt_require_trusted_release=False,
)
```

The upstream origin follows the same allowlist/private-upstream rules as PyPI
and npm. Clients can point apt at e.g.
`deb [trusted=yes] http://127.0.0.1:<port>/apt bookworm main`.

Flow:
- Metadata requests are allowlisted by suite/component/architecture and safe
  path validation (traversal/unknown paths rejected with 403/404).
  `Release`/`InRelease` pass-through is parsed (clearsigned `InRelease` armor is
  unwrapped to read the Release fields; the OpenPGP signature itself is not
  verified by this package) and its `SHA256`/`SHA512` checksum lists are
  parsed. If `apt_trusted_release_sha256` has a matching `suite` or
  `suite/<filename>` entry, the exact Release/InRelease sha256 must match
  (mismatch -> 502); with `apt_require_trusted_release=True` a missing anchor
  is refused (403).
- `Packages`/`Packages.gz` are fetched, decompressed with a bounded limit,
  verified against the Release checksum entry when present (mismatch/tamper ->
  502 and never served), and parsed into package stanzas. Malformed indexes
  are rejected. Metadata is not cached as an artifact.
- Pool `.deb` requests must be under a configured component and must exactly
  match a `Filename` in the parsed index. The package name/version, exact
  `Size`, `SHA256` (and `SHA512` when present) from `Packages` are handed to
  the normal artifact quarantine/scan/decision/cache pipeline as
  `ecosystem="apt"`. Unlisted files -> 404; checksum/size mismatch -> held 502
  with no cache object; malicious feed -> 403; vulnerable -> 200 with warning;
  collector/SBOM/events/reporting/rescan behave like PyPI/npm. `apt` already
  exists in the server's accepted ecosystems.
- `.deb` bytes are inspected by the minimal ar/tar archive safety check above.

Honest apt limitations:
- **OpenPGP verification of `Release`/`InRelease` is not implemented.** This
  package does not embed GPG and does not claim full apt repository signature
  verification. It verifies `Packages` against the Release checksum list and
  `.deb` files against `Packages`, but an operator trusting the repo should
  anchor the Release file with `apt_trusted_release_sha256` (or use the
  TUF-signed advisory feed for policy). Without a trusted Release anchor,
  `provenance.upstream.metadata.apt.release_trusted` is `false` and
  `release_signature_verified` is always `false`. Apt clients using
  `[trusted=yes]` also skip upstream OpenPGP verification; mirrored clients can
  pin/proxy-trust the gate.
- Only Debian-style `dists/...` + `pool/...` layout is supported; no RPM/dnf,
  no `by-hash`, Contents, translation or delta indexes.

### Decisions

Decisions mirror the plan and `server/src/workspaces/packages.py`:

- **Confirmed malicious**: `blocked` / `malicious_package`, HTTP 403, never
  written to the cache (and any prior cache entry for that digest is purged).
  There is no admin/parent override endpoint.
- **Known vulnerable version**: `allowed_with_warning`, HTTP 200. The exact
  requested artifact bytes are served; no version is substituted. Advisory IDs,
  severity, fixed versions, suggested versions and remediation message are in
  the decision, cache entry, event data and response headers
  (`X-Guardian-Package-Verdict`, `X-Guardian-Advisory-IDs`,
  `X-Guardian-Suggested-Versions`, `X-Guardian-Package-Warning`, `Warning`).
  `automatic_substitution` is always `false`.
- **Unscanned / direct URL / unsupported source**: marked `unscanned` with
  `X-Guardian-Package-Unscanned: true` when `allow_unscanned=True`; blocked as
  `unscanned_blocked` / `unverified_source_blocked` when the policy toggle is
  false. `Gate.evaluate_unscanned(...)` is the seam for a gateway/helper that
  reports direct URL/Git/downloaded archives; it records an unscanned decision
  and inventory entry without fetching an arbitrary URL. There is no HTTP route
  for arbitrary direct URLs.
- **Scanner/feed unavailable**: new artifacts return `held` / `scan_failed`
  (HTTP 503); already checked cached artifacts matching the cache key continue
  to be served without invoking the scanner. A prior accepted cached artifact
  can also be inherited for a failed scan of the same digest/upstream, labelled
  `cached_prior_scan`.
- **Hash/size mismatch / missing hash / archive limit / upstream failure /
  cache capacity**: fail closed as `held`, no cache object is written,
  quarantine is cleaned up.

### Provenance metadata

Every persisted decision/event/inventory record carries deterministic
provenance (no wall-clock timestamp inside the provenance object):

```json
{
  "gate": "guardian_package_gate",
  "gate_version": "0.2.0",
  "ecosystem": "apt",
  "name": "demo",
  "requested_version": "1.0.0",
  "artifact_sha256": "...",
  "artifact_digest": "sha256:...",
  "source": "apt:apt:https://...",
  "source_verified": true,
  "upstream": {
    "identity": "apt:https://...",
    "origin": "https://...",
    "url": "https://.../pool/...",
    "metadata": {"apt": {"suite": "bookworm", "...": "..."}}
  },
  "feed": {
    "advisory_version": "...",
    "malicious_version": "...",
    "version": "advisory+malicious",
    "available": true,
    "signed_feed": {"provider": "tuf", "metadata_versions": {}}
  },
  "scanner": {"engine": "clamav-clamd+yara-external", "status": "completed"},
  "signature_verified": true,
  "cached": false,
  "is_rescan": false,
  "checks": {
    "signature_verified": true,
    "expected_hashes": [{"algorithm": "sha256", "value": "...", "source": "apt-packages"}],
    "archive_kind": "deb",
    "hash_mismatch": null
  }
}
```

- Stored in SQLite `decisions.provenance_json` and `inventory.provenance_json`
  (schema auto-migration adds these columns to existing DBs via
  `ALTER TABLE`), in `findings.provenance` (including cached findings), and in
  event `data.provenance`. `ArtifactResult.provenance` returns it for direct
  callers. Read-only admin endpoints `/admin/v1/decisions`, `/admin/v1/cache`
  (via entry findings), `/admin/v1/inventory` and `/admin/v1/events` expose it.
- Optional upstream/registry metadata supplied through
  `ArtifactRequest.upstream_provenance` is preserved under
  `provenance.upstream.metadata` (apt uses this for Release/Packages/package
  hashes, trust anchors and size; other adapters can supply registry digest or
  provenance hints). PyPI/npm expected hashes/SRI are recorded in
  `checks.expected_hashes`.
- Reporting compatibility: the server's package-report schema rejects unknown
  fields (`_ALLOWED_FIELDS` in `server/src/workspaces/packages.py`), so
  `reporting.decision_to_report()` deliberately keeps emitting only those
  accepted fields. Provenance stays in gate storage/events/SBOM/admin and is
  not sent as extra report fields.

### Cache and persistence

- Files are content-addressed by SHA-256:
  `<data_dir>/cache/objects/sha256/<aa>/<digest>`. Paths are derived only from a
  validated 64-hex digest; tampered paths/symlinks are refused.
- Cache metadata keys on content digest + upstream identity + policy version +
  combined feed (advisory + malicious) version, and also records source-verified
  state, filename, verdict, reason, explanation, findings (with provenance) and
  remediation. SHA-512/SHA-1/SHA-256/MD5 hashes are indexed so npm SRI/shasum,
  PyPI fragments or apt hashes can locate a cached object without refetching
  upstream.
- Cache size is bounded by `max_cache_bytes` with whole-object LRU eviction.
  Artifacts larger than cache capacity or `max_artifact_bytes` are held.
- SQLite (`<data_dir>/gate.sqlite3`) stores:
  - `decisions`: digest, ecosystem, name, version, source, scan status, verdict,
    reason, findings, remediation, policy/advisory version, provenance,
    timestamps;
  - `inventory` (workspace SBOM): ecosystem/name/version, artifact digest,
    status (`checked`/`vulnerable`/`unscanned`/`malicious`), advisory/malicious
    IDs, last decision, provenance, timestamps;
  - `events`: append-only package events with per-workspace sequence and SHA-256
    hash chain; SQLite triggers reject UPDATE/DELETE;
  - cache object/entry/hash metadata.
- `Gate.rescan(workspace_id=None, force=False)` and
  `POST /admin/v1/rescan` compare the current `advisory_version` +
  `malicious_version` from the feed provider with the applied version. When it
  changes, every affected inventory item is re-evaluated: status and advisory
  IDs update, decisions/events with `is_rescan=true` and provenance are
  emitted, warnings include fixed-version suggestions, cached entries are
  updated, malicious results purge the cache object, and nothing is uninstalled
  or silently substituted. `uninstalled` is always 0.
- Package endpoints optionally enforce a workspace identity header
  (`X-Guardian-Workspace`) when `allowed_workspaces` is configured.
- Admin endpoints are limited to loopback when no `admin_token` is configured;
  when `admin_token` is set, a constant-time bearer/shared-token check is
  required. Read-only inspection and rescan only.

## Compatibility / public exports

Existing APIs are preserved (PyPI/npm routes and handlers, `Gate`,
`GateConfig` defaults, `FeedBasedScanner`, `JsonFeedProvider`,
`EmptyFeedProvider`, `StaticFeedProvider`, `FailClosedScanner`, decisions,
cache, storage, reporting). New public exports from `guardian_package_gate`:

- scanners: `ClamAVScanner`, `YaraScanner`/`ExternalYaraScanner`,
  `CompositeScanner`/`ChainedScanner`;
- TUF: `TufRepository`, `TufSigningKey`, `TufFeedProvider`,
  `load_tuf_repository`, `write_tuf_repository`/`create_tuf_repository`,
  `generate_ed25519_key`, `sign_metadata`, `LocalTufFetcher`,
  `HttpTufFetcher`, `TufError`, `TufNotFound`, `TufVerificationError`;
- provenance/apt: `GATE_VERSION`, `build_provenance`, `AptDenied`.

## Simulated / pluggable seams and honest limitations

- **No live Guardian advisory feed is bundled.** `JsonFeedProvider` /
  `FeedBasedScanner` are fixtures. `TufFeedProvider` is a real TUF verifier,
  but operators must supply/sign the repository and provision trusted roots
  out-of-band.
- **External binaries required for real scanners.** `ClamAVScanner` needs a
  reachable `clamd` socket/TCP endpoint; `YaraScanner` needs an installed
  `yara` executable and trusted rule file. Their sandboxing/resource isolation
  is the deployment's responsibility; this package streams bytes and uses
  argv-only subprocesses with bounds, and never executes package code.
- **TUF scope:** Ed25519 only; no delegated targets/custom roles; local or
  allowlisted HTTP(S) repository only (no mirroring client); rollback state
  persistence only when `state_path` is supplied; HTTP/DNS rebinding caveats
  apply as with upstream fetches.
- **Apt caveat:** no OpenPGP Release signature verification (use trusted
  release hash anchors and/or the signed TUF advisory feed); no RPM/dnf path;
  no by-hash/Contents/translation/delta indexes; `.deb` inspection is a minimal
  ar/member safety check, not full package metadata extraction.
- **Reporting schema:** server package reports reject unknown fields, so
  provenance is not transmitted in the report payload; richer provenance is in
  gate storage/admin/SBOM/events.
- **Advisory/transitive resolution** is limited to exact package/version
  lookups provided by the feed adapter; the gate does not resolve dependency
  graphs. Inventory keys are workspace + ecosystem + package name.
- **Production auth/TLS/identity** between gateway/supervisor/gate is not
  implemented beyond localhost binding, optional workspace allowlist header and
  optional shared admin token. mTLS/socket identity, token expiry/rotation, and
  signed audit batch sync are out of scope for this core.
- **Feed rescan triggering** is exposed via admin/API and invoked opportunistically
  before package requests (`auto_rescan_on_request=True`); there is no
  long-running feed poller in this package.
- Upstream DNS is resolved and checked before `urllib` connects; a DNS-rebinding
  TOCTOU window remains, so production deployment should pin egress through a
  controlled resolver/proxy.
- Policy changes (`update_policy`) are local in-process operator calls with
  cache-version bumps; there is no HTTP policy mutation endpoint.
- Held artifacts are not retained in quarantine for retry; clients retry after
  scanner/feed availability, and previously checked cache entries remain.

## Usage sketch

```python
from pathlib import Path
from guardian_package_gate import (
    Gate, GateConfig, PackageGateService,
    ClamAVScanner, YaraScanner, CompositeScanner,
    TufRepository, TufFeedProvider,
)

repo = TufRepository(
    "/var/lib/guardian-package-gate/tuf/advisories",
    trusted_root="/etc/guardian/tuf/root.json",
    state_path="/var/lib/guardian-package-gate/tuf-state.json",
)
scanner = CompositeScanner([
    ClamAVScanner(unix_socket="/run/clamav/clamd.ctl"),
    YaraScanner(rules_path="/etc/guardian/yara/rules.yar"),
])
gate = Gate(
    GateConfig(
        data_dir=Path("/var/lib/guardian-package-gate"),
        apt_upstream_url="https://deb.debian.org/debian",
        apt_distributions=("bookworm", "bookworm-security"),
    ),
    feed_provider=TufFeedProvider(repo, "advisories.json"),
    scanner=scanner,
)
service = PackageGateService(gate).start()      # default 127.0.0.1
# configure pip: index-url = http://127.0.0.1:<port>/pypi/simple/
# configure npm: registry = http://127.0.0.1:<port>/npm/
# configure apt: deb [trusted=yes] http://127.0.0.1:<port>/apt bookworm main
```

For a purely local fixture demo (simulated feed + fixture scanner):

```bash
python -m guardian_package_gate \
  --data-dir /tmp/guardian-gate-demo \
  --pypi-simple-url http://127.0.0.1:9000/simple \
  --npm-registry-url http://127.0.0.1:9000/registry \
  --allow-private-upstreams --fixture-feed fixtures/feed.json
```

Real adapter examples:

```bash
python -m guardian_package_gate --data-dir /tmp/gate \
  --tuf-repo /tmp/tuf-repo --tuf-trusted-root /etc/guardian/tuf/root.json \
  --tuf-target advisories.json --tuf-state /tmp/gate/tuf-state.json \
  --clamd-socket /run/clamav/clamd.ctl \
  --yara-rules /etc/guardian/yara/rules.yar --yara-executable /usr/bin/yara \
  --apt-upstream-url http://127.0.0.1:9000/debian --allow-private-upstreams \
  --apt-distribution bookworm --apt-architecture amd64 --apt-component main \
  --apt-release-sha256 bookworm/InRelease=<hex>
```

Without a configured scanner the gate uses `FailClosedScanner` and holds new
artifacts. Synthetic/private upstreams require the explicit
`allow_private_upstreams=True` flag. `--fixture-feed` and `--tuf-repo` are
mutually exclusive.

## Tests

Tests use only loopback fake servers/scripts (no live internet) and the server
venv (which provides `cryptography`):

```bash
cd /home/jordanh/Documents/guardian/platform
PYTHONPATH=package_gate ./server/.venv/bin/python -m pytest -q package_gate/tests --disable-warnings
```

Current suite: 23 original tests preserved plus scanner, TUF, apt, archive and
provenance/migration tests (82 total passing). Coverage includes PEP 503/npm
translation, clean fetch/cache hit, hash/size mismatch/missing hash, malicious
block with no cache/override, vulnerable warning + fixed suggestions,
unscanned policy, scanner outage caching, rescan updates, append-only events,
LRU eviction, traversal/forged tokens/disallowed origins, archive limits,
admin auth/workspace allowlist, upstream safety, fake clamd TCP/Unix protocols
and failure modes, fake yara command matching/timeouts/output caps/config
validation, composite semantics, TUF valid/tampered/expired/rollback/bad
signature/unknown target/rotation/consistent snapshot/HTTP fetch, apt clean/
trusted hash/checksum mismatch/traversal/malicious/warning/rescan/malformed
metadata/.deb safety, and provenance storage/migration/admin/reporting.
