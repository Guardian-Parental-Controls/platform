# Guardian Workspaces package gate core

Standalone stdlib-only Python implementation of the pull-through package gate
described in the Guardian Workspaces plan (sections 3, 6 and Phase 2). It is
intended to be reviewed/imported by the parent platform; it does not modify
`platform/server/`.

The gate sits outside the workspace, fetches public package artifacts into
quarantine, verifies integrity, invokes a pluggable scanner/feed adapter,
applies the same decision rules as `server/src/workspaces/packages.py`, serves
accepted artifacts from a content-addressed cache and records workspace
inventory/SBOM decisions plus an append-only event chain in SQLite. It never
installs or executes a package and has no shell/code-execution endpoint.

## Implemented here

### Protocols and HTTP service

`guardian_package_gate` runs a stdlib `ThreadingHTTPServer` (bound to
`127.0.0.1` by default) with endpoints sufficient for pip and npm clients:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Local health, cache stats, applied policy/feed versions |
| `GET`/`HEAD` | `/pypi/simple/` | Translated PEP 503 root index |
| `GET`/`HEAD` | `/pypi/simple/<project>/` | Translated PEP 503 project page |
| `GET`/`HEAD` | `/pypi/files/<filename>?token=...` | Verified, scanned PyPI artifact |
| `GET`/`HEAD` | `/npm/<package>` (including `@scope%2Fpkg`) | Translated npm packument metadata |
| `GET`/`HEAD` | `/npm/<package>/-/<filename>?token=...` | Verified, scanned npm tarball |
| `GET` | `/admin/v1/cache` | Read-only cache metadata/stats |
| `GET` | `/admin/v1/inventory?workspace=...` | Read-only workspace SBOM/inventory |
| `GET` | `/admin/v1/events?workspace=...` | Read-only append-only event records |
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
  URL; rewritten links only use HMAC-signed tokens and are revalidated against
  the allowlist.
- Expected hashes are verified when present:
  - PyPI link `#sha256=...` fragments;
  - npm SRI `dist.integrity` (sha512/sha256/etc.) and `dist.shasum` (sha1).
  Every expected hash must match. Missing expected hashes cause new artifacts
  to be held (`signature_not_verified`) rather than treated as verified.
- The gate always computes the SHA-256 content digest. Mismatches are rejected,
  recorded as a held decision/event, and never cached.
- Archive structure is inspected with entry-count and uncompressed-size limits
  (`archive_safety.py`: zip/whl and tar.gz/tgz/tar metadata only). Suspicious
  member names (`..`, absolute paths, links/device nodes) are reported in
  decision findings; nothing is extracted. Archives exceeding limits are held
  before scanning.
- Before calling the scanner, the artifact is passed as an `ArtifactInfo`
  value object whose path is only the quarantine file. `Scanner.scan()` and
  `FeedProvider.snapshot()` are runtime-checkable Protocols. Exceptions from
  either adapter fail closed: new artifacts are held, previously checked cached
  artifacts remain usable.

### Decisions

Decisions mirror the plan and `server/src/workspaces/packages.py`:

- **Confirmed malicious**: `blocked` / `malicious_package`, HTTP 403, never
  written to the cache (and any prior cache entry for that digest is purged).
  There is no admin/parent override endpoint.
- **Known vulnerable version**: `allowed_with_warning`, HTTP 200. The exact
  requested artifact bytes are served; no version is substituted. Advisory IDs,
  severity, fixed versions, suggested versions and remediation message are in
  the decision, cache entry, event data and response headers
  (`X-Guardian-Package-Verdict`, `X-Guardian-Advisory-Ids`,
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
- **Hash mismatch / missing hash / archive limit / upstream failure / cache
  capacity**: fail closed as `held`, no cache object is written, quarantine is
  cleaned up.

### Cache and persistence

- Files are content-addressed by SHA-256:
  `<data_dir>/cache/objects/sha256/<aa>/<digest>`. Paths are derived only from a
  validated 64-hex digest; tampered paths/symlinks are refused.
- Cache metadata keys on content digest + upstream identity + policy version +
  combined feed (advisory + malicious) version, and also records source-verified
  state, filename, verdict, reason, explanation, findings and remediation. SHA-512/SHA-1/SHA-256/MD5
  hashes are indexed so npm SRI/shasum or PyPI fragments can locate a cached
  object without refetching upstream.
- Cache size is bounded by `max_cache_bytes` with whole-object LRU eviction.
  Artifacts larger than cache capacity or `max_artifact_bytes` are held.
- SQLite (`<data_dir>/gate.sqlite3`) stores:
  - `decisions`: digest, ecosystem, name, version, source, scan status, verdict,
    reason, findings, remediation, policy/advisory version, timestamps;
  - `inventory` (workspace SBOM): ecosystem/name/version, artifact digest,
    status (`checked`/`vulnerable`/`unscanned`/`malicious`), advisory/malicious
    IDs, last decision, timestamps;
  - `events`: append-only package events with per-workspace sequence and SHA-256
    hash chain; SQLite triggers reject UPDATE/DELETE;
  - cache object/entry/hash metadata.
- `Gate.rescan(workspace_id=None, force=False)` and
  `POST /admin/v1/rescan` compare the current `advisory_version` +
  `malicious_version` from the feed provider with the applied version. When it
  changes, every affected inventory item is re-evaluated: status and advisory
  IDs update, decisions/events with `is_rescan=true` are emitted, warnings
  include fixed-version suggestions, cached entries are updated, malicious
  results purge the cache object, and nothing is uninstalled or silently
  substituted. `uninstalled` is always 0.
- Package endpoints optionally enforce a workspace identity header
  (`X-Guardian-Workspace`) when `allowed_workspaces` is configured.
- Admin endpoints are limited to loopback when no `admin_token` is configured;
  when `admin_token` is set, a constant-time bearer/shared-token check is
  required. Read-only inspection and rescan only.

## Simulated / pluggable seams (not production security services)

Be explicit when integrating:

- **Real vulnerability/malicious feeds are not implemented.** `FeedProvider` is
  a seam for Guardian's signed/versioned advisory and malicious-package data
  (or another real feed). `EmptyFeedProvider`, `StaticFeedProvider` and
  `JsonFeedProvider` are local fixture adapters; `JsonFeedProvider` reads a
  local JSON fixture and is clearly simulated.
- **Real malware/content scanning is not implemented.** `Scanner` is a seam for
  a sandboxed worker/analyzer. `FeedBasedScanner` is only a deterministic
  fixture lookup against `FeedSnapshot` (it does not inspect code); the default
  when no scanner is supplied is `FailClosedScanner`, which holds every new
  artifact. No package is installed or executed here.
- **Signed registry metadata verification is not implemented.** The gate
  verifies content hashes/SRI from upstream metadata/filenames (transport TLS
  uses Python's default certificate verification). It does not verify PEP 458 /
  TUF repository signatures, npm registry signatures/provenance, or package
  signing keys. That is a deployment adapter/extension seam.
- **Direct URL / Git / archive installs** are not fetched by this service.
  `Gate.evaluate_unscanned(...)` records policy classification for a gateway or
  helper that observes such an install. Unsupported artifact URLs outside the
  configured origin allowlist are refused, not fetched.
- **OS package support (`apt`) is not implemented**; only PyPI and npm
  protocols are present.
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
  controlled resolver/proxy. Upstream body parsing is bounded, but non-archive
  scanner sandboxing/resource isolation is the adapter's responsibility.
- Policy changes (`update_policy`) are local in-process operator calls with
  cache-version bumps; there is no HTTP policy mutation endpoint.

## Usage sketch

```python
from pathlib import Path
from guardian_package_gate import (
    Gate, GateConfig, PackageGateService,
    JsonFeedProvider, FeedBasedScanner,
)

gate = Gate(
    GateConfig(data_dir=Path("/var/lib/guardian-package-gate")),
    feed_provider=YourSignedFeedProvider(),   # pluggable
    scanner=YourSandboxedScanner(),           # pluggable
)
service = PackageGateService(gate).start()      # default 127.0.0.1
# configure pip: index-url = http://127.0.0.1:<port>/pypi/simple/
# configure npm: registry = http://127.0.0.1:<port>/npm/
```

For a purely local fixture demo:

```bash
python -m guardian_package_gate \
  --data-dir /tmp/guardian-gate-demo \
  --pypi-simple-url http://127.0.0.1:9000/simple \
  --npm-registry-url http://127.0.0.1:9000/registry \
  --allow-private-upstreams --fixture-feed fixtures/feed.json
```

Without `--fixture-feed` the demo uses `FailClosedScanner` and holds new
artifacts. Synthetic/private upstreams require the explicit
`allow_private_upstreams=True` flag.

## Tests

Tests use only a loopback fake upstream HTTP server (no live internet) and the
existing server venv:

```bash
cd /home/jordanh/Documents/guardian/platform/package_gate
/home/jordanh/Documents/guardian/platform/server/.venv/bin/python -m pytest -q
```

Coverage includes PEP 503/npm metadata translation, clean fetch + cache hit,
hash mismatch/missing hash, malicious block with no cache/override, vulnerable
warning + fixed suggestions without substitution, unscanned policy
allow/deny/unverified source, scanner outage holding new while serving cached
checked artifacts, rescan advisory/malicious updates without uninstall,
append-only events, cache digest/bounded LRU eviction, path traversal/forged
tokens/disallowed origins, archive limits without extraction, admin auth and
workspace allowlist, and upstream errors/redirect/config safety.

## Limitations

- No real feeds, malware scanner, registry signature verification, OS package
  protocol, dependency graph/SBOM reconciliation from lockfiles, or production
  mTLS between Guardian services are included; those are documented seams.
- Cache eviction is whole-object LRU; there is no background pruning task.
- SQLite is local single-host storage; multi-process deployments need one gate
  writer or a shared cache/DB adapter.
- Tokens are HMAC-signed capability links for one artifact but have no expiry;
  rotate the persisted `token.key`/secret if needed.
- The response warning header is intentionally simple/non-authoritative; full
  structured remediation is in decision/event metadata and cache metadata.
- Held artifacts are not retained in quarantine for later automatic retry; the
  client retries after the scanner/feed is available, and previously checked
  cache entries remain available in the meantime.
