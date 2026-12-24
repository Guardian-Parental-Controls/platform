# Guardian registry mirror (`guardian_registry_mirror`)

Standalone stdlib + `cryptography` pull-through OCI/Docker Distribution v2
registry mirror for Guardian Workspaces. It sits between workspace clients and
one or more operator-configured upstream registries, verifies every blob and
manifest by SHA-256 digest, requires a Guardian Ed25519 provenance attestation
for manifests by default, serves verified content from a content-addressed
cache when the upstream is unavailable, and appends every fetch, cache hit,
block and policy/provenance update to an append-only SQLite audit log.

This package lives in `platform/registry_mirror/` and does not modify the
gateway, package gate, server or supervisor. It has:

- a pull-through HTTP service: `GET`/`HEAD /v2/`,
  `/v2/<name>/manifests/<tag-or-digest>`, `/v2/<name>/blobs/<digest>`;
- a local-only admin API (`/healthz`, `/admin/v1/...`) with an admin token;
- Ed25519 provenance creation/verification helpers and a trusted-key loader;
- an OCI Referrers API pull-through provenance check plus admin attachment;
- pure-data integration helpers for gateway/Docker/containerd configuration.

It is **not** a full registry, not Docker Content Trust/Notary and not
Sigstore/cosign. See [Limitations](#limitations) before relying on it.

## Files

```
platform/registry_mirror/
  pyproject.toml
  README.md
  mirror_config_example.json
  guardian_registry_mirror/
    __init__.py          public exports
    __main__.py          python -m guardian_registry_mirror --config ...
    config.py            MirrorConfig/Upstream/WorkspaceToken validation + JSON loader
    errors.py            MirrorError hierarchy (code + HTTP status)
    integration.py       gateway/Docker/containerd config helpers
    mirror.py            RegistryMirror: cache, digest + provenance verification, policy
    provenance.py        Guardian provenance format, Ed25519 sign/verify, trusted keys
    server.py            MirrorService / ThreadingHTTPServer HTTP adapter
    storage.py           SQLite metadata + append-only events, cache directories
    upstream.py          direct http.client upstream fetcher (no env proxy)
    util.py              digest/repository/path validation, strict JSON, atomic writes
  tests/                 76 loopback/fake-registry tests (no external network)
```

## Quick start

```bash
cd platform
PYTHONPATH=registry_mirror ./server/.venv/bin/python -m guardian_registry_mirror \
  --config registry_mirror/mirror_config_example.json
# Guardian registry mirror listening on http://127.0.0.1:8800
```

The CLI loads and validates the JSON config, starts the loopback server and
stops cleanly on SIGINT/SIGTERM. Invalid config returns exit code 2.

Tests:

```bash
cd platform
PYTHONPATH=registry_mirror ./server/.venv/bin/python -m pytest -q \
  registry_mirror/tests --disable-warnings
```

From Python the service can also be embedded:

```python
from guardian_registry_mirror import MirrorConfig, RegistryMirror, MirrorService

mirror = RegistryMirror(config)
service = MirrorService(mirror).start()
print(service.url)
...
service.stop()
```

## Configuration

`MirrorConfig` validates every field at construction. `load_config(path)`
parses strict JSON (unknown fields rejected, duplicate keys rejected) and
resolves relative `data_dir` / `trusted_keys_file` against the config file's
directory.

| Field | Default | Notes |
| --- | --- | --- |
| `data_dir` | required | Cache, SQLite DB and quarantine root. Must not be a symlink; created `0700`. |
| `upstreams` | required | Non-empty list of `{"url", "bearer_token"?, "basic_username"?, "basic_password"?}`. Max 8. Base URL only, no userinfo/query/fragment. Tried in order on upstream errors/404. |
| `allowed_repositories` | `[]` | Glob patterns: `*` matches one path segment, `**` matches any number of segments. Empty means deny all. |
| `allow_private_upstreams` | `false` | Explicit opt-in for loopback/private HTTP fixtures/tests. Public upstreams must always be `https`. |
| `timeout_seconds` | `15.0` | Socket timeout per upstream request (`0 < t <= 120`). |
| `max_manifest_bytes` | `2097152` | Cap for manifest and referrers JSON bodies. |
| `max_blob_bytes` | `268435456` | Cap for streamed blobs (and descriptor sizes). |
| `max_redirects` | `0` | Redirects are rejected by default. If non-zero (max 5), only same-origin `/v2/...` redirects are followed. |
| `max_json_depth` / `max_json_nodes` | `32` / `100000` | Strict JSON parser limits for manifests/referrers/provenance. |
| `provenance_required` | `true` | If true, manifests without verified provenance are blocked. Can be toggled at runtime via admin policy API (persisted in SQLite). |
| `trusted_keys_file` | `null` | Path to trusted keys JSON. Must be a regular non-symlink file, mode `0400`/`0600` (no group/other bits), max 1 MiB. Loaded at startup. |
| `trusted_keys` | `[]` | Inline list of `{"key_id", "public_key", "algorithm"?}` for configs/local tests; merged with file keys (duplicates rejected). |
| `require_client_auth` | `true` | Require workspace bearer/basic token on `/v2/`. |
| `workspace_tokens` | `[]` | List of `{"workspace", "sha256"}` (or object `{workspace: sha256hex}` in JSON). Only SHA-256 hex hashes are accepted; plaintext tokens are never stored. Required when `require_client_auth` is true. |
| `admin_token` | `null` | Admin token (8-512 non-whitespace chars). If null, `/admin/v1/*` is disabled. |
| `host` / `port` | `127.0.0.1` / `0` | Bind address must be a loopback host (`127.0.0.1`, `::1`, `localhost`). |

When `provenance_required` is true at least one trusted key (file or inline) is
required, otherwise config validation fails. Runtime policy updates are stored
in SQLite (`settings` table) and survive restarts; `provenance_required=true`
cannot be enabled if no trusted keys were loaded.

### Client and upstream authentication

- Workspace clients send `Authorization: Bearer <workspace-token>` or
  `Authorization: Basic base64("<anything>:<workspace-token>")` (the password,
  or username if password is empty, is hashed and looked up in SQLite
  `clients`). Plaintext workspace tokens are never written to SQLite or logs.
  Auth failures are audited as `blocked` / `auth_failed` and return `401` with
  `WWW-Authenticate: Bearer realm="guardian-registry-mirror"`.
- `require_client_auth=false` is intended only for explicitly local,
  single-workspace setups; requests are attributed to workspace `anonymous`.
- Upstream credentials are static optional bearer or basic credentials in each
  upstream entry. They are sent only to that configured upstream, never
  returned to clients and never written to the cache or responses. Client
  tokens are never forwarded upstream. There is no upstream Docker Hub token
  exchange flow (see Limitations).
- Admin endpoints check that the peer address is loopback **and** require
  `Authorization: Bearer <admin_token>` or `X-Admin-Token: <admin_token>`
  (constant-time compare). `/healthz` is loopback-only without a token.

## HTTP API

### Registry pull-through (`/v2/...`)

All registry routes require workspace auth and reject query strings,
percent-escapes, dot segments, backslashes, duplicate slashes, control
characters, uppercase/invalid repository names and non-`sha256:<64hex>`
digests or tags. Requests never contain a client-supplied upstream URL.

| Method | Path | Behaviour |
| --- | --- | --- |
| `GET`/`HEAD` | `/v2/` or `/v2` | `200 {}` with `Docker-Distribution-API-Version: registry/2.0`. |
| `GET`/`HEAD` | `/v2/<name>/manifests/<tag>` | Cache-first by tag mapping; on miss fetches upstream manifest. |
| `GET`/`HEAD` | `/v2/<name>/manifests/<sha256:...>` | Cache-first by digest; fetched bytes must hash to the requested digest. |
| `GET`/`HEAD` | `/v2/<name>/blobs/<sha256:...>` | Cache-first streaming blob; hash verified while reading from upstream or cache. |
| other | `/v2/...` | `405` for push/write methods; no upload/delete/catalog API exists. |

Successful manifest responses include `Content-Type` (the verified allowlisted
manifest media type), `Content-Length`, `Docker-Content-Digest` and `ETag`.
Blob responses use `application/octet-stream`, `Content-Length`,
`Docker-Content-Digest` and `ETag`. `HEAD` runs the same verification/cache
path but sends no body.

Allowlisted manifest media types:

- `application/vnd.oci.image.manifest.v1+json`
- `application/vnd.docker.distribution.manifest.v2+json`
- `application/vnd.oci.image.index.v1+json`
- `application/vnd.docker.distribution.manifest.list.v2+json`
- `application/vnd.oci.artifact.manifest.v1+json`

Manifest JSON must be strict UTF-8 JSON within size/depth/node limits, have
`schemaVersion: 2`, have a body `mediaType` matching the `Content-Type`
header, and have valid SHA-256 descriptors. Docker schema 1 is rejected.

### Error mapping

Errors are returned as OCI-style JSON:
`{"errors":[{"code":"...","message":"...","detail":...}]}`. Every blocked
request appends a `blocked` audit event with a lowercase reason code.

| Situation | HTTP | Audit reason examples |
| --- | --- | --- |
| Missing/wrong workspace or admin token | 401 | `auth_failed`, `admin_auth_failed` |
| Repository not in `allowed_repositories` | 403 | `repo_denied` |
| Invalid path, name, tag, digest, query | 400 | `path_invalid`, `name_invalid`, `digest_invalid` |
| Malformed/oversized manifest or bad content-type | 502 | `manifest_invalid`, `manifest_too_large`, `manifest_media_type_invalid` |
| Upstream blob/manifest digest mismatch | 502 | `digest_mismatch` |
| Blob/ref descriptor size mismatch or oversized body | 502 | `descriptor_size_mismatch`, `blob_too_large` |
| Upstream 5xx, timeout, connection failure, auth rejected | 502 | `upstream_unavailable`, `upstream_auth_failed` |
| Redirect rejected | 502 | `redirect_blocked` |
| Provenance missing / unsupported referrers / no referrer | 403 | `provenance_missing` |
| Invalid signature, malformed doc, wrong subject/layer/config/manifest | 403 | `provenance_invalid`, `provenance_mismatch` |
| Unknown signing key id | 403 | `provenance_untrusted` |
| Referrers API 5xx/network failure | 502 | `upstream_unavailable` |
| Upstream 404 | 404 | `manifest_not_found`, `blob_not_found` |

### Admin API (loopback + admin token)

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Loopback health/cache summary (no admin token). |
| `GET` | `/admin/v1/stats` | Cache/event counts, policy, key/upstream counts. |
| `GET` | `/admin/v1/cache` | Cached blobs, manifests, tag mappings and provenance links. |
| `GET` | `/admin/v1/events?after=<id>&limit=<n>` | Append-only audit events (`after >= 0`, `1 <= limit <= 1000`, default 100). Returns `next_after`. |
| `GET` | `/admin/v1/policy` | Current `provenance_required` and `allowed_repositories`. |
| `POST` | `/admin/v1/policy` | Update either/both policy fields (audited as `policy_update`). |
| `GET`/`POST` | `/admin/v1/repositories` | Read/set `allowed_repositories` (POST audited as `policy_update`). |
| `POST` | `/admin/v1/provenance` | Attach a locally supplied signed provenance document (audited as `provenance_update`, or `blocked` on failure). |

Admin request bodies are capped at 256 KiB. There is no admin route that
accepts a host/URL to fetch.

Attach provenance with either a wrapper or the raw document:

```bash
curl -sS http://127.0.0.1:8800/admin/v1/provenance \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"repository":"library/demo","provenance":{...signed document...}}'
```

Policy update:

```bash
curl -sS -X POST http://127.0.0.1:8800/admin/v1/policy \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"provenance_required": true, "allowed_repositories": ["library/*", "guardian/**"]}'
```

## Cache, quarantine and audit

Cache layout under `data_dir` (all directories `0700`, all cache files
`0600`; symlinked cache directories/files are refused):

```
data_dir/
  mirror.sqlite3
  blobs/sha256/<aa>/<64hex>          verified blobs (config, layers, provenance blobs fetched as blobs)
  manifests/sha256/<aa>/<64hex>      verified manifests, content-addressed by digest
  provenance/sha256/<aa>/<64hex>     verified provenance documents
  quarantine/                        partial/prefetched temp files; corrupt cache files are moved here
```

- Downloads stream into `quarantine/` with a hard byte cap; blobs are hashed
  while streaming and installed atomically (`fsync` + `rename`) only after the
  digest matches. Partial files are removed on every error path.
- Writes are atomic via a same-directory temp file (`0600`) + `rename`.
  Concurrent requests for the same blob/manifest/reference deduplicate through
  per-key locks; the second waiter re-checks the cache and records a cache hit.
- Serving a cached blob re-hashes the opened file descriptor before any bytes
  are sent; serving a cached manifest re-hashes its body, re-verifies cached
  provenance and re-verifies/fetches referenced config/layer blobs. Corrupt
  cached blobs are moved to `quarantine/`, removed from metadata and rejected
  (`digest_mismatch`, HTTP 502); corrupted manifests are quarantined and
  rejected.
- Verified cached manifests/blobs/provenance remain usable after the upstream
  stops or after a mirror restart. New artifacts fail closed if the upstream,
  digest check or provenance check fails. Nothing unverified is cached.
- Manifests are verified recursively before caching: an image manifest's
  config and layer blobs are fetched/reused and digest+size-checked before the
  manifest is committed. Index children are parsed/validated as descriptors and
  verified (with their own provenance and blobs) when fetched.
- Cache entries are never garbage-collected or evicted (no size-based eviction
  or retention policy is implemented).

SQLite tables: `events` (append-only; `BEFORE UPDATE`/`BEFORE DELETE` triggers
raise `ABORT`), `clients` (workspace + token hash only), `blobs`, `manifests`,
`manifest_repositories`, `manifest_tags`, `provenance_links`, `settings`.
Event kinds include `fetch`, `cache_hit`, `blocked`, `provenance_verified`,
`provenance_update` and `policy_update`, with workspace, repository,
reference, digest, reason and JSON detail fields.

## Provenance format and verification

This is a Guardian-specific attestation, **not** Sigstore/cosign and **not**
Docker Content Trust/Notary. There is no transparency log, certificate
identity, expiry/revocation or key rotation service; trusted keys are loaded
from config/file at startup.

A provenance document is canonical JSON with exactly these fields:

```json
{
  "format": "guardian-registry-provenance-v1",
  "image": "library/demo:v1",
  "repository": "library/demo",
  "reference": "v1",
  "manifest_digest": "sha256:<64hex>",
  "config_digest": "sha256:<64hex or empty for an index>",
  "layers": [
    {"digest": "sha256:<64hex>", "size": 1234}
  ],
  "sbom_digest": "sha256:<64hex>",
  "base_image_digest": "sha256:<64hex>",
  "builder": "builder-identity",
  "source_identity": "https://source.example/repo@commit",
  "created_at": "2026-01-01T00:00:00Z",
  "recipe_digest": "sha256:<64hex>",
  "key_id": "builder-1",
  "signature": "<base64 Ed25519 signature>"
}
```

- The signed payload is the canonical JSON (UTF-8, sorted keys, compact
  separators `,`/`:`, no NaN) of every field **except** `signature`. The
  Ed25519 signature is over those bytes and is stored base64 in `signature`;
  `key_id` is inside the signed payload.
- `layers` binds layer order, digest and size; for an index manifest the
  document uses `config_digest: ""` and `layers: []`. `config_digest`,
  `sbom_digest`, `base_image_digest`, `manifest_digest` and `recipe_digest`
  must be `sha256:<64 lowercase hex>` (`config_digest` may be empty only for
  index/artifact forms). `created_at` must be ISO-8601 with a timezone.
- Verification checks schema, key trust, signature and (when provided)
  manifest digest, repository, reference, config digest and exact layer list
  (`digest` + `size` order).

### Trusted keys file

```json
{
  "keys": [
    {"key_id": "builder-1", "public_key": "<base64 raw 32-byte Ed25519 public key>"},
    {"key_id": "builder-2", "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}
  ]
}
```

Both raw base64 (32 bytes) and PEM `SubjectPublicKeyInfo` Ed25519 public keys
are accepted. The file must be a regular file (not a symlink), not readable by
group/others (`chmod 400` or `600`), at most 1 MiB, valid strict JSON, with
unique `key_id`s and non-empty list. A legacy top-level list of key entries is
also accepted. Additionally `verify_provenance(..., trusted_keys=<mapping/iterable/path>)`
accepts local trusted key objects/paths in Python.

### Python helpers

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from guardian_registry_mirror import (
    TrustedKey, create_signed_provenance, verify_provenance, provenance_digest,
    build_provenance_referrer_manifest,
)

doc = create_signed_provenance(
    private_key,
    key_id="builder-1",
    repository="library/demo",
    reference="v1",
    manifest_digest=manifest_digest,
    config_digest=config_digest,
    layers=[{"digest": d, "size": s} for d, s in layer_descriptors],
    sbom_digest=sbom_digest,
    base_image_digest=base_image_digest,
    builder="builder-identity",
    source_identity="https://source.example/repo@commit",
    recipe_digest=recipe_digest,
)
payload = verify_provenance(
    doc,
    {"builder-1": TrustedKey("builder-1", public_key)},
    expected_manifest_digest=manifest_digest,
    expected_config_digest=config_digest,
    expected_layers=layer_descriptors,
    expected_repository="library/demo",
)
```

`provenance_digest(doc)` returns the SHA-256 of the canonical full document
(including `signature`), matching the OCI blob digest used by the referrers
artifact and admin attachment.

### How the mirror resolves provenance

On a manifest cache miss (or when provenance is required but no cached link
exists), the mirror uses the **OCI Referrers API**:

1. `GET <upstream>/v2/<name>/referrers/<manifest-digest>` with bounded JSON.
2. Select descriptors whose `artifactType` is
   `application/vnd.guardian.provenance.v1+json`, or whose annotations mark
   that value (e.g. `dev.guardian.provenance.type`) or equal it as a value.
3. Fetch the referrer artifact manifest by digest, verify its digest and
   content-type (`oci.image.manifest.v1+json` or artifact manifest), require
   `artifactType`/annotation marker, and require
   `subject.digest == <manifest-digest>`.
4. Resolve the provenance blob digest from either the referrer artifact's
   annotation `dev.guardian.provenance.digest` or a layer/blob descriptor with
   mediaType `application/vnd.guardian.provenance.v1+json`.
5. Fetch that blob by digest (bounded 64 KiB), verify its `sha256`, parse strict
   JSON and verify the Ed25519 signature and all field bindings against the
   manifest (repository, manifest digest, config digest, exact layers).
6. Cache the verified document under `provenance/sha256/...`, link it in
   `provenance_links`, and audit `provenance_verified`.

If referrers are unsupported/empty or the upstream manifest has no provenance,
the manifest is blocked (`403 provenance_missing`). If the referrers API or
provenance blob fetch fails upstream with 5xx/timeout/network, the request is
blocked with `502`. Missing/invalid signature, untrusted key, wrong subject or
mismatched manifest/config/layer fields all fail closed with `403` and are
audited.

An operator/tool can instead attach a signed document with
`POST /admin/v1/provenance` (for tests or an external provenance store). On the
next manifest request the mirror verifies the attached document against the
manifest's digest/config/layers before caching or serving it. Attached
provenance is stored digest-addressed in the same provenance cache and linked
per `(manifest_digest, repository)`.

**Manifest annotation note:** a `dev.guardian.provenance.digest` annotation on
the manifest itself is intentionally not used as a self-reference: the
provenance document signs the manifest digest, so embedding the provenance
digest inside that same manifest would be a circular hash dependency.
`dev.guardian.provenance.digest` is supported on the **sidecar referrer
artifact manifest** (a non-circular reference to the provenance blob). The
`application/vnd.guardian.provenance.v1+json` artifactType/annotation marker on
referrer descriptors/artifacts is supported.

## Mirror integration

Do not edit gateway/package_gate/server to use this mirror; wire it through
existing configuration. `guardian_registry_mirror.integration` provides
pure-data helpers for these settings:

```python
from guardian_registry_mirror import (
    gateway_integration_config,
    docker_registry_mirror_config,
    containerd_registry_mirror_config,
)
gateway_integration_config()
# {
#   "package_gate_upstream": {"name": "registry-mirror", "host": "127.0.0.1", "port": 8800},
#   "package_mirrors": [
#     {"host": "mirror.workspace.test", "path_prefix": "/v2", "upstream": "registry-mirror"}
#   ],
# }
```

### Guardian Workspaces gateway (`package_mirrors` + `PackageGateUpstream`)

Run the mirror on loopback (e.g. `127.0.0.1:8800`), then configure the
gateway's operator-controlled upstream map and initial policy:

```python
from guardian_gateway import (
    GatewayConfig,
    PackageGateUpstream,
    PackageMirror,
    PolicySnapshot,
)

config = GatewayConfig(
    gateway_token=...,
    admin_token=...,
    workspace_id="ws-example",
    initial_policy=PolicySnapshot(
        web_enabled=False,
        package_mirrors=(
            PackageMirror(
                host="mirror.workspace.test",
                path_prefix="/v2",
                upstream="registry-mirror",
            ),
        ),
    ),
    package_gate_upstreams={
        "registry-mirror": PackageGateUpstream(
            name="registry-mirror",
            host="127.0.0.1",
            port=8800,
        ),
    },
)
```

The gateway only accepts `upstream` names present in
`package_gate_upstreams`; the admin policy API cannot supply an arbitrary
upstream URL. The equivalent admin `PUT /policy` body is:

```json
{
  "web_enabled": false,
  "package_mirrors": [
    {
      "host": "mirror.workspace.test",
      "path_prefix": "/v2",
      "upstream": "registry-mirror"
    }
  ],
  "grants": []
}
```

`host` must be a DNS hostname (not an IP/wildcard), `path_prefix` is `/v2`
boundary-matched by the gateway, and the gateway connects to
`PackageGateUpstream(host, port)` preserving the `/v2/...` path. The gateway
forwards end-to-end `Authorization` headers, so clients can present the
workspace mirror token in `Authorization: Bearer <token>` in addition to the
gateway's `Proxy-Authorization`. The gateway package lane only proxies plain
HTTP for this route; use a TLS-terminating reverse proxy in front of the
loopback mirror if clients require HTTPS.

### Docker Engine (pull-through mirror)

`/etc/docker/daemon.json` (loopback HTTP example for `docker.io` pulls with
upstream `https://registry-1.docker.io` configured in the mirror):

```json
{
  "registry-mirrors": ["http://127.0.0.1:8800"],
  "insecure-registries": ["127.0.0.1:8800"]
}
```

Then restart Docker and pull e.g. `docker pull library/alpine:latest`. Docker
asks the mirror for `/v2/`, `/v2/library/alpine/manifests/<tag>` and blobs.
`insecure-registries` is only for plain-HTTP loopback/local tests; do not expose
plain HTTP on shared networks. Docker's built-in `registry-mirrors` support
does not offer a general custom Authorization header for mirror requests:
either run with `require_client_auth=false` only on an isolated loopback
single-workspace host (or use a local proxy that injects the bearer token), or
put the Guardian gateway/reverse proxy in front. Do not treat disabling client
auth as a security boundary.

### containerd / CRI

`/etc/containerd/config.toml` fragment:

```toml
version = 2
[plugins."io.containerd.grpc.v1.cri".registry.mirrors]
  [plugins."io.containerd.grpc.v1.cri".registry.mirrors."docker.io"]
    endpoint = ["http://127.0.0.1:8800"]
```

For registry hosts configured with `config_path`, the newer hosts form is:

```toml
[host."http://127.0.0.1:8800"]
  capabilities = ["pull", "resolve"]
```

containerd can be configured with a hosts `Authorization` header for basic/bearer
auth in environments that support per-host headers; otherwise apply the same
authentication caveat as Docker above.

### Upstream configuration example

`mirror_config_example.json` in this directory shows a production-shaped config
with upstream `https://registry-1.docker.io`, allowed repository patterns,
`trusted_keys_file`, workspace token hash and admin token placeholders. Replace
all placeholders and generate tokens with `secrets.token_urlsafe(32)` and
hashes with `guardian_registry_mirror.hash_client_token(token)` (SHA-256 hex).
A minimal fixture/local config must set `"allow_private_upstreams": true` and
use an HTTP loopback upstream.

## Limitations

Be explicit about what this package does **not** do:

- **Pull-through subset only.** Serves `GET`/`HEAD` for `/v2/`, manifests
  (tag or digest) and blobs. There is no push/blob upload API, no `DELETE`, no
  catalog/tag list, no cross-repository blob mount, no Range requests, no
  authentication token service, no referrers serving endpoint (the referrers
  API is only consumed from upstream), no schema-1 conversion and no content
  negotiation beyond returning the verified media type. OCI artifact manifests
  are accepted with a minimal `blobs` structure, not a full artifact feature
  set.
- **No Docker Content Trust/Notary and no Sigstore/cosign.** Provenance is the
  Guardian-specific Ed25519 canonical-JSON format described above. There is no
  transparency log, timestamp authority, identity/OIDC binding, revocation,
  expiry enforcement (only `created_at` timezone format validation), key
  discovery or rotation. Trusted keys are read at mirror startup; changing keys
  requires restart.
- **Provenance sourcing is Referrers API or admin attach.** There is no
  arbitrary remote provenance URL, no manifest-annotation self-reference (see
  circularity note), and no sidecar lookup by naming convention outside the
  OCI Referrers response. If the upstream does not implement `/referrers/` or
  returns empty, new manifests are blocked unless provenance was attached via
  admin (or policy disables provenance). Referrer artifacts themselves are
  fetched directly by digest from the configured upstream; they are not
  exposed to clients.
- **Eager verification cost.** Fetching an image manifest eagerly fetches and
  verifies its config and every layer blob before caching the manifest. This is
  fail-closed but downloads full images on manifest resolution and is unsuitable
  for very large images in its current form. Index child manifests and their
  blobs are verified lazily when requested.
- **No indirect/direct GC, dedupe GC or retention.** Content is deduplicated by
  digest and idempotent, but there is no cache-size eviction, max cache budget,
  prune/delete admin endpoint or garbage collection. Quarantine files are not
  automatically purged. Corrupt cache entries are quarantined; blobs are
  refetched on a later request, manifests require the upstream to refetch.
- **Upstream auth is static only.** Only configured static bearer/basic headers
  are supported. Docker Hub's token-exchange challenge flow is not implemented,
  and redirects are rejected by default; Docker Hub often redirects blob
  downloads to a CDN origin, which this mirror's same-origin redirect policy
  also blocks. Real deployments need an upstream registry/proxy that serves
  directly or an extension to the upstream client. No external network or live
  Docker Hub behavior is tested here.
- **No OS-level network enforcement.** This is an HTTP service. It does not
  firewall workspace egress, enforce DNS, isolate processes or prevent clients
  from contacting registries directly; that is the gateway/workspace runtime's
  job. The server binds loopback only and speaks plain HTTP, so TLS termination
  and access control in front of it are external.
- **Single SQLite audit store.** Events are append-only with SQLite triggers
  and no update/delete API, but there is no hash chain, signed batch, off-device
  replication or tamper-evident remote log. Admin token and inline trusted keys
  live in the config file; file permissions on the config are the operator's
  responsibility. Workspace auth hashes tokens with plain SHA-256 (tokens
  should be high-entropy random secrets, not passwords).
- **Tests use loopback fake registries only.** `tests/` starts real loopback
  HTTP servers in threads for both a fake upstream registry and the mirror, but
  makes no external network calls and does not claim compatibility with every
  live registry implementation. Tests cover config validation, provenance
  signing/verification, digest mismatches, provenance failures, allowlists,
  path traversal, caps, timeouts, redirects, auth, concurrency, cache
  persistence, admin policy/provenance updates, audit triggers and CLI startup.
