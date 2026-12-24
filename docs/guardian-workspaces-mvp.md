# Guardian Workspaces — control-plane MVP

This document describes the Guardian Workspaces MVP implemented on the
`feat/guardian-workspaces` branch of the Guardian platform server.

## What this MVP is

This is a **control-plane MVP** for managed child development workspaces. It
lets a parent create a workspace record for a child, tune a versioned policy,
review outward actions and content observations, inspect deterministic package
gate decisions, manage project network grants, see a signed append-only audit
record, and read a grounded activity summary in three presentation modes.

The control plane records **desired state** and policy. It does **not** launch
containers, implement OS isolation, or run untrusted code. A separate local
workspace supervisor (not part of this MVP) is responsible for actual
containment, guest images, network enforcement and scanning. The catalogue
entries in `src/workspaces/catalog.py` are **profile references**, not signed
runnable images. They have no image URLs.

Do not describe any software, download or piece of content as "safe". Scanning
finds known issues only; containment comes from the isolation boundary a real
supervisor would enforce. The MVP UI and summaries use this wording
deliberately.

## What is included

| Area | Implementation |
| --- | --- |
| Workspace records and lifecycle | `Workspace` plus desired state, observed state, desired revision, pending action, soft delete and supervisor metadata |
| Versioned policy | Immutable `WorkspacePolicyVersion` rows, partial patches, previews with plain-language effects, optimistic version checks, rollback as a new version |
| Fixed isolation boundary | Boundary fields are rejected as policy settings if edited through any supported path; hardware access stays blocked in normal workspaces |
| Package gate policy | Deterministic verdicts for npm, PyPI and apt reports, inventory, cached checked artifacts, vulnerable warnings with fixed-version suggestions and rescan advisories; no parent adjudication |
| Review and content gates | Deterministic static analysis of requested outward actions, evidence-linked findings, learning redirect to Security Lab, parent resolution only for content observations, child annotations that never override an outcome |
| Project network grants | Public-hostname validation only, protocol allow-list, bounded expiry, rate limit metadata, activation on allowed requests, revocation and audit events |
| Audit record | Control-plane append-only events and Ed25519-signed, hash-chained supervisor batches with sequence continuity checks and clock-skew recording |
| Deterministic summary | Automatic, guided and technical presentations derived only from recorded events; no AI model is called or required |
| Supervisor API | Bearer workspace-token API for state, signing key, signed audit batches, package reports, review requests, child annotations and active grant polling |
| Parent API and UI | Session-authenticated API and SPA pages at `/workspaces` and `/workspaces/<workspace-id>`, with sidebar navigation and English i18n keys |
| Manual test harness | `server/scripts/workspace_simulator.py` exercises the supervisor API end to end without claiming to provide isolation |

Default product choices used for the MVP:

- Local-first server device deployment; no cloud dependency.
- Default presentation mode: `automatic`.
- Default content age profile: `eight12`; options are `under8`, `eight12`, `teen`.
- Default blocked content categories: sexual content, graphic violence and
  encouragement of self-harm. Hateful targeting and substance promotion can be
  added in policy.
- Initial package ecosystems: npm, PyPI and apt (reported by the gate).
- No AI provider is needed. Summaries are template-generated from events and
  cite event ids; AI can be added later strictly as a grounded presentation
  layer, never as the source of truth or an actor.

## What this MVP is not

The following remain outside the implemented scope and must not be claimed as
delivered:

- **Shared-UID container prototype and polling limits.** The local container
  supervisor (`platform/supervisor/`) runs a pinned local image with rootless
  Podman, `--pull=never`, read-only rootfs, dropped capabilities,
  `no-new-privileges`, `seccomp=default`, resource limits and `--network=none`.
  Container workspaces still share the supervisor host UID. Disk usage and
  session limits are enforced on each polling cycle, not by a kernel quota or
  systemd scope timer; dedicated per-workspace host identities are not yet
  implemented.
- **OS network namespace enforcement exists but container routing is not
  wired end to end.** `platform/net_enforce` creates a rootless user+network
  namespace with default-drop nftables rules (loopback, established traffic,
  allowed gateway TCP ports and DNS only), attaches `pasta` and maps host
  loopback to `10.0.2.2`. The supervisor can prepare and clean this namespace,
  but rootless Podman 6.2.1 on this host cannot join the sibling namespace
  path (`--network=ns:/proc/<pid>/ns/net` fails with permission denied). The
  supervisor fails closed instead of falling back to host networking;
  containers remain on `--network=none` in that situation. Gateway policy sync
  and audit forwarding remain wired for configured loopback gateways.
- **VM/KVM runtime exists; desktop guest and executed Windows runtime do not.**
  `platform/vm_runtime` provides a KVM/QEMU lifecycle adapter (tested with a
  real blank qcow2 disk: running → paused → running → stopped → removed) and
  the supervisor accepts `security-lab` only with a signed VM image catalogue
  (`guardian-workspace-vm-image-catalogue-v1`). No desktop guest image, 9p
  service units, GPU/USB research profile or VNC-authenticated display exists.
  `platform/windows_supervisor` provides WSL2/Hyper-V runtime adapters and
  reconciliation with fake-runner tests on Linux only; no actual Windows host
  execution has been verified.
- **No production package feeds or scanners.** The package gate has pluggable
  scanner/feed seams with fail-closed defaults and only a deterministic local
  feed fixture; there is no bundled malware/vulnerability feed, TUF metadata,
  apt repository proxy, real OS package scanner, or registry blob provenance
  pipeline. Direct registry egress is blocked by policy/gateway routing, not by
  host firewall enforcement.
- **No shipped signed images or installed-image fetch.** The image pipeline
  validates strict recipes, builds pinned local tags with fixed rootless Podman
  flags, emits deterministic declared-input SBOMs and signs a catalogue
  compatible with the supervisor. It does not download/build real guest
  desktop binaries, and `--pull=never` means operators must pre-load images.
- **No bundled AI provider or automatic punishment.** Deterministic summaries
  are default; an optional grounded AI provider seam is validated and falls
  back to deterministic text on any error or unsupported claim. Review runner
  contextual notes are templates/validated providers and advisory only.
- **Supervisor token rotation is API-only.** Creating a workspace issues a
  one-time token; `POST /api/workspaces/<ref>/supervisor-token/rotate` issues a
  new one and invalidates the old token, but the parent UI has no rotation
  control yet.
- **No remote desktop/display transport.** The child viewer is a local web
  shell that reads a narrow supervisor projection and submits annotations; it
  is not a browser/desktop streaming viewer.
- **No scheduled snapshot policy, retention pruning worker, or automatic
  backup/restore UI.** Snapshots are created on stop, limit stop and reset, and
  used for crash recovery.

## Additional local components

The control-plane MVP is accompanied by separate local packages on the same
`feat/guardian-workspaces` branch (each has its own README and test suite):

| Package | What it does | Main honest limitation |
| --- | --- | --- |
| `platform/supervisor` | Reconciles workspace desired state through a fixed rootless Podman adapter; signed image catalogue; disk/session limit stops; symlink-safe snapshots and crash recovery; SQLite audit queue with Ed25519 chained batches; offline cached policy; loopback gateway policy sync and audit forwarding; `--preflight` readiness checks | Shared host UID; container has `--network=none`; no embedded package/review queue |
| `platform/images` | Strict declarative recipe validation, fixed `podman build` flags, deterministic declared-input SBOMs, Ed25519 signed image catalogue compatible with the supervisor, CLI | No real OCI guest images or layer provenance; fake-runner tests |
| `platform/gateway` | Separate web/package/project forward-proxy lanes, destination validation/resolution, private/metadata blocking, opaque CONNECT without TLS interception, grant expiry/rate limits, loopback admin API, append-only SQLite audit | No OS-level redirection, DNS listener, UDP/IPv6 or package scanning |
| `platform/package_gate` | Pull-through PyPI PEP 503 and npm metadata/tarball gate, HMAC rewrite URLs, quarantine/cache integrity, scanner/feed seams fail closed, malicious hard block without cache, vulnerable warnings with remediation and no substitution, rescans, SQLite inventory/SBOM/events, reporting bridge into control-plane package decisions | Development feeds/scanners only; no apt, TUF, direct URL/Git support, or production feeds |
| `platform/review_runner` | Disposable project snapshots/manifests/diffs, one allow-listed `python3` command in a rootless container with `--network=none`, bounded output/timeout, deterministic observations and grounded template contextual notes/teaching matcher | Prototype, not VM/malware scanner; lexical indicators only; not wired into the supervisor daemon |
| `platform/viewer` | Loopback child web shell: one-time token exchange to HttpOnly cookie, projected review/evidence/annotations/activity API, CSRF header check for notes; no admin/override routes | Local web shell, not desktop/browser streaming |
| `platform/transfer` | Import/export mediary with safe path normalization and size caps, no-overwrite writes, pre-export `export_file` review gate, pending retry, binary fail-closed handling, SQLite events, CLI | Service/CLI only, no sync daemon/UI; transfer audit is not yet signed into batches |
| Server `ai_summary.py` | Optional grounded AI summary provider seam with strict claim/evidence validation, prompt-version tag and deterministic fallback | Default provider is deterministic; no bundled model |
| Server `policy.resolve_policy` | Layered household → child → workspace → project merge helper | Household/child layer persistence and admin UI are not implemented |

The supervisor `network_runtime_label` reports `gateway-configured` when a
loopback gateway admin is wired; this means policy sync and audit forwarding,
not that workspace network traffic is routed through the gateway.
`tests/test_workspace_supervisor_integration.py` runs the live Flask API with
real supervisor, viewer, transfer mediary, package-gate reporting and gateway
components over loopback HTTP.

## Architecture in the platform server

New server modules:

- `src/workspaces/errors.py` — user-presentable error types and HTTP status mapping.
- `src/workspaces/security.py` — canonical JSON, hashing, UTC helpers,
  supervisor tokens, Ed25519 key/signature helpers.
- `src/workspaces/catalog.py` — profile references for `starter` and
  `security-lab`.
- `src/workspaces/policy.py` — default policy, validation, fixed boundary
  checks, layered policy resolution, previews and effect text.
- `src/workspaces/audit.py` — platform append helper, signed batch ingestion,
  event/batch serialization, deterministic mode-aware summaries.
- `src/workspaces/packages.py` — package gate policy and inventory decisions.
- `src/workspaces/review.py` — static review rules, destination/protocol
  validation, grants, resolution and annotations.
- `src/workspaces/service.py` — workspace creation, lifecycle, policy versions,
  supervisor auth/key/state reporting and bootstrap.
- `src/models/workspace.py` — nine SQLAlchemy models; migration
  `migrations/versions/y5z0a1b2c3d4_add_workspaces.py`.
- `src/blueprints/api/workspaces.py` — parent session API.
- `src/blueprints/api/workspace_supervisor.py` — supervisor Bearer API
  (CSRF-exempt because it does not use browser session auth).
- `src/blueprints/ui/workspaces.py` and `src/common/spa_view_builders.py` —
  SPA routes/builders for `/workspaces` and `/workspaces/<workspace_ref>`.
- `templates/workspaces.html`, `templates/workspace_detail.html`,
  `static/js/guardian-workspaces.js`, `static/css/guardian-workspaces.css` —
  parent UI.
- `scripts/workspace_simulator.py` — manual supervisor test harness.
- `tests/test_workspaces_*.py` and `tests/workspace_test_utils.py` — automated
  tests.
- `supervisor/guardian_supervisor/` — separate local supervisor core:
  configuration, pinned local image catalogue, symlink-safe workspace paths,
  fixed rootless Podman runtime adapter, SQLite audit queue with Ed25519
  batches, supervisor HTTP client and reconciliation loop.
- `supervisor/systemd/` — sample user systemd unit.
- `tests/test_workspace_supervisor_integration.py` — live HTTP integration test
  between the supervisor core and the Flask supervisor API.

The platform server dependency `cryptography>=42.0.0` was added to
`server/requirements.txt`. English translation keys for the new UI were added
to the sibling `translations` repository on its own
`feat/guardian-workspaces` branch.

## Control-plane policy model

One policy model is shared by all presentations. `presentation_mode` only
changes how findings and summaries are written for the parent; it never widens
the isolation boundary or skips a gate.

Editable settings:

- `presentation_mode`: `automatic`, `guided`, `technical`.
- `packages.allow_unscanned`: allow unscanned downloads with an explicit
  `unscanned` label, or block them.
- `network.web_enabled`, `network.allow_project_grants`.
- `review.external_actions.export_file`, `.share`, `.publish`,
  `.project_network_grant`: each may be `review` or `blocked`. There is no
  setting that lets an outward action bypass review.
- `review.external_actions.hardware_access`: fixed to
  `blocked_in_normal_workspace`. GPU/USB/host hardware requires a separately
  named VM/research profile with explicit grants; it cannot be enabled by
  editing normal workspace policy.
- `content.age_profile` and `content.blocked_categories`.
- `audit.retention_days` (7–365).
- Quotas: `cpu_cores` (1–4), `memory_mb` (512–8192), `disk_mb`
  (512–51200), `session_minutes` (15–480).
- `updates.channel`: `stable` only in this MVP.

Fixed isolation boundary fields (host home mount, host devices, container
socket, LAN, metadata access, direct registry egress, package gate requirement,
GPU, USB, privilege escalation, raw sockets, nested virtualisation, public
network bypass) are **not** policy settings. Submitting any boundary-shaped
key raises `PolicyBoundaryError` with code `isolation_boundary_fixed`, even
when the value would appear to restrict access. Widening the boundary requires
requiring a different named profile; it is never a policy patch.

Policy version behavior:

- Creating a workspace stores version 1.
- Applying a patch normalizes against the current settings and creates the next
  immutable version only when something changed.
- `expected_version` enables optimistic concurrency; stale writes return 409
  `policy_version_conflict` with the current version.
- Rollback creates a new version with `source='rollback'` and
  `rolled_back_from_version` set to the target; history is never rewritten.

## Package gate behavior

Supervisor reports are normalized and decided deterministically by policy.
There is no parent approval, allowlist or override endpoint for malicious
package findings.

| Report condition | Verdict | Behavior |
| --- | --- | --- |
| Malicious package findings | `blocked` | Hard blocked (`malicious_package`) regardless of `allow_unscanned`; existing inventory marked `malicious`; not removed by the control plane |
| Missing artifact digest | `held` | New artifacts held (`missing_artifact_digest`) |
| Signature not verified | `held` | New artifacts held (`signature_not_verified`) |
| Scan `failed` / `pending`, new artifact | `held` | New artifacts held; cached checked artifacts can still be used |
| Scan `failed` / `pending` / other incomplete with matching cached artifact | prior runnable verdict | `reason_code='cached_prior_scan'`; prior warnings or `unscanned` label are retained; digest, version, ecosystem and name must match |
| Scan `not_scanned` | `unscanned` or `blocked` | `unscanned` only when `allow_unscanned` is true, otherwise `unscanned_blocked` |
| Completed scan, unverified source | `unscanned` or `blocked` | Labelled unscanned when allowed, otherwise `unverified_source_blocked` |
| Known vulnerabilities | `allowed_with_warning` | Allowed inside the workspace only; explanation and remediation suggest fixed versions (`upgrade_available`) or say no fix was reported; `automatic_substitution` is always false; requested version is unchanged |
| No known issues | `allowed` | Wording says known issues only and is not a guarantee |
| Rescan advisory | `allowed_with_warning` | Updates inventory status to `vulnerable` and adds a new decision/audit event; does not uninstall |

Inventory status values are `checked`, `vulnerable`, `unscanned` and
`malicious`. Each new decision writes a `package` audit event with origin
`gate`. Repeated `request_id` values are idempotent and return the original
decision without adding events.

## Review, content and grants

`analyze_project` returns deterministic, evidence-linked findings. Rules
require multiple independent signals for behaviour findings; findings include
`path`, `line` and a `snippet` in `evidence`. Implemented high-confidence
behaviour patterns include credential-path access combined with egress,
walk/encrypt/destructive combinations, decoded dynamic execution, socket plus
shell execution, and external password-collecting forms.

- Inside the workspace, children can experiment; only outward actions
  (`export_file`, `share`, `publish`, `project_network_grant`,
  `hardware_access`) are gated.
- Behaviour findings block the requested outward action and record
  `blocked`; there is no automatic deletion, account action, punishment or
  accusation.
- Content matches in categories blocked by policy become content findings.
  The review status is `needs_parent_review` with outcome `blocked`; a
  `safety_concern` event is written per content finding. Matching categories
  that are not blocked become `content_observations` in the review context
  instead of blocking.
- Parent resolution (`resolve_review`) applies only to
  `needs_parent_review`: `allow` sets status/outcome to `allowed`, and for a
  pending project network grant also creates the grant; `keep_paused` sets
  `kept_paused`/`blocked`. Resolution is one-time and writes a `review.resolve`
  event with the parent note. Clean, blocked, held and learning reviews cannot
  be resolved.
- Child or parent annotations are untrusted notes stored alongside the review
  and audit trail. They can never change status, outcome, findings or summary.
- A localhost-only practice project without findings becomes
  `learning_exercise`/`redirected`, with a `learning_exercise` audit event and
  a suggestion to use the separately named `security-lab` profile.
- Incomplete analysis (truncation over 200 files, 200,000 chars/file or
  512,000 chars total, or `analysis_complete=false`) produces `held`/`blocked`
  with `static_analysis_incomplete`. Cached package decisions are unaffected.
- Missing or invalid analysis context is held; no silent fallback to allowing.

Project network grants:

- Accept public DNS hostnames only. IP addresses, localhost, `.local`,
  `.internal`, `.lan`, `.home`, `.corp`, `.intranet`, `.home.arpa`,
  wildcards, credentials, paths in bare hostnames and malformed URLs are
  rejected with specific validation errors.
- Protocols: `https`, `http`, `git`, `ssh`, `websocket`; default `https`.
- Expiry: 5 to 43,200 minutes (default 1,440); grants record a 30 requests per
  minute limit metadata value.
- An allowed clean request activates a `WorkspaceNetworkGrant` linked to the
  review and writes a `network_grant` audit event. Revocation is idempotent and
  writes `network_grant_revoked`.
- `network.allow_project_grants=false` makes requests `not_allowed`/`blocked`
  before analysis; no grant is created.

## Audit record and summaries

There are two sources of append-only rows:

1. **Control-plane events** written by `append_platform_event` (origin
   `guardian`, `gate` or `review`). They are unsequenced relative to supervisor
   events and have no signature. Examples: workspace creation, policy updates,
   package decisions, review outcomes, grant activation/revocation,
   annotations, lifecycle requests and supervisor state/key registration.
2. **Supervisor batches** submitted to
   `POST /api/workspaces/supervisor/<workspace_ref>/audit-batches`.

A supervisor batch is rejected unless a signing key is registered first with
`POST .../signing-key` (`key_id` plus raw 32-byte Ed25519 public key in
base64). Batch format:

```json
{
  "batch_id": "sim-batch-...",
  "key_id": "sim-key-1",
  "events": [
    {
      "event_id": "sim-...-1",
      "sequence": 1,
      "occurred_at": "2026-12-23T19:00:00Z",
      "event_type": "lifecycle",
      "actor": "supervisor",
      "action": "supervisor.preflight",
      "target": "ws_...",
      "outcome": "recorded",
      "policy_version": 1,
      "rule_id": null,
      "data": {},
      "prev_hash": "0000...0000",
      "hash": "<sha256 of canonical event fields including prev_hash>"
    }
  ],
  "signature": "<base64 Ed25519 signature>"
}
```

- Event hash: SHA-256 of canonical JSON (`sort_keys=True`, compact
  separators) of `event_id`, `sequence`, `occurred_at`, `event_type`, `actor`,
  `action`, `target`, `outcome`, `policy_version`, `rule_id`, `data` and
  `prev_hash`. `isoformat_z` normalizes timestamps.
- `prev_hash` of the first event in the workspace's history must be 64 zeroes,
  then each event chains to the previous event's hash across batches.
- Sequences must be consecutive within a batch and must start at
  `last_audit_sequence + 1`; gaps or out-of-order events return 409.
- The signature covers canonical JSON of `workspace_public_id`, `batch_id`,
  `key_id`, `prev_hash` (the previous batch hash, or 64 zeroes for the first
  batch), and each event with its `hash`. Signatures are verified against the
  registered key and the batch id/key id must match.
- Exact replay of the same batch returns `duplicate: true` with 200 and adds
  nothing. A conflicting payload for the same batch id, or reused event ids,
  returns 409.
- Events occurring more than 15 minutes before or after server receive time are
  stored with `clock_skew_seconds` populated.
- The child viewer is intended to read the same record and submit annotations
  through the supervisor; annotations are stored rows, never edits of existing
  audit rows. No update or delete helper exists for audit events or batches.

Deterministic summaries (`GET .../summary?mode=automatic|guided|technical&days=N`)
are template-generated from the workspace's events within the window. Every
summary line has `kind`, `text` and `evidence` event ids. Automatic mode uses
plain concise wording, guided explains what was blocked and why a parent is
being asked, technical mode includes counts, reasons and an evidence-chain
fact block. Guarantees state that AI is not used, scanning detects known issues
only, and containment comes from the isolation boundary. Empty summaries
explicitly say that absence of events is not proof of safety.

## Parent API summary

All parent endpoints require a logged-in parent session and enforce child
access; mutations require `can_manage_policies`. Cross-household access returns
403. List endpoints only return workspaces belonging to accessible children.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/workspaces/profiles` | Profiles, fixed boundary, boundary note |
| GET | `/api/workspaces` | List accessible workspaces (`managed_user_id`, `include_deleted`) |
| POST | `/api/workspaces` | Create workspace; returns one-time `supervisor_token` |
| GET | `/api/workspaces/<ref>` | Detail with policy, versions, summary, categories |
| PATCH | `/api/workspaces/<ref>` | Rename |
| POST | `/api/workspaces/<ref>/supervisor-token/rotate` | Issue a new one-time supervisor token and invalidate the old token |
| POST | `/api/workspaces/<ref>/policy/preview` | Preview patch and plain-language effects |
| PUT/POST | `/api/workspaces/<ref>/policy` | Apply policy version (`expected_version` optional) |
| GET | `/api/workspaces/<ref>/policy/versions` | Version history |
| POST | `/api/workspaces/<ref>/policy/rollback` | Roll back to target version as a new version |
| POST | `/api/workspaces/<ref>/lifecycle` | `launch`, `pause`, `stop`, `reset_tools`, `reset_clean`, `delete` |
| GET | `/api/workspaces/<ref>/packages` | Package decisions and inventory (read-only; `parent_adjudication: false`) |
| GET | `/api/workspaces/<ref>/reviews` | Review list (`status`, `limit`) |
| GET | `/api/workspaces/<ref>/reviews/<review_ref>` | Review detail (id or request id) |
| POST | `/api/workspaces/<ref>/reviews/<review_ref>/resolve` | Parent content decision |
| POST | `/api/workspaces/<ref>/reviews/<review_ref>/annotations` | Parent note |
| GET | `/api/workspaces/<ref>/network-grants` | Grants (`include_revoked`) |
| POST | `/api/workspaces/<ref>/network-grants/<grant_id>/revoke` | Revoke grant |
| GET | `/api/workspaces/<ref>/audit` | Events, batches, last sequence/hash |
| GET | `/api/workspaces/<ref>/summary` | Mode-aware deterministic summary |

Supervisor endpoints accept `Authorization: Bearer <supervisor_token>` only;
failure returns a generic 401. They cannot call parent endpoints or resolve
reviews.

| Method | Path | Purpose |
| --- | --- | --- |
| GET/POST | `/api/workspaces/supervisor/<ref>/state` | Bootstrap/poll and report observed state/revision |
| GET/POST | `/api/workspaces/supervisor/<ref>/signing-key` | Key status and one-time key registration |
| POST | `/api/workspaces/supervisor/<ref>/audit-batches` | Submit signed audit batch |
| GET | `/api/workspaces/supervisor/<ref>/audit` | Same append-only events for the child viewer |
| POST | `/api/workspaces/supervisor/<ref>/package-reports` | Submit package gate report |
| GET/POST | `/api/workspaces/supervisor/<ref>/reviews` | List/submit outward action review requests |
| GET | `/api/workspaces/supervisor/<ref>/reviews/<ref>` | Review detail |
| POST | `/api/workspaces/supervisor/<ref>/reviews/<ref>/annotations` | Child note (`author` forced to `child`) |
| GET | `/api/workspaces/supervisor/<ref>/network-grants` | Active, unexpired grants |

## UI

- `/workspaces` — sidebar entry; create form (child, name, profile, starting
  presentation mode, optional policy note) and workspace cards. Creating shows
  the one-time supervisor token with a copy button and a link to the detail
  page.
- `/workspaces/<workspace-id>` — defaults to a calm overview: plain-language
  state, one primary pause/resume action, a “Needs your attention” card only
  when a content review is waiting, and recent deterministic activity. Technical
  metadata and the full audit record sit behind disclosures. **Show advanced
  controls** reveals the policy editor with preview/apply/history/rollback and
  fixed boundary display, read-only package decisions and inventory, review
  cards with evidence and child annotations, network grants with revoke, the
  automatic/guided/technical summary switch and full audit log.
- The detail page embeds initial workspace JSON server-side (`#workspace-initial-data`).
  The list fetches `/api/workspaces` client-side. Both pages require a logged-in
  parent; inaccessible workspaces return 403 and unknown ids return 404.
- Translations on `translations` branch `feat/guardian-workspaces`:
  `nav.workspaces`, `pages.workspaces.*` and `js.workspaces.*` in
  `i18n/en/server.yaml`.

## Running tests and checks

From `platform/server`:

```bash
TESTING=True ./.venv/bin/python -m pytest -q tests/test_workspaces_core.py \
  tests/test_workspaces_packages.py tests/test_workspaces_audit.py \
  tests/test_workspaces_reviews.py tests/test_workspaces_api.py \
  tests/test_workspaces_simulator.py
```

Run the full server suite before review:

```bash
TESTING=True ./.venv/bin/python -m pytest -q -n auto
```

Migration smoke check on a temporary SQLite database:

```bash
DATABASE_URL=sqlite:////tmp/opencode/guardian_mig.db TESTING=True FLASK_APP=app.py \
  ./.venv/bin/flask db upgrade
DATABASE_URL=sqlite:////tmp/opencode/guardian_mig.db TESTING=True FLASK_APP=app.py \
  ./.venv/bin/flask db downgrade x4y9z0a1b2c3
DATABASE_URL=sqlite:////tmp/opencode/guardian_mig.db TESTING=True FLASK_APP=app.py \
  ./.venv/bin/flask db upgrade
```

Automated workspace coverage includes policy boundary rejection, versioning and
rollback, token hashing/authentication/rotation, lifecycle state transitions,
all package verdicts and cache/rescan paths, all static review rules, content
observation versus parent-review behavior, grant destination/protocol/expiry
validation, audit batch signatures/chains/replay/tamper/gaps/clock skew,
deterministic summaries, grounded AI fallback, API authorization and tenant
isolation, supervisor cross-workspace isolation, SPA page/fragment rendering,
and simulator batch construction.

Observed full-suite result in this environment (Python 3.15.3, split sibling
repositories) after excluding one pre-existing hanging async test:

```bash
cd platform/server
TESTING=True ./.venv/bin/python -m pytest -q -n 4 --disable-warnings \
  -k 'not test_run_async_with_gevent_and_background_loop' tests/
# 1 failed, 938 passed (19.89s)
```

The one failure is the pre-existing
`tests/test_i18n_check_usage.py::test_manage_cli_check_usage`, which expects a
canonical catalog at `platform/i18n/en/server.yaml`; this checkout uses the
sibling `translations` repository instead. The excluded
`tests/test_asyncio_sync.py::test_run_async_with_gevent_and_background_loop`
hangs in this environment. Neither is part of the workspace implementation.

All 293 server workspace/API/integration tests pass. The separate local
packages have 494 passing tests:

```bash
cd platform
PYTHONPATH=supervisor ./server/.venv/bin/python -m pytest -q supervisor/tests
PYTHONPATH=gateway ./server/.venv/bin/python -m pytest -q gateway/tests
PYTHONPATH=package_gate ./server/.venv/bin/python -m pytest -q package_gate/tests
PYTHONPATH=viewer ./server/.venv/bin/python -m pytest -q viewer/tests
PYTHONPATH=transfer ./server/.venv/bin/python -m pytest -q transfer/tests
PYTHONPATH=review_runner ./server/.venv/bin/python -m pytest -q review_runner/tests
PYTHONPATH=images ./server/.venv/bin/python -m pytest -q images/tests
PYTHONPATH=supervisor ./server/.venv/bin/python -m pytest -q \
  server/tests/test_workspace_supervisor_integration.py
# supervisor 54, gateway 177, package_gate 23, viewer 37, transfer 28,
# review_runner 91, images 84; live integration file 5
```

## Manual test flow

1. Start the server with a migrated database.
2. Log in as a parent, open **Workspaces** in the sidebar, and create a
   workspace for a child. Copy the one-time supervisor token and the workspace
   id from the page URL.
3. Run the simulator against the local server:

   ```bash
   cd platform/server
   ./.venv/bin/python scripts/workspace_simulator.py \
     --base-url http://127.0.0.1:5000 \
     --workspace ws_xxxxxxxxxxxx \
     --token gws_sup_xxxxxxxx \
     --key-file /tmp/opencode/workspace-sim-key.pem
   ```

   The simulator prints the demo requests it creates. It reports observed
   state, registers an Ed25519 signing key (stored only in local key file),
   submits clean/vulnerable/malicious/unscanned package reports, submits clean,
   content-pending and network-grant review requests, adds a child annotation
   to the content-pending review, and submits a signed, chained audit batch.
   It does **not** launch a container or provide isolation.

4. Refresh the workspace detail page: inspect package verdicts (malicious
   blocked, vulnerable warning with suggested version, unscanned labelled),
   the pending content review with child note, the active network grant, the
   audit events including the signed supervisor batch, and switch summary
   modes.
5. Test a parent decision on the pending content review (allow or keep paused),
   revoke the network grant, change presentation policy and preview/apply,
   roll back a version, and create a second workspace to test isolation.
6. Re-run the simulator with the same `--key-file` and a fresh `--run-id` to
   verify batch sequence continuation and key reuse.

## Live end-to-end verification

A full live exercise was run on this Linux host with real rootless Podman
6.2.1, a real migrated SQLite database and Flask HTTP server, a real child
viewer and transfer gate, live loopback gateway/package-gate sockets, and a
real Python 3.12 Alpine container for both the workspace supervisor and the
review runner (SELinux enforcing). The 20-step flow passed:

1. Migrate a fresh SQLite database with Alembic and seed a parent/child family.
2. Log in over HTTP with CSRF and verify the parent workspace SPA pages.
3. Create a workspace through the parent API and rotate the supervisor token
   (old token rejected, new token accepted).
4. Preview, apply, boundary-reject and roll back policy versions.
5. Run the real signed image build (`guardian-images build`) against Podman and
   sign the resulting local image catalogue; preflight passes.
6. Launch the real rootless workspace container through the supervisor; verify
   the gateway proxy denies a private destination.
7. Run the review runner in a real disposable rootless container against a
   SELinux-labeled workspace copy.
8. Exercise transfer import, clean export, content-paused export and
   behavior-blocked export; annotate as child in the live viewer; resolve as
   parent; retry the gated export successfully.
9. Submit a project network grant, confirm the supervisor syncs it into the
   live gateway policy and forwards gateway audit events into signed control-
   plane audit batches; revoke the grant and confirm removal.
10. Exercise the live package gate proxy against a fake PyPI upstream: clean
    package allowed then served from cache, malicious package hard-blocked,
    feed rescan yields an advisory warning with suggested fixed version and
    no uninstall/substitution; sync decisions to the control plane.
11. Run pause, launch, stop, launch, reset-tools and reset-clean against the
    real container runtime; verify signed supervisor audit chain, deterministic
    summaries, grounded-AI fallback and SPA fragments.
12. Delete the workspace and confirm its container is removed.

Two real host-compatibility bugs were found and fixed during this exercise:

- The image builder passed `--userns=keep-id` to rootless `podman build`;
  Podman 6.2.1 rejects that container-run flag for builds, so it was removed
  from the fixed build flags (rootless builds already use the caller's user
  namespace) with a regression test.
- Review-runner bind mounts lacked the `:rw,Z` private SELinux label option
  and failed with `Permission denied` on enforcing SELinux hosts; tests now
  assert the label option.

Not covered by this historical live run: printing to the gateway from inside
the actual workspace container (containers still use `--network=none`;
gateway policy and audit sync are tested over live loopback sockets), KVM/VM
desktop profiles, a real desktop guest image, real malware scanners/advisory
feeds, and Windows execution. Subsequent component tests cover the KVM/QEMU
blank-disk lifecycle, real rootless nftables/pasta namespace enforcement, the
review worker, and Windows fake-runner logic, but not a live Windows host or
desktop guest.

## Child and parent experience increment

The following experience features are implemented on the same branch:

- **Household and child policy layers:** persisted partial layers inherited in
  the order household → child → workspace overrides → project, with preview,
  optimistic version checks, effective-policy resolution, deletion to inherit,
  and parent API/UI editors. Workspace policy versions keep their effective
  snapshot and explicit overrides; rollback restores the target override layer.
- **Scheduled and on-demand backups UX:** policy gains `backups`
  (`enabled`, `interval_minutes` 15–1440, `keep` 1–10). The supervisor creates
  scheduled project snapshots, reports snapshot metadata to the signed audit
  record, and processes parent-requested `backup`/`restore` actions from the
  supervisor bootstrap with cached completion retries. The parent detail page
  lists snapshots, actions, schedule and can create backups or restore a
  selected snapshot. Snapshots are local project-file archives only; the
  environment image is recreated and there is no off-device encrypted copy.
- **Security lab provisioning:** the `security-lab` profile has an explicit
  confirmation flow and creates a lab record with synthetic,
  non-routable practice targets and an audit event. The supervisor now accepts
  this profile when configured with a signed VM image catalogue and the KVM/QEMU
  runtime; the lab VM runs with `-nic none`. No desktop guest image or 9p
  service units are supplied yet.
- **Display session and viewer transport:** parent API/UI issues one-time
  `gws_dsp_` tokens; the supervisor API activates them once; the local viewer
  exchanges a token for a loopback WebSocket-to-RFB(VNC) bridge to a configured
  local display port, with a canvas RFB 3.8 client in the child page. This is
  real RFB/WebSocket framing but requires an operator-provided local VNC/RFB
  server and desktop image; it is loopback-only, no TLS, Security None only,
  and has no clipboard/file transfer.
- **Token rotation, policy and presentation controls UI:** the detail page now
  exposes one-time supervisor token rotation, household/child layer editors,
  backup controls and policy backup settings, presentation mode/age/content/
  action/quota controls, and display session controls.
- **API tests:** `tests/test_workspaces_experience.py` adds 77 tests covering
  layers, backups, lab provisioning, display tokens, and authorization/tenant
  isolation.

## Production package supply chain increment

- **Package gate (`platform/package_gate`)** — real TUF Ed25519 verification and repository helpers (root/timestamp/snapshot/targets thresholds, rollup, expiry, root rotation, target hash/length, safe paths and rollback-state guard; no live Guardian feed bundled); fail-closed ClamAV (`clamd` zINSTREAM), external YARA and composite scanner adapters; Debian-style apt pull-through routes `/apt/dists/...` and `/apt/pool/...` with package-index hash/size verification and `.deb` safety inspection; provenance stored in decisions, SBOM/inventory, events, cache findings and admin API; decisions admin endpoint. Apt does not yet perform OpenPGP `Release` verification (use trusted release hashes and/or TUF) and RPM/dnf is not supported.
- **Registry mirror (`platform/registry_mirror`, new package)** — OCI Distribution v2 pull-through subset (`/v2/`, manifests by tag/digest, blobs by digest) with upstream/repository allowlists, bounded redirects/timeouts/body caps, digest and size verification of manifests/config/layers, media-type allowlist, atomic content-addressed cache, quarantine, per-key locks, fail-closed new fetches and cached serving when upstream is down, workspace token hashes, append-only SQLite audit and admin endpoints. Signed `guardian-registry-provenance-v1` sidecar provenance is verified through the Referrers API/admin attach and checks manifest/config/layers/SBOM/base digests. No push/delete/catalog/tag-list/range/token-service, Sigstore/cosign/Notary/transparency-log/revocation or cache GC; integration helpers document gateway `package_mirrors` `/v2`, Docker and containerd mirror config shapes.
- **Images (`platform/images`)** — signed OCI guest bundle packaging/verification/load (`package`, `verify-bundle`, `load-bundle`) with safe OCI archive parsing, canonical Ed25519 manifest and rootless `podman load` digest verification; strict desktop pipeline/staging with curated `starter-desktop` and `security-lab-desktop` recipes, offline staged package artifact validation, fixed `--pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges` builds and deterministic dry-run plans. Curated recipes contain illustrative placeholder base/package digests and must be replaced with verified real payloads; no real desktop image was built or pushed, no VM lab builder is included, and runtime desktop/RFB session orchestration remains host work.
- **Verification** — package_gate 82 passed, images 103 passed, registry_mirror 76 passed; supervisor 74, viewer 83 and server workspace 388 passed alongside them. These suites use injected/fake scanners, local TUF fixtures, fake Podman runners and loopback fake registries; no live external feed, malware daemon, registry or desktop image is bundled.

## Containment, network enforcement, Windows runtime and review pipeline increment

- **VM/KVM runtime (`platform/vm_runtime`, 45 tests):** rootless QMP-controlled
  QEMU/KVM adapter with per-VM qcow2 overlays, fixed argv, no network device,
  loopback-only optional VNC, safe state/PID handling and lifecycle methods.
  Tests include a real QEMU/KVM blank-qcow2 lifecycle on this host. The
  supervisor adds a signed VM image catalogue (`guardian-workspace-vm-image-catalogue-v1`,
  `vm_catalogue` keygen/sign CLI) and selects `kvm-vm` for `security-lab` while
  preserving the rootless Podman path for `starter`; limits, snapshots,
  backups, crash recovery, audit and gateway sync run across both runtimes.
- **Network enforcement (`platform/net_enforce`, 46 tests):** rootless
  user+network namespace + nftables + pasta enforcer verified on this host:
  default drop, loopback, established traffic, configured gateway TCP ports and
  DNS only; host loopback is mapped to `10.0.2.2`. Supervisor integration
  prepares/cleans namespaces and fails closed when Podman cannot join them.
  Container traffic routing through the gateway remains unverified on rootless
  Podman 6.2.1 because namespace join is denied; no host-network fallback.
- **Windows supervisor (`platform/windows_supervisor`, 51 tests):** WSL2 and
  Hyper-V runtime adapters with fixed argv guards, signed local image catalogue,
  signed bootstrap verification, SQLite audit queue/batches, storage layout,
  limits, reconciliation and Hyper-V PowerShell `-File` control script. Tested
  with fake runners on Linux only; actual Windows/Hyper-V/WSL2 execution is not
  verified, WSL2 still shares its distro capabilities, and Hyper-V project
  sharing/network adapters are intentionally disabled.
- **Review pipeline:** supervisor API stores bounded dynamic-analysis evidence
  from the review runner under `review.dynamic_analysis`, records an audit event
  and displays advisory-only evidence in the parent UI; the review worker
  (`guardian-review-worker`, 108 review_runner tests) submits analysis from a
  local source directory. The disposable runner remains a rootless container
  prototype (not VM/sinkhole) and analysis never changes review outcomes.
- **Verification:** server workspace suites 403 passed; supervisor 99;
  vm_runtime 45; net_enforce 46; windows_supervisor 51; review_runner 108;
  images 103; viewer 83; transfer 28; gateway 177; package_gate 82;
  registry_mirror 76; release check static checks pass with 57 required paths
  and 120 py_compile modules.

## Next steps toward real workspaces

The protocol, verification, packaging, VM/KVM and network-namespace foundations are present. Remaining gaps before real family deployment:

- dedicated per-workspace host identities, kernel/cgroup quotas and systemd scope timers;
- making rootless Podman join the net_enforce namespace (or a verified nsenter/VM wrapper) so container traffic actually reaches only the gateway/package mirror; the current path fails closed;
- operational deployment of a live Guardian-signed TUF feed, clamd/YARA services, Debian OpenPGP Release verification and RPM/dnf support;
- building an actual curated desktop guest image with 9p/RFB service units from real verified pinned bases/packages, and running it through the KVM security-lab runtime;
- executing and validating the Windows supervisor on an actual Windows host (Hyper-V or hardened WSL2);
- independent security review and a controlled family pilot.

## Supervisor hardening and pilot/assurance groundwork

- **Signed policy cache:** control-plane bootstrap responses are Ed25519 signed with a per-instance key (`server/src/workspaces/control_signing.py`); the supervisor can be configured with a trusted key map and verifies live and offline-cached bootstraps, rejecting tampering. Without a trust file, cache verification remains disabled with a preflight warning for development setups.
- **Seccomp and preflight:** workspace containers explicitly request Podman's default seccomp profile (`--security-opt=seccomp=default`); preflight checks host seccomp support and control-plane trust-key validity.
- **Operations and pilot groundwork:** `docs/guardian-workspaces-operations.md` documents deployment, backup/restore, upgrade/rollback, incident and support procedures; `docs/guardian-workspaces-pilot.md` defines staged pilot gates, consent/privacy, metrics, stop conditions and escalation.
- **Release check:** `server/scripts/workspace_release_check.py` verifies boundary-invariant agreement between server and supervisor, migration head, fixed runtime flags, required component surfaces, py_compile and translation presence, with optional full component/workspace pytest execution.

These are groundwork for pilot and assurance; they do not substitute for an independent security review, verified Windows host execution, dedicated per-workspace host identities/quota timers, or an end-to-end Podman-to-net_enforce network path (Podman namespace join currently fails closed).

## Host guard, network namespace container wiring and runtime analyzers increment

This section supersedes older limitation statements above about network namespace joining, per-workspace host guard limits, runtime analyzers and container wiring; earlier sections record the increments as they existed then.

- **Host guard (`platform/host_guard`, optional supervisor integration):** deterministic persistent allocation of per-workspace subordinate UID/GID ranges from `/etc/subuid` and `/etc/subgid`; cgroup v2/systemd user scope lifecycle with CPU/memory/swap/PIDs limits and `RuntimeMaxSec` timer via the systemd backend. Supervisor integration is disabled by default, prepares the guard before launch and fails closed if prepare/attach fails, cleans up across stop/pause/reset/delete/limits/crash recovery, detects expired guard scopes and reports honest `host_guard` fields in supervisor resources. Real-host tests verified systemd scope timer expiry, kernel memory limit enforcement, cgroup attachment and cleanup. Limits: rootless host process UID remains the supervisor user; subordinate ranges are reserved and reported but Podman `--uidmap/--gidmap` and idmapped mounts are not applied, so bind-mounted files remain host-user owned. Direct delegated cgroup backend has no kernel timer. Host guard is optional and disabled by default (`host_guard_enabled=False`).
- **Network namespace container wiring (`platform/net_enforce` + supervisor):** rootless user+net namespace holder starts with subordinate mappings; namespaced launches use a fixed `nsenter --user --net --preserve-credentials unshare --mount --propagation private podman ... --network=host ...` wrapper inside the holder namespace, with private runtime/tmp dirs and sanitized rootless re-exec environment. nftables default-drop inside the namespace allows loopback, established/related, DNS 53 and configured gateway TCP ports through pasta mapped `10.0.2.2`; non-networked workspaces remain `--network=none`. Real-host verification confirmed container netns matches holder, allowed gateway port succeeds and non-allowed/external traffic is dropped. Fail-closed if namespace preparation/join fails; no host-network fallback.
- **Runtime analyzers, sinkhole and VM review backend (`platform/review_runner`):** analyzer version 0.2.0 adds conservative lexical/structural advisory checks for non-loopback network attempts, credential output/transfer patterns, encoded execution/process indicators, mass file deletion/encryption and ransom-note filenames, plus optional age-profile lexical checks with citations. A loopback-only synthetic sinkhole fixture serves fake records with sanitized recording and redaction; the container review runtime does not weaken `--network=none` to reach it. An optional `VMReviewBackend` seam validates qcow2/SHA-256/seed images and uses `vm_runtime` lifecycle; it fails closed without a configured guest runner. All findings remain advisory evidence attached to reviews through the dynamic-analysis endpoint; they never change review outcomes automatically.
- **Verification:** `workspace_release_check.py --skip-tests` passes 7 static checks (63 required paths, 13 boundary invariants, migration `z6a1b2c3d4e5`, runtime flags incl. seccomp default, component surfaces, `py_compile` 123 modules, translations present). Component suites: supervisor 115, host_guard 129 including real-host, net_enforce 46, review_runner 134, vm_runtime 45 (real QEMU/KVM), windows_supervisor 51 (fake-runner Linux tests), server workspace selection 216 passed. Windows execution on an actual Windows host, an installable desktop guest image with guest agent/RFB service units, and independent security review/family pilot remain outstanding.

## Companion worker lifecycle integration

The supervisor can optionally run the local review and package-reporting companions from its online reconciliation loop (disabled by default; configured by operator flags/environment):

- **Package gate reporting:** invokes the package gate SQLite decision sync (`sync_decisions(..., workspace_id=..., limit=100)`) on a bounded interval and records local `companion` audit events for applied/failed runs; tokens are redacted and failures are non-fatal.
- **Review worker:** polls supervisor review records without dynamic analysis (bounded to 200 scanned and 3 processed per tick), runs the fixed allowlisted `python3` script from the workspace project directory with the configured age profile/timeout, and submits advisory analysis evidence through the normal review analysis API. Reviews already carrying dynamic evidence are skipped; a missing/invalid current project script fails closed as non-fatal companion failure.
- **Configuration and preflight:** `GUARDIAN_SUPERVISOR_PACKAGE_REPORTING`, `PACKAGE_GATE_DATA`, `PACKAGE_GATE_WORKSPACE`, `REVIEW_WORKER`, `REVIEW_WORKER_COMMAND`, `REVIEW_WORKER_TIMEOUT`, `REVIEW_WORKER_AGE_PROFILE`, `COMPANION_INTERVAL` (and matching CLI flags); preflight reports disabled companions as warnings and validates configured paths/commands. The supervisor remains offline-safe (companions skip while offline) and never embeds review/package-gate network tokens in audit data.
- **Verification:** supervisor suite 125 passed including new companion tests; release check remains 7/7 static checks. Honest limits: the review worker analyzes the current workspace project directory because control-plane review snapshots are not stored; package-gate and review workers are local companion integrations, not an in-container VM analysis service; the container review prototype is not a VM/sinkhole and Windows execution still requires a Windows host.

## Real guest VM dynamic review and mapped workspace identity increment

- **Real guest VM dynamic review:** `vm_runtime` supports an optional review-only sinkhole network device (`VMSpec.sinkhole_port`) using QEMU `-netdev user,restrict=on,guestfwd=tcp:10.0.2.100:8080-cmd:/usr/bin/nc 127.0.0.1:<port>` so a disposable review VM can reach only the local synthetic sinkhole. `review_runner/guest_agent.py` boots a cloud-init guest with a fixed Python guest agent over a NoCloud seed ISO, mounts project/output shares, runs an allowlisted script with fixed env/timeout/caps, writes bounded result JSON, syncs and powers off; `VMReviewBackend` supports `guest_runner='cloud-init'` + `sinkhole_port`, fails closed on missing/malformed guest results and always stops/removes the VM. Real-host test with the official Alpine 3.21.10 cloud-init qcow2 (scratch only, not committed) passed 2 tests: real KVM boot, script execution, 9p result retrieval, workspace/output diffs, control files absent, sinkhole reachable via guestfwd and external `1.1.1.1` unreachable. Unit suites: vm_runtime 55, review_runner 141 passed + 2 optional real-host tests skipped unless `GUARDIAN_VM_TEST_IMAGE` is set. Limits: Alpine cloud image is non-desktop, caller-supplied qcow2 checked for magic/sha256 (not signed), guest runs as root inside disposable guest, writable 9p shares, not escape-proof/hardened, requires mkisofs/nc/host-loopback sinkhole; sinkhole is opt-in review-only.
- **Mapped workspace identity + cgroup guard:** `host_guard` exports rootless Podman uid/gid map helpers and `/proc/<pid>/status` identity verification; `supervisor/mount_acl.py` synchronizes POSIX ACLs so the supervisor and mapped container UID share project/env files; `PodmanRuntime` uses `--uidmap 0:@<subuid>:<count> --gidmap 0:@<subgid>:<count> --user 0:0` when `--host-guard-identity-mapping` is enabled, preserving container isolation flags, seccomp and enforced netns wrapper; namespaced mapped containers persist private wrapper state so lifecycle commands re-enter the holder user+net namespace; launch/running processes are verified against the allocated subordinate range and fail closed on mismatch. Real-host tests verified workspace process host UID/GID `524288:524288` instead of supervisor `1000:1000`, file ownership/ACL access, direct and netns launches, stop/delete cleanup. Suites: supervisor 135, host_guard 132, net_enforce 46. Limits: rootless idmapped mounts are unavailable on this host (`mount_setattr EPERM`); ACLs can be removed by the container's `chmod`; no Linux account/passwd entry is created; mapped namespaced lifecycle depends on the private wrapper state; VM profiles fail closed if identity mapping is enabled; Podman-under-systemd cgroup nesting is unverified.
