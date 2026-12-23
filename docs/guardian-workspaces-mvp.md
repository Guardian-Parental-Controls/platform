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

The following remain outside this implementation and must not be claimed as
delivered:

- The control-plane MVP itself does not launch containers. A separate
  **local supervisor core** now lives in `platform/supervisor/`: it runs a
  pinned local image with rootless Podman, `--pull=never`, read-only rootfs,
  dropped capabilities, `no-new-privileges`, resource limits and
  `--network=none`. See `supervisor/README.md` for the remaining gaps: it still
  shares the supervisor host UID across workspaces. Disk usage and session
  limits are enforced on each polling cycle, not by a kernel quota or timer;
  the local image catalogue is signature-verified, but registry blob provenance
  remains a release pipeline gate.
- No VM guest image or streaming viewer, GPU/USB research profile, Hyper-V,
  WSL2 or Windows supervisor implementation.
- No real package download proxy, quarantine store, scanner engine, SBOM
  generator or vulnerability feed. The control plane consumes and decides on
  structured reports submitted by a supervisor.
- No gateway, web proxy, DNS filtering, package mirror or LAN isolation. The
  current local supervisor runs containers with no network at all, which holds
  the boundary closed until those services exist.
- No browser viewer for the child, no real workspace file sync/import path.
- No AI summaries, no model provider configuration and no automatic
  punishment, deletion or accusation logic.
- No supervisor token rotation endpoint yet; creating a new workspace issues a
  new one-time token.
- The child's in-workspace viewer is not built here. The supervisor-facing
  annotation and audit endpoints are the intended bridge for that viewer; a
  child sees the same append-only record and can add notes that are stored as
  annotations.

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
rollback, token hashing/authentication, lifecycle state transitions, all
package verdicts and cache/rescan paths, all static review rules, content
observation versus parent-review behavior, grant destination/protocol/expiry
validation, audit batch signatures/chains/replay/tamper/gaps/clock skew,
deterministic summaries, API authorization and tenant isolation, supervisor
cross-workspace isolation, SPA page/fragment rendering, and simulator batch
construction.

Observed full-suite baseline in this environment (Python 3.15.3, split sibling
repositories): `928` tests passed/failed in about 26 seconds after excluding one
pre-existing hanging async test:

```bash
TESTING=True ./.venv/bin/python -m pytest -q -n 4 --disable-warnings \
  -k 'not test_run_async_with_gevent_and_background_loop' tests/
# 1 failed, 927 passed (25.52s)
```

The one failure is the pre-existing
`tests/test_i18n_check_usage.py::test_manage_cli_check_usage`, which expects a
canonical catalog at `platform/i18n/en/server.yaml`; this checkout uses the
sibling `translations` repository instead. The excluded
`tests/test_asyncio_sync.py::test_run_async_with_gevent_and_background_loop`
hangs in this environment. Neither is part of the workspace implementation.
All workspace suites (`283` server tests) pass, along with the new
`test_workspace_supervisor_integration.py` live integration test and the
supervisor core tests in `platform/supervisor/tests` (`31` tests). Run them
with:

```bash
cd platform
PYTHONPATH=supervisor ./server/.venv/bin/python -m pytest -q supervisor/tests
PYTHONPATH=supervisor ./server/.venv/bin/python -m pytest -q \
  server/tests/test_workspace_supervisor_integration.py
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

## Next steps toward real workspaces

The local supervisor reconciliation loop, audit queue and rootless Podman
adapter are now in `platform/supervisor/`. Next implementation increments are:

- per-workspace dedicated host identities and continuous disk/session limits;
- gateway lanes (web, package mirror/gate, project grants) instead of
  `--network=none`;
- signed guest image resolution and a curated guest image with a child viewer;
- connecting the package gate/review services and child annotations to the live
  supervisor;
- high-assurance Linux VM isolation and then Windows (Hyper-V or hardened
  WSL2), as described in `/home/jordanh/.opencode/plan/guardian-workspaces-plan.md`.
