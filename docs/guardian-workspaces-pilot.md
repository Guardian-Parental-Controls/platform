# Guardian Workspaces — family pilot plan and feedback instrument

This plan is for an honest, staged evaluation of the local Linux Guardian
Workspaces MVP. It is **not** a safety certification, and no stage authorizes
claiming that a workspace, package, download or piece of content is "safe" or
that workspaces provide complete isolation. The pilot uses synthetic or
carefully minimized data; the feedback template below does **not** require real
child data.

## Eligibility and prerequisites

Technical prerequisites:

- A local Linux host meeting `docs/guardian-workspaces-operations.md`:
  rootless Podman, cgroup v2, unprivileged user namespaces, Python 3.11+, mode
  `0600` token/key files, and loopback-only service ports.
- Control plane migrated (`flask --app app db upgrade`), supervisor
  `--preflight` passing, a signed local image catalogue with a preloaded local
  image, and `scripts/workspace_release_check.py` passing (or documented
  `--skip-tests` static pass before a technical-only dry run).
- Latest MVP/operations docs and component READMEs reviewed by the operator,
  including the explicit limitations (shared host UID, `--network=none`,
  unwired gateway/package-gate path, no VM runtime, local-only snapshots, RFB
  loopback/no TLS/no clipboard/file transfer, no Windows production support).

Family eligibility:

- Parent/guardian participants can give informed consent for the pilot and
  understand it is an early local evaluation, not a supervised production
  service.
- At least one adult is available to observe sessions and respond to a stop
  condition. Children participate only with age-appropriate explanation that
  this is a test, that reviews are for conversation, and that nothing is
  labelled "safe".
- No expectation of real desktop use in early stages: there is no shipped real
  desktop guest image, and `security-lab` is refused by the container
  supervisor until a VM runtime exists.

## Consent and privacy basics

- Explain in plain language: what the workspace does (managed project/local
  container, policy, package verdicts, review pauses, local snapshots, child
  viewer), what it does not do (no complete isolation, no cloud backup, no
  real malware feed, no full desktop yet), and what data is recorded (audit
  events, review findings/evidence, annotations, package decisions, snapshot
  metadata).
- Obtain parent consent and age-appropriate child assent before any session.
  Participation is voluntary; either can stop at any time without penalty.
- Minimize data: use synthetic projects and test accounts where possible. Do
  not upload real child personal files, real credentials, or sensitive family
  information into a workspace during the pilot. Keep notes free of
  unnecessary identifying details.
- Explain who can see the data: parents see workspace reviews/summaries/audit;
  children see their viewer page, annotations and read-only audit projection;
  operators supporting the pilot see host/service logs and state for
  troubleshooting. Do not publish child data in issue trackers; redact tokens,
  paths and personal content.
- Retention: agree a pilot retention period for DB/state copies and feedback.
  Remember `audit.retention_days` is policy metadata; automatic pruning is not
  implemented, so the operator must manually delete expired pilot copies.
- Review/annotation boundaries: child notes are untrusted records and never
  override an outcome; parent resolution applies only to content reviews
  needing parent review, not malicious package hard blocks or behaviour-blocked
  outward actions. Use findings as conversation starters, not accusations.

## Staged rollout

### Stage 0 — dry run without a real desktop image

Goal: validate control plane, policy, reviews, package verdicts, summaries,
audit display and operator documentation using synthetic data only.

- Use `scripts/workspace_simulator.py` against a migrated local server and/or
  the existing test harness; submit clean/vulnerable/malicious/unscanned
  package reports, clean/content-pending/network-grant reviews, child notes,
  and signed audit batches.
- Verify parent UI creation, policy preview/apply/rollback, layers, backup
  action policy display, grant revoke, display session creation/revocation,
  and summary modes. Do not connect a real child desktop or real family data.
- Gate to exit: no unexplained errors, all release-check static/tests pass,
  operator can explain the limitations above without overclaiming.

### Stage 1 — local technical pilot

Goal: exercise real local components on the host with synthetic projects,
still without claiming isolation or real desktop readiness.

- Start server, supervisor (`--preflight`, signed catalogue with a preloaded
  local test image such as a minimal Python/Alpine image for technical checks),
  gateway/package-gate loopback admin/proxy, registry mirror example config,
  viewer and transfer mediary as applicable.
- Exercise launch/pause/stop/reset/delete, a gated export through transfer,
  package fixture/rescan paths, snapshot create/restore, supervisor token
  rotation, and audit chain inspection. Remember workspace containers still
  have `--network=none`; do not advertise web/package access from inside.
- Record honest gaps encountered; file issues with synthetic repros. Stop and
  escalate if any host/family data exposure, cross-workspace visibility,
  boundary refusal failure, or enforcement gap appears.
- Gate to Stage 2: all known S1/S2 issues resolved or explicitly risk-accepted
  by security review; VM/host network gaps relevant to the planned pilot scope
  are addressed **or** the pilot remains strictly project-only/local with no
  claim of network/VM containment.

### Stage 2 — small family pilot (conditional)

Do **not** start a family pilot until the VM/host network gaps below are
addressed for the intended use, or the scope is explicitly limited and approved
as a non-isolated local project exercise:

- OS-level network namespace/firewall/DNS wiring from workspace containers to
  gateway/package-gate/registry-mirror and configured package clients, replacing
  the current `--network=none` non-routing state when network use is offered;
- a real curated desktop guest image built from verified pinned bases/packages
  and desktop/RFB runtime orchestration, or an explicit decision to keep the
  pilot display-free;
- VM/KVM runtime for `security-lab` if that profile is in scope;
- dedicated per-workspace host identities, kernel/cgroup quotas and enforced
  session timers if containment claims are in scope;
- off-device encrypted backup plan if project loss matters to the family;
- production scanner/feed deployment (clamd/YARA/TUF, apt release integrity) if
  package downloads are in scope;
- release gate passing and incident/support contacts confirmed.

Scope claims allowed during all stages: "early local prototype", "records
policy and review decisions", "runs a pinned local container with fixed
rootless flags and no network", "scans for known issues only", "blocks
outward actions pending review", "local project snapshots only". Scope claims
forbidden: "safe", "completely isolated", "sandboxed against malware",
"parent-proof/child-proof", "network filtered inside the workspace", "backed
up off-device", "supports Windows", "production ready".

## Structured feedback template

Use this template without real child data; replace names/events with synthetic
labels or redacted summaries. Each item: `N/A | 1 (poor) – 5 (good)` plus
notes.

1. **Participant/context:** role (parent/child/operator), stage (0/1/2),
   date, session length, components used, synthetic or redacted project type.
2. **Workspace setup usability (parent):** time to create a workspace, clarity
   of child/profile selection, one-time supervisor token handling, error
   recovery, confidence nothing was exposed.
3. **Child viewer usability (child/parent-assisted):** finding the viewer,
   understanding why something paused, writing a note, seeing audit events,
   calm/accessible tone, confusing labels (list exact labels/screens).
4. **Review friction:** time to understand the review card and evidence,
   clarity of "needs parent review" vs blocked/held, difficulty deciding
   allow/keep paused, clarity that notes do not override outcomes, unwanted
   friction or pressure to rush.
5. **Backup/restore confidence:** finding snapshot list and schedule controls,
   understanding manual backup vs scheduled `policy.backups`, clarity that
   snapshots are local project-only, confidence restoring a chosen snapshot,
   any data loss or confusion.
6. **Display usability/latency (if enabled):** local RFB connection success,
   responsiveness/latency, display size/input issues, missing clipboard/file
   transfer expectations, clarity that display is loopback-only without TLS.
7. **Policy layer clarity:** understanding household → child → workspace →
   project inheritance, preview effects text, expected-version conflicts,
   rollback behavior, editing/deleting a layer to inherit, fixed boundary
   explanation.
8. **Accessibility:** keyboard navigation, focus visibility, contrast, text
   size/plain language, screen-reader labels, mobile/narrow viewport usability,
   age-appropriate wording, any blocking barrier.
9. **Incidents and near misses:** any unexpected host/family file visibility,
   other-workspace data, network attempt result, token/URL sharing, display
   access surprise, export bypass, or false "clean/safe" wording; UTC time,
   workspace id, steps, observed vs expected, evidence preserved.
10. **Feature requests and documentation gaps:** missing controls, confusing
    labels, unsupported workflows, README/runbook errors, setup blockers,
    prioritized by impact.
11. **Overall confidence and stop intent:** comfort continuing, any reason to
    pause the pilot, consent/retention questions.

Operator triage fields: severity S1–S4, component, repro link, follow-up owner,
whether a stop condition was triggered, and security-review escalation status.

## Observation checklist and metrics

Capture per session (without recording unnecessary child content):

- **Time to create workspace:** from start of parent form to visible workspace
  detail and stored one-time token (target: under 3 minutes with docs).
- **Time to understand summary:** from opening automatic/guided summary to
  stating what happened (target: under 2 minutes; record label confusion).
- **Time to decide review:** from review appearing to parent resolution or
  deferral (target: under 5 minutes; record evidence clarity issues).
- **Time to find backup:** from asking "where is the backup?" to opening
  snapshots/schedule controls (target: under 1 minute).
- **Time to recover restore:** from requesting restore to confirming project
  files restored and workspace relaunched (record failures/retries).
- **Blocked malicious packages:** count reported/submitted malicious fixtures
  hard-blocked and not cached; count vulnerable warnings with remediation;
  count unscanned labels; verify zero parent override routes for malicious
  findings.
- **Unsafe exports:** count export requests blocked/pending/held by review;
  verify zero outbox files created for non-allowed outcomes and binary exports
  refused fail-closed.
- **Claims audit:** count user-facing/operator statements or docs in session
  that call something "safe" or claim complete isolation; target is **zero**.
- **Incident/near-miss count:** by severity; every S1/S2 reviewed same day.
- **Accessibility observations:** count of blockers and confusing labels.
- **Operator checklist:** preflight output saved, release check output saved,
  service ports loopback-only, token/key modes verified, audit chain verified,
  backups copied/tested locally, stop conditions reviewed before each session.

## Exit criteria and stop conditions

Exit criteria (pilot considered complete for this stage):

- Planned number of dry-run/technical/family sessions completed with
  informed consent and minimized data.
- Release gate passes; all S1 findings closed; S2 findings closed or formally
  risk-accepted by security review; remaining issues documented with owners.
- Metrics collected for setup, summary, review, backup discovery and restore;
  feedback template triaged into actionable issues.
- Documentation updated for any confusion found; no forbidden "safe"/complete
  isolation claims remain in materials or operator language.
- Final decision recorded: continue to next stage, extend with fixes, or stop;
  data retention/deletion completed per consent agreement.

Stop conditions (pause the pilot immediately and escalate):

- Any suspected **host or family data exposure** (files outside the workspace,
  credentials, other family data, host home/devices/container socket).
- Any **other-workspace visibility** (parent/child/supervisor cross-workspace
  data, audit or review leakage).
- Any **network enforcement gap** (workspace egress despite expected
  `--network=none`, gateway/package-gate reachable unexpectedly, private/LAN/
  metadata access, or operator routing that contradicts documentation).
- Any **unresolved critical incident** (S1) or repeated S2 without a mitigation
  and security-review decision.
- A child or parent withdraws consent or reports distress/pressure; stop
  immediately and follow up supportively.

## Support contacts, escalation and data handling

- Name a pilot coordinator / primary support contact (email/chat) and a backup
  contact before any session; publish response expectations for S1/S2.
- S1: stop services/workspace using the incident checklist in
  `docs/guardian-workspaces-operations.md`, preserve audit/state evidence,
  notify the security review owner immediately, and do not resume until
  reviewed.
- S2: contain/revoke tokens, grants and display sessions, preserve evidence,
  notify pilot coordinator and security review within one business day.
- S3/S4: log in the feedback tracker with synthetic repro; schedule fixes and
  re-test before the next stage.
- Data handling: store feedback and logs in access-controlled locations,
  redact tokens/personal content, never post real child data to public issues,
  and delete pilot data at the agreed retention end or on withdrawal. Use
  synthetic data in all bug reports and regression tests.
