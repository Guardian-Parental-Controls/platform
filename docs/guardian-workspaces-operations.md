# Guardian Workspaces — local operations runbook

This runbook covers a **local Linux deployment** of the components on
`feat/guardian-workspaces`. Passing checks or
`scripts/workspace_release_check.py` is a local MVP readiness gate, **not** a
claim of complete isolation or that any workspace/package/content is "safe".

## Architecture and trust boundaries

| Piece | Role | Trust boundary reality |
| --- | --- | --- |
| Control plane (`platform/server`) | Parent API/UI, policy versions/layers, reviews, package verdict records, signed audit ingestion, deterministic summaries | Parent session auth; supervisor Bearer token per workspace; SQLite/PostgreSQL + local key files |
| Supervisor (`platform/supervisor`) | Polls desired state, runs one pinned local image per workspace via rootless Podman, poll-based quota limits, project snapshots, signed audit queue | Dedicated non-root host user; **workspaces share that host UID** |
| Images (`platform/images`) | Recipe validation, offline pinned rootless build, SBOM, signed OCI bundle and local catalogue | No real desktop/VM image shipped; curated hashes are placeholders |
| Gateway (`platform/gateway`) | Separate `web`/`package`/`project` proxy lanes, destination validation, grants/limits, loopback admin API, SQLite audit | Proxy/policy core only; **not wired into the container network** |
| Package gate (`platform/package_gate`) | Pull-through PyPI/npm/apt gate, quarantine, hashes, scanner/feed seams, cache, inventory/SBOM, reporting bridge | Fail-closed without scanner/feed; no production feed; apt OpenPGP `Release` verification incomplete; no RPM/dnf |
| Registry mirror (`platform/registry_mirror`) | OCI Distribution v2 pull-through mirror with digest and Ed25519 provenance checks, cache/quarantine, admin API | No push/TUF/token service/GC; loopback only |
| Review runner (`platform/review_runner`) | Disposable rootless-container static/dynamic prototype, one allow-listed `python3` command, bounded output, advisory notes | Prototype, not VM/malware sandbox; **not wired into supervisor daemon** |
| Viewer (`platform/viewer`) | Loopback child web shell for reviews/notes/audit plus optional WebSocket→RFB display bridge | Local web shell; RFB loopback-only, no TLS, Security None only, no clipboard/file transfer |
| Transfer (`platform/transfer`) | Import/export mediary with safe paths/caps, pre-export review gate, pending retry, local SQLite events | Service/CLI only; no sync daemon/UI; transfer audit not signed into batches |

What is **not** enforced today:

- **No dedicated per-workspace UID or kernel/VM separation.** Containers run
  under the supervisor's host UID with rootless Podman flags (`--pull=never`,
  `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
  `--network=none`, PID/memory/CPU limits, private project/env bind mounts).
  Disk and session limits are poll-based, not kernel quotas/timers.
- **`--network=none` on workspace containers.** Gateway/package-gate loopback
  listeners exist and the supervisor can sync gateway policy/audit over
  loopback admin HTTP, but host firewall/network namespace/DNS wiring from a
  workspace to those listeners does not exist. Treat network routing as absent.
- **No VM/KVM runtime.** `security-lab` is a VM-only profile reference refused
  by the supervisor/container builder; review runner and image builder use
  rootless containers, not hypervisor isolation.
- **No off-device encrypted backup.** Snapshots are local gzip tar archives of
  `project` files only in the supervisor state directory; no replication,
  encryption, retention worker or off-device copy is built in.
- **Display limits.** RFB goes over a loopback WebSocket without TLS, supports
  Security None only, and has no clipboard/audio/file transfer; the operator
  must supply a local VNC/RFB endpoint and desktop image.
- **No production Windows**, production feed/scanner integration, real desktop
  guest image or bundled AI provider. Direct registry egress is blocked by
  gateway policy/routing, not a host firewall; gateway audit is local SQLite
  with optional supervisor forwarding when a gateway admin is configured.

## Prerequisites

- Linux with rootless **Podman** for a dedicated non-root service user
  (`podman info --format json` reports `rootless: true`), **cgroup v2**
  (`/sys/fs/cgroup/cgroup.controllers` readable), and unprivileged user
  namespaces enabled.
- **Python 3.11+** for Workspace components; server dev setup expects 3.12+.
  `cryptography>=42` is needed by server, supervisor, package gate, images and
  registry mirror. Install with `PYTHONPATH=<component>` as in the READMEs, or
  into a venv from `platform/`: `./server/.venv/bin/pip install -e ./supervisor
  -e ./gateway -e ./package_gate -e ./viewer -e ./transfer -e ./review_runner
  -e ./images -e ./registry_mirror`. Server setup: `./scripts/setup-dev.sh`.
- Never use `sudo`/root for supervisor, image builder, review runner or
  transfer.
- Server env (`.env.example`): `DATABASE_URL` (e.g.
  `sqlite:///../instance/timekpr.db` or PostgreSQL), `FLASK_SECRET_KEY` or the
  server-created private `instance/secret.key` (mode `0600`), `AGENT_TOKEN`,
  `TZ=UTC`, and `GUARDIAN_I18N_ROOT` if pointing at a `translations` checkout
  (`i18n/` folder). Do not reuse `AGENT_TOKEN` as a workspace/service token.
- Migrate before first start and after upgrades:
  `cd platform/server && TESTING=True FLASK_APP=app.py ./.venv/bin/flask --app app db upgrade`.
- Keep tokens/keys as regular non-symlink files with `chmod 600`; supervisor,
  viewer and transfer token files must be mode `0600`. Bind every local
  service to loopback:

| Service | Typical loopback endpoint | Credential |
| --- | --- | --- |
| Control plane | `http://127.0.0.1:5000` | parent session; supervisor `gws_sup_...` Bearer |
| Gateway admin / lanes | `http://127.0.0.1:8081` (operator chosen) / `:<lane port>` | admin token file `0600` / gateway token |
| Package gate | `http://127.0.0.1:8765` (default) | optional admin token/allowlist in `GateConfig` |
| Registry mirror | `http://127.0.0.1:8800` | workspace token hash + admin token |
| Review runner HTTP skeleton | loopback only | optional `X-Guardian-Token` |
| Viewer / display RFB | `http://127.0.0.1:5180` / `127.0.0.1:5900` | launch token → cookie / none (Security None, local) |

## Service runbook

### Control plane server

```bash
cd platform && cp .env.example .env && source .env   # edit .env; never commit it
cd server
./.venv/bin/flask --app app db upgrade
./.venv/bin/python app.py            # terminal 1
./.venv/bin/python task_worker.py    # terminal 2
```

Sign in, create a parent/child family, open **Workspaces**, create a workspace
and copy the one-time supervisor token immediately.

### Supervisor

```bash
SD=~/.local/state/guardian-workspace-supervisor
install -d -m 700 "$SD" ~/.local/share/guardian-workspaces
install -m 600 /dev/null "$SD/token"
printf '%s\n' 'gws_sup_REPLACE_WITH_TOKEN' > "$SD/token"
```

Signed local catalogue workflow (image must already exist in rootless Podman
storage; no automatic pulls):

```bash
cd platform
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor.catalogue keygen \
  --key-file "$SD/catalogue_signing.pem" --trusted-keys "$SD/image_trusted_keys.json"
# note printed key id, then:
printf '%s\n' '{"starter@mvp-1":"sha256:REPLACE_WITH_LOCAL_IMAGE_ID"}' > /tmp/entries.json
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor.catalogue sign \
  --key-file "$SD/catalogue_signing.pem" --key-id REPLACE_WITH_KEY_ID \
  --entries /tmp/entries.json --out "$SD/images.json"
```

Preflight prints JSON and exits non-zero on failure (not a security
certification):

```bash
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor \
  --workspace ws_REPLACE_WITH_ID --server-url http://127.0.0.1:5000 \
  --token-file "$SD/token" --state-dir "$SD" \
  --workspaces-root ~/.local/share/guardian-workspaces \
  --images-file "$SD/images.json" --image-trusted-keys "$SD/image_trusted_keys.json" \
  --preflight
```

Run one cycle with `--once` (omit for a daemon), optionally adding
`--gateway-admin-url http://127.0.0.1:8081 --gateway-admin-token-file
"$SD/gateway_admin_token"`. For systemd, adapt
`platform/supervisor/systemd/guardian-workspace-supervisor@.service`: create
`~/.config/guardian/workspace-supervisor/<instance>.env` with the
`GUARDIAN_SUPERVISOR_*`/`GUARDIAN_WORKSPACE_*` values, install the unit under
`~/.config/systemd/user`, then `systemctl --user enable --now
guardian-workspace-supervisor@<instance>.service`.

### Gateway

No standalone CLI exists; launch from a trusted local wrapper using
`gateway/README.md`. Bind admin and lane listeners to `127.0.0.1`, use a
filesystem `audit_db_path` (not `:memory:`), distinct gateway/admin tokens, and
leave `trust_loopback_clients` and `allow_loopback_destinations_for_tests`
disabled:

```python
from guardian_gateway import Gateway, GatewayConfig, PolicySnapshot
cfg = GatewayConfig(gateway_token="<workspace token>", admin_token="<admin token>",
    workspace_id="ws_REPLACE_WITH_ID", audit_db_path="/var/lib/guardian/gateway/audit.sqlite3",
    initial_policy=PolicySnapshot(web_enabled=True))
gw = Gateway(cfg)
admin = gw.create_admin_server("127.0.0.1", 8081)
lanes = [gw.create_proxy_server(name, "127.0.0.1", port)
         for name, port in (("web", 3128), ("package", 3129), ("project", 3130))]
# serve_forever() in threads or a small local launcher
```

These listeners are **not reachable from the workspace container** while it
uses `--network=none`.

### Package gate

```bash
cd platform
PYTHONPATH=package_gate ./server/.venv/bin/python -m guardian_package_gate \
  --data-dir /var/lib/guardian-package-gate --host 127.0.0.1 --port 8765 \
  --tuf-repo /var/lib/guardian-package-gate/tuf/advisories \
  --tuf-trusted-root /etc/guardian/tuf/root.json --tuf-target advisories.json \
  --tuf-state /var/lib/guardian-package-gate/tuf-state.json \
  --clamd-socket /run/clamav/clamd.ctl \
  --yara-rules /etc/guardian/yara/rules.yar --yara-executable /usr/bin/yara
```

Fixture demo only (explicitly simulated feed/scanner):

```bash
PYTHONPATH=package_gate ./server/.venv/bin/python -m guardian_package_gate \
  --data-dir /tmp/guardian-gate-demo --pypi-simple-url http://127.0.0.1:9000/simple \
  --npm-registry-url http://127.0.0.1:9000/registry --allow-private-upstreams \
  --fixture-feed fixtures/feed.json
```

### Registry mirror

```bash
cd platform
cp registry_mirror/mirror_config_example.json /etc/guardian/registry-mirror.json
# edit data_dir, allowed_repositories, trusted_keys_file, workspace token SHA-256,
# admin_token; keep host 127.0.0.1 and choose a loopback port
PYTHONPATH=registry_mirror ./server/.venv/bin/python -m guardian_registry_mirror \
  --config /etc/guardian/registry-mirror.json
```

The example shows upstreams, `provenance_required: true`,
`require_client_auth: true`, SHA-256 workspace token entries, trusted keys file
and `127.0.0.1:8800`.

### Review runner, viewer and transfer

Preload a local image containing `python3`; runs use `--pull=never` and
`--network=none`.

```bash
cd platform
PYTHONPATH=review_runner ./server/.venv/bin/python -m guardian_review_runner \
  --request-file request.json --podman /usr/bin/podman \
  --image localhost/guardian-review-runner:latest
```

The optional loopback HTTP skeleton is created from Python via
`create_server(...)`; it is a local admin prototype, not multi-tenant.

```bash
cd platform/viewer
python -m guardian_viewer --supervisor-url http://127.0.0.1:5000 \
  --workspace ws_REPLACE_WITH_ID --token-file /run/guardian-viewer/supervisor-token \
  --port 5180 --display-port 5900
```

The viewer prints a one-time launch URL (do not share it) and only dials
`127.0.0.1:<display-port>`; an operator-provided loopback VNC/RFB endpoint is
required.

```bash
cd platform/transfer
T="--project-root /srv/guardian/workspaces/ws_x/project --import-root /srv/guardian/inbox/ws_x \
  --export-root /srv/guardian/exports/ws_x --state-dir /var/lib/guardian-transfer/ws_x"
python -m guardian_transfer $T import notes.txt
python -m guardian_transfer $T export notes.txt --supervisor-url http://127.0.0.1:5000 \
  --workspace ws_x --token-file /run/guardian-transfer/supervisor-token \
  --request-id export-notes-001 --project-name "My Notes" --target "family drive"
```

Roots must be pairwise non-overlapping real directories; exports write only
after an `allowed` review; binary exports fail closed.

### Database backup and restore

Back up the server DB before migrations/upgrades and periodically. SQLite: stop
writers and copy the DB or use `sqlite3.Connection.backup` to a mode-`0600`
destination; PostgreSQL: `pg_dump` to a mode-`0600` file in an access-controlled
directory. Also preserve: server `instance/secret.key` (or `FLASK_SECRET_KEY`),
supervisor `state_dir` (`supervisor.db`, signing key, catalogue keys,
snapshots), gateway `audit.sqlite3`, package gate/registry mirror state,
transfer state DB and trusted key files. Restore by stopping services,
restoring DB/state with correct ownership/modes, starting services and
checking health. Guardian has **no encrypted off-device copy**.

## Operational procedures

### Create and rotate supervisor token

Creating a workspace returns a one-time `gws_sup_...` token; write it to a
mode-`0600` regular file, never into container env/args. Rotate via the detail
UI or `POST /api/workspaces/<ref>/supervisor-token/rotate` (parent session);
the old token is invalidated immediately. Write the new token to the token
file, restart the supervisor, and re-run preflight if auth fails (check for a
stale `GUARDIAN_WORKSPACE_TOKEN` env value).

### Back up and restore project snapshots

- **Manual:** workspace detail backup controls, or
  `POST /api/workspaces/<ref>/backups/actions` with `request_id` and
  `kind: "backup"` (optional `note`). Restore uses `kind: "restore"` with
  `snapshot: {"file": "<snapshot filename>"}`. The supervisor processes
  pending actions on a poll, stops the container for restore, atomically
  replaces `project`, and reports completion with retry.
- **Scheduled:** workspace policy `backups`:
  `{"enabled": true, "interval_minutes": 60, "keep": 3}` (interval 15–1440,
  keep 1–10). Tick-based on the supervisor poll and local-only.
- Snapshots hold `project` files only; environment/image state is not captured
  or restored. Copy the supervisor state directory to encrypted backup storage
  outside Guardian for host disaster recovery.

### Restore, roll back and reset policy

- Workspace policy is immutable-versioned. Apply with
  `PUT/POST /api/workspaces/<ref>/policy` (optional `expected_version`; stale
  writes return `409 policy_version_conflict`).
- Roll back with `POST /api/workspaces/<ref>/policy/rollback` and target
  version; creates a new version, history is not rewritten.
- Layers resolve `household → child → workspace overrides → project`. Edit or
  delete layers via `/api/workspaces/policy-layers...`; deleting returns that
  scope to inheriting. Fixed isolation-boundary keys are rejected as policy
  edits; widening requires a different named profile, not a patch.
- Lifecycle `POST /api/workspaces/<ref>/lifecycle`: `reset_tools` (resets
  tool/env state, keeps project), `reset_clean` (snapshots before cleaning
  project/tools), `delete` (removes container, soft-deletes workspace; does not
  erase audit rows or external backups).

### Revoke network grant or display session

- Revoke a grant in the UI or
  `POST /api/workspaces/<ref>/network-grants/<grant_id>/revoke`; audited and
  removed from gateway policy on supervisor sync. This is policy enforcement,
  not a firewall while containers are `--network=none`.
- Revoke a display session in the UI or
  `POST /api/workspaces/<ref>/display-sessions/<session_id>/revoke`. Tokens are
  one-time and time-bounded (`ttl_minutes` 1–60, default 15). Also stop the
  viewer and local RFB endpoint if containment is in doubt.

### Upgrade and rollback components

1. Back up server DB and all state/key directories above.
2. Upgrade code/venv packages, then run
   `./.venv/bin/flask --app app db upgrade` from `server/`.
3. Preload/load or build the pinned image, regenerate/sign the local catalogue,
   and run supervisor `--preflight` before enabling service.
4. Rollback: stop services, restore prior DB backup, or run Alembic downgrade
   **only** after reviewing the chain (experience migration target
   `x4y9z0a1b2c3`: `flask --app app db downgrade x4y9z0a1b2c3`, then `db
   upgrade` when re-advancing; test on a copy first). Keep old signed
   catalogue/images/config; never rotate/delete audit DBs or Ed25519 keys
   without an explicit plan. Re-run the release check and tests.

### Incident response / containment checklist

1. **Stop workspace:** set desired state `stopped` (or `pause`) via parent
   lifecycle and confirm supervisor reports stopped/container absent. If host
   containment is in doubt, stop the supervisor service too; rootless Podman
   flags are not host isolation.
2. **Revoke access:** revoke active network grants and pending/active display
   sessions; stop viewer/transfer/package services as appropriate.
3. **Preserve evidence:** copy (do not overwrite) server DB, supervisor state
   dir and `supervisor.db`, gateway `audit.sqlite3`, package gate/registry
   mirror state/events, transfer state and logs. Record UTC times and workspace
   profile; avoid copying child personal files unless necessary.
4. **Rotate credentials:** rotate workspace supervisor token and any exposed
   gateway/admin/registry tokens; update mode-`0600` files and restart.
5. **Package cache/quarantine:** stop new fetches, export cache/quarantine and
   decision records, quarantine suspect artifacts. Scanners detect known issues
   only.
6. **Report without accusing the child:** state observed events and uncertainty
   factually, ask what they were trying to do, and never treat review/summary
   wording as intent or punishment evidence. Escalate to security review for
   host/family data exposure, other-workspace data, boundary refusal/bypass, or
   network enforcement gap.

## Support model

- **S1 Critical:** suspected host/family data exposure, cross-workspace
  visibility, supervisor boundary refusal failure, or blocked workspace egress.
  Stop using workspaces, preserve evidence, escalate to security review.
- **S2 High:** review/export gate bypass, token exposure, backup/restore data
  loss, audit chain/signature failure, or outage blocking parent control.
- **S3 Medium:** wrong non-exposing output, UI inconsistency, fail-closed
  scanner/feed outage, snapshot scheduling failure.
- **S4 Low:** wording, accessibility, docs, cosmetic UI.

Evidence: UTC time range, workspace public id, policy version, audit
event/batch ids and sequences, review ids, package decision/request ids,
snapshot/action ids, service versions, redacted config/logs. Collect the
minimum needed; never paste child annotations, file contents, screenshots or
personal data in public issues—use synthetic data. `audit.retention_days`
(7–365) is recorded metadata, but automatic pruning is not implemented;
operators manage retention of copies. Parent communication: stay calm/factual,
distinguish "blocked by policy", "needs parent review" and "scanner found
known issue", never say a package/content/workspace is "safe" or "100%
isolated", and do not infer intent from automated findings.

**Refuse deployment claims** when a real child desktop image is required (none
shipped), network containment is required (containers use `--network=none` and
loopback services are unwired), VM/KVM or hardware profiles are requested
(`security-lab` is refused by the container supervisor), off-device encrypted
backup is required, production Windows is required, or real malware/TUF feeds
are assumed bundled. Checks are a local MVP readiness gate, not complete
isolation.

## Release gates and verification matrix

From `platform/server`:

```bash
./.venv/bin/python scripts/workspace_release_check.py
./.venv/bin/python scripts/workspace_release_check.py --skip-tests
./.venv/bin/python scripts/workspace_release_check.py --json
```

Static checks verify required docs/components, exact agreement of server
`BOUNDARY_INVARIANTS` and supervisor `REQUIRED_BOUNDARY`, migration
`z6a1b2c3d4e5` presence, fixed runtime flags (`--network=none`,
`--pull=never`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`), and
Python compilation; unless skipped it runs the suites below and exits non-zero
on failure.

| Threat-model area | Automated suites / commands | Manual checks and honest gaps |
| --- | --- | --- |
| Policy boundary immutability | Server `test_workspaces_core.py`, `test_workspaces_api.py`, `test_workspaces_experience.py`; release invariant check | Try boundary-shaped patch via UI/API; no per-workspace UID/kernel quota |
| Lifecycle/quotas/snapshots | `test_workspace_supervisor_integration.py`, supervisor `tests/`, server `test_workspaces_experience.py` | Real Podman launch/stop/reset, crash recovery, backup/restore; poll-based limits, local project-only snapshots |
| Signed audit chain | `test_workspaces_audit.py`, supervisor `test_audit_store.py`, integration suite | Inspect signatures/sequences/key perms; transfer audit not signed |
| Package supply chain | `test_workspaces_packages.py`, package_gate/registry_mirror/images tests | Fixture/demo and cache/quarantine inspection; no production feed/scanner; apt release verification incomplete |
| Review/content/grants | `test_workspaces_reviews.py`, review_runner/gateway tests | Transfer export gate, grant revoke; runner not daemon-wired, gateway not container-routed |
| Display/viewer | Viewer tests, `test_workspaces_experience.py`, integration suite | Local viewer, note CSRF, display revoke; RFB no TLS/clipboard/files, no real desktop image |
| Parent UI/SPA/auth isolation | `test_spa.py`, `test_workspaces_api.py`, `test_workspaces_experience.py`, `test_workspaces_simulator.py`, `test_workspace_ai_summary.py` | Cross-household negative checks; no complete admin dashboard for ops |
| Host prerequisites | Release check compile; supervisor `--preflight` | Rootless Podman, cgroup v2, userns, directory modes, signed catalogue; preflight is not certification |

Known gaps in every pilot/release note: shared host UID, poll limits, no
container→gateway network wiring/VM/off-device backup/desktop image/production feeds/Windows, no "safe" guarantee.
