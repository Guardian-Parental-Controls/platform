# Guardian Workspace Supervisor (local core)

This is the local endpoint service that executes declarative workspace state
from the Guardian control plane. It is separate from the agent's general command
channel: the control plane can request only a fixed set of lifecycle actions.
It cannot send commands, environment variables, mounts or image URLs.

## What this increment implements

- Polls `GET /api/workspaces/supervisor/<workspace>/state` with the
  workspace-scoped Bearer token and caches the last bootstrap record locally.
- Creates or loads one Ed25519 signing key (mode `0600`) and registers it with
  the control plane.
- Independently checks the fixed isolation-boundary values declared by the
  control plane before acting; a weakened boundary stops reconciliation.
- Performs `launch`, `pause`, `stop`, `reset_tools`, `reset_clean` and `delete`
  through fixed rootless Podman arguments built in `runtime.py`.
- Enforces workspace directory layout (`project` and `env` under the managed
  root), rejects symlinked workspace paths, checks the disk quota before launch
  and on every polling cycle while running, and enforces the policy session
  time limit. Crossing a limit stops the workspace, records an audit event and
  blocks automatic relaunch until the parent changes the desired revision.
- Runs rootless Podman with `--pull=never`, a pinned local image ID, read-only
  root filesystem, tmpfs `/tmp` and `/run`, all capabilities dropped,
  `no-new-privileges`, PID/memory/CPU limits and `--network=none`. Only the
  private `project` and `env` directories are bind-mounted, with the private
  `:rw,Z` SELinux relabel option so rootless containers can access them on
  enforcing SELinux hosts.
- Refuses to run as root, refuses `security-lab`/VM profiles and refuses to
  launch when no pinned local image is present.
- Creates bounded, symlink-safe project snapshots on stop, limit expiry and
  pre-reset; detects an unclean previous service exit on startup, stops any
  running container, restores a missing project from the latest snapshot where
  available, records a `workspace.crash_recovery` event and leaves the
  workspace stopped until a parent requests a new launch.
- Supports `policy.backups` scheduled snapshots and parent-triggered
  `backup_actions` from the bootstrap record for manual backup and project
  restore, reporting snapshot metadata and action completion back to the
  control plane with retry-safe local tracking.
- Writes lifecycle intent/result events to a local SQLite queue, signs
  hash-chained batches with Ed25519 and submits them to the control plane. A
  failed upload leaves the queue intact and retries with the same deterministic
  batch id so replay is idempotent.
- Never passes the supervisor token into Podman's environment.
- Optionally keeps a loopback workspace gateway policy in sync with the
  control plane: `web_enabled` plus active, unexpired project network grants
  are mapped to gateway destinations (exact hosts, `http`/`https` only; other
  grant protocols are omitted rather than widened) while preserving gateway
  package mirror routes. Gateway audit events are polled into the local
  append-only queue so they are signed into control-plane audit batches.
- If a configured gateway is unreachable while the workspace should be
  running, the supervisor stops the workspace, records a `gateway_sync`
  failure event, and holds until the gateway returns. Stop/pause/delete
  actions still proceed.

## Scheduled snapshots and parent-triggered backup/restore

Workspace policy may include a `backups` object:

```json
{"enabled": true, "interval_minutes": 15, "keep": 3}
```

`interval_minutes` must be 15–1440 and `keep` 1–10. A missing `backups` object
means scheduled snapshots are disabled. A malformed object fails closed with
`BoundaryError` instead of guessing a policy.

When enabled, the first running reconcile records a baseline timestamp without
snapshotting immediately. Subsequent running reconciles create a snapshot once
the interval has elapsed, prune older local snapshots down to `keep`, and report
the snapshot metadata through `POST /snapshots`. If that report fails
transiently, the pending payload is stored locally and retried on the next tick
before any new snapshot is taken. The schedule is tick-based on the supervisor
polling interval, not a separate timer or cron job.

The bootstrap record may also contain pending `backup_actions` entries
(`backup` or `restore`). On each online tick (unless the workspace is being
deleted), the supervisor processes them:

- `backup` creates a local manual project snapshot and completes the action as
  `applied` with the snapshot metadata.
- `restore` accepts only a plain snapshot filename, resolves it inside the
  workspace snapshot directory, stops a running or paused container, restores
  the `project` directory atomically from that snapshot, clears the local
  restart block/session start so a desired-running workspace can relaunch, and
  completes the action as `applied` or `failed`. Restore success and failure are
  recorded as local `snapshot` events with action `restore`.

Local results are cached per request id before completion is reported, so a
transient completion failure retries the same result without re-running the
snapshot or restore. An HTTP 409 conflict (already completed) is treated as
done. Actions are skipped while the control plane is unreachable offline.

Honest limitations: snapshots are still local gzip tar files in the
supervisor's state directory. There is no off-device, encrypted, replicated or
user-facing export copy yet. Restore covers project files only; the environment
directory and container image state are not snapshotted or restored. The
schedule only advances when the supervisor is running and polling.

## Explicit limitations of this increment

Do **not** describe this as complete isolation or as making a workspace "safe".

- Workspaces still share the supervisor's host UID. Per-workspace dedicated
  host identities are not implemented yet.
- The container has no network (`--network=none`). The gateway proxy and
  package gate services exist as separate loopback services, but host-level
  network redirection/enforcement from the workspace to those listeners is not
  wired into the container runtime yet. `network_runtime_label` reports
  `gateway-configured` when a gateway admin is configured and audit-forwarding
  is active; it does not claim enforced containment.
- Gateway policy sync preserves existing gateway `package_mirrors`; the
  supervisor does not provision mirrors or wire package clients to them yet.
- The local image catalogue is verified as an Ed25519-signed manifest against
  locally trusted keys (`profile@version -> local sha256 image ID`). Signature
  verification of the image blobs/registry provenance itself remains a build
  pipeline gate, not a supervisor responsibility.
- Disk usage and session time are checked on each supervisor polling cycle,
  not by a kernel quota or timer. Scheduled snapshots are also tick-based on
  that poll and remain local-only; off-device encrypted backup and user-facing
  export are not implemented yet.
- Package reports and review requests can be submitted through the loopback
  services (`guardian-package-gate`, `guardian-review-runner`,
  `guardian-transfer`, `guardian-viewer`) or `scripts/workspace_simulator.py`;
  the supervisor daemon does not embed a package/review queue.
- The child viewer (`platform/viewer`) is a separate local web shell that
  talks to the supervisor API; it is not a remote desktop or display
  transport and is not started by the supervisor.
- Pause/resume works while the container exists; a launch after the container
  was removed creates a fresh container using the preserved project/env
  directories.

## Requirements

- Linux with rootless Podman available to a dedicated non-root service user,
  cgroup v2 and unprivileged user namespaces.
- Python 3.11+ with `cryptography>=42`.
- A workspace token from the control plane, stored in a mode `0600` file or
  `GUARDIAN_WORKSPACE_TOKEN`.

## Configure
```bash
install -d -m 700 ~/.local/state/guardian-workspace-supervisor
install -m 600 /dev/null ~/.local/state/guardian-workspace-supervisor/token
printf '%s\n' 'gws_sup_REPLACE_WITH_TOKEN' > ~/.local/state/guardian-workspace-supervisor/token
```

Signed image catalogue workflow (the image must already exist in rootless
Podman storage; `--pull=never` means no automatic pulls):

```bash
cd platform
mkdir -p ~/.local/state/guardian-workspace-supervisor
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor.catalogue keygen \
  --key-file ~/.local/state/guardian-workspace-supervisor/catalogue_signing.pem \
  --trusted-keys ~/.local/state/guardian-workspace-supervisor/image_trusted_keys.json
# Note the printed key id.
printf '%s\n' '{"starter@mvp-1":"sha256:REPLACE_WITH_LOCAL_IMAGE_ID"}' > /tmp/entries.json
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor.catalogue sign \
  --key-file ~/.local/state/guardian-workspace-supervisor/catalogue_signing.pem \
  --key-id REPLACE_WITH_KEY_ID --entries /tmp/entries.json \
  --out ~/.local/state/guardian-workspace-supervisor/images.json
```

There is no URL field; the control plane cannot supply an image reference. An
unsigned flat map, a tampered manifest, a manifest signed by an untrusted key,
or a missing trusted-key file fails closed at startup.

Run one reconciliation cycle:
```bash
cd platform
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor \
  --server-url https://guardian.example \
  --workspace ws_REPLACE_WITH_ID \
  --token-file ~/.local/state/guardian-workspace-supervisor/token \
  --state-dir ~/.local/state/guardian-workspace-supervisor \
  --workspaces-root ~/.local/share/guardian-workspaces \
  --images-file ~/.local/state/guardian-workspace-supervisor/images.json \
  --image-trusted-keys ~/.local/state/guardian-workspace-supervisor/image_trusted_keys.json \
  --gateway-admin-url http://127.0.0.1:8765 \
  --gateway-admin-token-file ~/.local/state/guardian-workspace-supervisor/gateway_admin_token \
  --once
```

Check host prerequisites and configuration without starting a container or
taking the process lock (`--preflight` prints JSON and exits non-zero if any
check fails):

```bash
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor \
  --workspace ws_REPLACE_WITH_ID --server-url https://guardian.example \
  --token-file ~/.local/state/guardian-workspace-supervisor/token \
  --images-file ~/.local/state/guardian-workspace-supervisor/images.json \
  --image-trusted-keys ~/.local/state/guardian-workspace-supervisor/image_trusted_keys.json \
  --preflight
```
Preflight checks Linux, non-root execution, rootless Podman host info,
cgroup v2, unprivileged user namespace settings, private directory ownership
and modes, the signed image catalogue (at least one image) and, when
configured, gateway admin reachability. Passing preflight is an installation
check, not a security certification.
`--gateway-admin-url` and `--gateway-admin-token-file` (or
`GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_URL` and
`GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_TOKEN_FILE`) are optional and accept only
loopback HTTP URLs. The gateway admin token is never forwarded into the
workspace container.
Or install the package into a dedicated service environment:
```bash
python -m pip install ./platform/supervisor
guardian-workspace-supervisor --help
```

For local development, plain `http://127.0.0.1:<port>` is accepted; non-loopback
servers must use HTTPS. Supervisor requests ignore environment HTTP proxies and
do not follow redirects.

One process per state directory is enforced with an exclusive lock. A sample
user systemd unit is in `systemd/guardian-workspace-supervisor@.service`;
install it under `~/.config/systemd/user` and enable it with `systemctl --user`
for a dedicated rootless account.

## Tests
```bash
cd platform
PYTHONPATH=supervisor ./server/.venv/bin/python -m pytest -q supervisor/tests
PYTHONPATH=supervisor ./server/.venv/bin/python -m pytest -q server/tests/test_workspace_supervisor_integration.py
```
The integration test runs the real Flask app over HTTP and verifies key
registration, state reporting, launch/pause reconciliation and signed audit
batch chain continuation end to end.

## Signed policy cache and seccomp hardening

- Every control-plane supervisor bootstrap/state response now carries an
  Ed25519 `control_signature` (key id `cp-<fingerprint>`, per-instance private
  key at `<instance>/control_signing_key.pem` mode `0600`; override with
  `GUARDIAN_CONTROL_SIGNING_KEY_FILE`).
- Configure `--control-trusted-keys` (or
  `GUARDIAN_SUPERVISOR_CONTROL_TRUSTED_KEYS`) with a JSON map of trusted
  control-plane key ids to base64 Ed25519 public keys. When configured, the
  supervisor verifies the signature before accepting or caching a bootstrap
  and verifies the cached bootstrap again while offline; tampered or unsigned
  records are rejected. Without a trust file, offline cache verification is
  disabled for legacy development setups and preflight reports a warning.
- The workspace container run now passes `--security-opt=seccomp=default`
  explicitly alongside `no-new-privileges`, rootless user namespace, read-only
  rootfs, dropped capabilities and `--network=none`. Preflight reports
  `podman_seccomp` and `control_policy_signature` checks.
