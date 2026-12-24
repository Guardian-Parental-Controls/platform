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
  `no-new-privileges`, PID/memory/CPU limits and `--network=none` (or
  `--network=ns:/proc/<pid>/ns/net` only when the optional network enforcer
  supplies a verified workspace namespace). Only the private `project` and
  `env` directories are bind-mounted, with the private `:rw,Z` SELinux relabel
  option so rootless containers can access them on enforcing SELinux hosts.
- Selects the runtime from the declared workspace profile: `starter` continues
  on rootless Podman plus the signed container image catalogue, while
  `security-lab` (profile metadata `runtime=kvm-vm`, `requires_vm=true`) uses
  the separate fixed QEMU/KVM `guardian_vm_runtime` engine, a qcow2 base image
  from the signed VM image catalogue, and a per-launch qcow2 overlay with 9p
  `project`/`env` shares and `-nic none`. An unknown/mismatched profile or a VM
  profile without a configured VM runtime/catalogue fails closed.
- Refuses to run as root and refuses to launch when no pinned local image (or
  VM base image for VM profiles) is present.
- Optionally enforces per-workspace gateway-only networking for rootless
  container profiles with `guardian_net_enforce` (user+network namespace,
  default-deny nftables rules, pasta gateway). Disabled by default.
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

## VM runtime, VM catalogue and network enforcement limits

Do **not** overstate what these additions provide:

- **No guest desktop image is supplied.** The operator must provide a real
  qcow2 guest OS image with its own desktop/RFB server and 9p mount service
  units for the `project`/`env` tags. The supervisor only boots and controls
  the QEMU process.
- **VM VNC is loopback-only and unauthenticated.** `vm_display_port` becomes
  `-display vnc=127.0.0.1:<value>` in QEMU (no TLS, password or proxy), and the
  default is `-display none`. It is not a hardened remote-desktop endpoint.
- **No guest-side enforcement or visibility.** `-nic none` removes QEMU's
  network device, but there is no guest agent, in-guest policy, syscall
  filtering or cgroup enforcement. QEMU/KVM and the host kernel remain the
  boundary; 9p exposes host project/env directories writable by the guest.
  VM runtime requires Linux, non-root execution and a readable/writable
  `/dev/kvm`.
- **VM base-image trust is catalogue-pinned.** The signed manifest proves local
  provenance/checksum constraints only; the qcow2 magic and pinned sha256 are
  checked by the VM runtime before boot, but there is no independent image
  signature or registry provenance check.
- **Rootless Podman namespace limitation (tested on this host).** `guardian_net_enforce`'s
  `--network=ns:/proc/<holder_pid>/ns/net` wiring is implemented and validated
  against fake runtimes, but rootless Podman 6.2.1 on the development host
  failed to open a sibling user+network namespace path with `permission denied`
  (`faccessat /proc/<pid>/ns/net`). A runtime-side wrapper/`nsenter` launch
  approach is not implemented because running Podman itself inside the
  workspace user+net namespace has not been verified end-to-end here. The
  supervisor detects that Podman join failure and fails closed with an explicit
  error; it never falls back to host networking. `--network=none` remains safer
  until a capable runtime join is verified on the target host, so do not claim
  enforced containment merely from enabling this flag.
- **Network enforcement scope.** It enforces traffic only for processes inside
  the managed namespace; IPv4 only with default-deny nftables rules, DNS only
  to the gateway/configured IPv4 resolvers, TCP only to configured gateway
  ports, and no LAN/metadata allowance. The gateway listeners must be reachable
  via pasta's loopback mapping. It does not supply seccomp, cgroups or systemd
  units itself.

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
- Container profiles default to no network (`--network=none`). Optional
  `guardian_net_enforce` wiring can supply a rootless gateway-only namespace,
  but the rootless Podman namespace-join limitation documented above means the
  tested host still fails closed on join rather than gaining gateway access.
  `network_runtime_label` reports `gateway-configured` when a gateway admin is
  configured without enforcement; `_resources()` reports `gateway-enforced`
  only while a verified workspace namespace is active, and `none` for VMs.
- Gateway policy sync preserves existing gateway `package_mirrors`; the
  supervisor does not provision mirrors or wire package clients to them yet.
- The local image catalogue is verified as an Ed25519-signed manifest against
  locally trusted keys (`profile@version -> local sha256 image ID`). VM base
  images use a separate signed manifest (`profile@version -> base_image_path +
  sha256`). Signature verification of the image blobs/registry provenance
  itself remains a build pipeline gate, not a supervisor responsibility.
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
- Pause/resume works while the container/VM exists; a launch after the
  runtime resource was removed creates a fresh container/VM overlay using the
  preserved project/env directories.

## Requirements

- Linux with rootless Podman available to a dedicated non-root service user,
  cgroup v2 and unprivileged user namespaces.
- Python 3.11+ with `cryptography>=42`.
- A workspace token from the control plane, stored in a mode `0600` file or
  `GUARDIAN_WORKSPACE_TOKEN`.
- For `security-lab` VM profiles: a non-root user with Linux KVM access
  (`/dev/kvm` readable/writable), `qemu-system-x86_64`, `qemu-img`, and a
  signed VM base-image catalogue.
- For optional network enforcement: unprivileged user namespaces, `unshare`,
  `nsenter`, `nft` usable from a user+net namespace, `pasta` and `ip`, plus a
  runtime that can actually join the workspace namespace (see the rootless
  Podman limitation above).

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

### Signed VM base-image catalogue (`security-lab`)

VM profiles use a separate signed manifest format,
`guardian-workspace-vm-image-catalogue-v1`, mapping `profile@version` to
`{"base_image_path": "/abs/path.qcow2", "sha256": "<64 lowercase hex>"}`.
Only VM profiles (`security-lab`) are accepted; `starter` entries are rejected.
The base image must be an absolute, existing, readable regular file that is not
a symlink. Missing, unsigned, tampered, untrusted-key, missing-entry or
malformed manifests fail closed. The QEMU runtime re-checks the qcow2 magic
and pinned sha256 before launch.

```bash
cd platform
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor.vm_catalogue keygen \
  --key-file ~/.local/state/guardian-workspace-supervisor/vm_catalogue_signing.pem \
  --trusted-keys ~/.local/state/guardian-workspace-supervisor/vm_image_trusted_keys.json
# Note the printed key id, then compute the base image sha256 and sign entries:
sha256sum /srv/guardian/vm-images/security-lab-base.qcow2
printf '%s\n' '{"security-lab@mvp-1":{"base_image_path":"/srv/guardian/vm-images/security-lab-base.qcow2","sha256":"REPLACE_WITH_64_HEX_SHA256"}}' > /tmp/vm-entries.json
PYTHONPATH=supervisor ./server/.venv/bin/python -m guardian_supervisor.vm_catalogue sign \
  --key-file ~/.local/state/guardian-workspace-supervisor/vm_catalogue_signing.pem \
  --key-id REPLACE_WITH_KEY_ID --entries /tmp/vm-entries.json \
  --out ~/.local/state/guardian-workspace-supervisor/vm_images.json
```

Pass `--vm-images-file` and `--vm-image-trusted-keys` (or
`GUARDIAN_SUPERVISOR_VM_IMAGES_FILE` and
`GUARDIAN_SUPERVISOR_VM_IMAGE_TRUSTED_KEYS`). Configuring a VM catalogue
without a trusted keys file is a configuration error. `--qemu`,
`--qemu-img` and `--vm-display-port` (or `GUARDIAN_SUPERVISOR_QEMU`,
`GUARDIAN_SUPERVISOR_QEMU_IMG`, `GUARDIAN_SUPERVISOR_VM_DISPLAY_PORT`) select
the QEMU binaries and optional loopback VNC display port. If no VM catalogue is
configured, `starter` works normally and `security-lab` fails closed with a
clear missing-VM-runtime error.

### Optional OS-level network enforcement

`guardian_net_enforce` integration is disabled by default and only applies to
container profiles that allow gateway networking (`starter`). Enable it with
`--net-enforce --net-gateway-ports 80,443,8080` (and optionally
`--net-gateway-host 10.0.2.2`, `--net-dns-servers 1.1.1.1`, and
`--net-enforce-state-dir PATH`), or the matching environment variables
`GUARDIAN_SUPERVISOR_NET_ENFORCE_ENABLED`,
`GUARDIAN_SUPERVISOR_NET_GATEWAY_PORTS`,
`GUARDIAN_SUPERVISOR_NET_GATEWAY_HOST`,
`GUARDIAN_SUPERVISOR_NET_DNS_SERVERS` and
`GUARDIAN_SUPERVISOR_NET_ENFORCE_STATE_DIR`.

When enabled, the supervisor prepares a per-workspace user+network namespace
(default-deny nftables policy plus pasta gateway) before launch, passes the
validated `/proc/<pid>/ns/net` path to the container runtime so it uses
`--network=ns:<path>` instead of `--network=none`, and cleans the namespace up
on stop, reset, delete, crash recovery and limit/gateway-failure stops.
Preparation failures fail closed with an audited action error and no fallback
to host networking. `security-lab` VMs always remain `-nic none` and never use
this namespace.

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
and modes, the signed image catalogue (at least one image), the signed VM image
catalogue/trusted keys when configured, QEMU/qemu-img/KVM availability,
required network enforcement tools (`nft`, `unshare`, `nsenter`, `pasta`, `ip`)
and its state directory when enabled, and, when configured, gateway admin
reachability. Passing preflight is an installation check, not a security
certification. `--gateway-admin-url` and `--gateway-admin-token-file` (or
`GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_URL` and
`GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_TOKEN_FILE`) are optional and accept only
loopback HTTP URLs. The gateway admin token is never forwarded into the
workspace container.
Or install the package into a dedicated service environment:
```bash
python -m pip install ./platform/supervisor
guardian-workspace-supervisor --help
```
When running the installed service, also install the sibling runtime packages
from the checkout (or keep them on `PYTHONPATH`):
`python -m pip install ./platform/vm_runtime ./platform/net_enforce`.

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
