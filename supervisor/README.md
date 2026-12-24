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
  `no-new-privileges`, seccomp, PID/memory/CPU limits and `--network=none`.
  When the optional network enforcer supplies a verified workspace namespace,
  `PodmanRuntime` launches a fixed wrapper instead of passing
  `--network=ns:...` directly to rootless Podman: it runs
  `nsenter --target <pid> --user --net --preserve-credentials` followed by
  `unshare --mount --propagation private` and then Podman with
  `--network=host` **inside that enforced namespace**. Wrapper tools,
  environment and argv are fixed; failures fail closed with no host-network
  fallback. Only the private `project` and `env` directories are bind-mounted,
  with the private `:rw,Z` SELinux relabel option so rootless containers can
  access them on enforcing SELinux hosts.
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
- Optionally integrates `guardian_host_guard` (disabled by default) to reserve
  a per-workspace subordinate UID/GID range from `/etc/subuid` and
  `/etc/subgid`, start a bounded systemd user scope or delegated cgroup v2
  subtree derived from policy CPU/memory/PIDs/session limits, and attach the
  launched container or VM process PID. With the additional opt-in
  `--host-guard-identity-mapping`, rootless Podman containers actually run
  with that subordinate UID/GID mapped (`--uidmap`/`--gidmap` + `--user 0:0`),
  POSIX ACLs keep the `project`/`env` bind mounts writable for both the
  supervisor and workspace, and the launched host PID's UID/GID are verified
  against the allocated range. Failures to prepare, attach, apply mounts or
  verify the mapped host identity fail closed and clean up the runtime;
  identity and scope state is released on stop, reset, delete, display limits,
  gateway-failure stop and crash recovery.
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
- **Rootless Podman network namespace workaround (tested on this host).**
  Passing `--network=ns:/proc/<holder_pid>/ns/net` directly to rootless Podman
  6.2.1 failed with `faccessat /proc/<pid>/ns/net: permission denied` because
  rootless Podman re-executes in its own user namespace and cannot open a
  sibling user namespace path. The supervisor instead starts a fixed
  `nsenter --target <pid> --user --net --preserve-credentials` +
  `unshare --mount --propagation private` wrapper and runs Podman with
  `--network=host` inside the holder's enforced netns. The holder maps
  subordinate UIDs/GIDs (`unshare --map-auto`) so rootless `--userns=keep-id`
  works; the wrapper sets Podman's internal rootless re-exec environment, uses
  a private `XDG_RUNTIME_DIR`/`TMPDIR` under the supervisor state directory,
  and translates the default seccomp token to the installed default profile
  path for Podman 6.2.1. All fixed isolation flags and bind mounts remain
  intact. Any wrapper/tool/Podman failure fails closed with an explicit error
  and never falls back to host networking. Real-host tests verified the
  container process shares the holder netns, allowed gateway traffic succeeds,
  non-allowed and external traffic is dropped, and host-side
  status/pause/unpause/stop/remove work. This relies on Podman's internal
  rootless environment variables; a future Podman change that breaks that
  contract will fail closed rather than silently use host networking. Host-side
  `podman exec` is not used by the supervisor and was not reliable in local
  testing; container probes are run as the container's main command.
- **Network enforcement scope.** It enforces traffic only for processes inside
  the managed namespace; IPv4 only with default-deny nftables rules, DNS only
  to the gateway/configured IPv4 resolvers, TCP only to configured gateway
  ports, and no LAN/metadata allowance. The gateway listeners must be reachable
  via pasta's loopback mapping. It does not supply seccomp, cgroups or systemd
  units itself.

## Optional host identity and kernel cgroup guard (`guardian_host_guard`)

Disabled by default so existing behavior is unchanged. Enable with
`--host-guard`, optionally `--host-guard-state-dir PATH` (default
`state_dir/host_guard`), `--host-guard-range-size N` (default `65536`,
validated `1..4294967295`; choose a smaller size such as `4096` when the host
subuid block must be shared by multiple workspaces), and
`--host-guard-cgroup-backend auto|systemd|cgroup` (default `auto`), plus the
opt-in `--host-guard-identity-mapping` (requires `--host-guard`; default off).
Matching environment variables are `GUARDIAN_SUPERVISOR_HOST_GUARD`,
`GUARDIAN_SUPERVISOR_HOST_GUARD_STATE_DIR`,
`GUARDIAN_SUPERVISOR_HOST_GUARD_RANGE_SIZE`,
`GUARDIAN_SUPERVISOR_HOST_GUARD_CGROUP_BACKEND` and
`GUARDIAN_SUPERVISOR_HOST_GUARD_IDENTITY_MAPPING`.

When enabled, each launch calls `HostGuard.prepare(public_id, policy,
range_size=...)` before `runtime.launch`, deriving limits from the bootstrap
policy quotas: `cpu_cores`, `memory_mb`, fixed `pids=256` and
`session_minutes` converted to `RuntimeMaxSec` seconds. The state directory
must be private (mode `0700`, owned by the service user, not a symlink) and
must not overlap `workspaces_root`. After launch the supervisor reads the
container init PID (`podman inspect --format '{{.State.Pid}}'`) or the verified
VM PID and attaches it to the workspace scope with `HostGuard.attach`. If
preparing the identity/scope, launching, or attaching the process PID fails,
the workspace process is stopped/removed, guard state and network namespace
state are cleaned up, the failure is audited, and the supervisor reports an
error instead of falling back to an unguarded launch. Stop, reset, delete,
session/storage limit stops, gateway-failure stops and crash recovery release
the scope and matching identity; cleanup is idempotent. A new launch or parent
revision may allocate a fresh range/scope.

If the systemd scope timer expires (or the scope/cgroup otherwise becomes
inactive while a guard record exists), the next reconciliation stops any
surviving runtime process, snapshots/stops the workspace, sets the same local
restart block as other limits, and reports stopped with an explicit Host guard
detail. It does not auto-relaunch in a loop; a new desired revision or explicit
launch is required. The direct `cgroup` backend enforces CPU/memory/swap/PIDs
only and reports `timer_enforced: false`; the supervisor's polling session
limit still applies.

### Optional subordinate identity mapping (`--host-guard-identity-mapping`)

With `--host-guard --host-guard-identity-mapping` (and optionally a smaller
`--host-guard-range-size`, e.g. `--host-guard-range-size 4096`), each rootless
Podman launch:

1. Prepares the `HostGuard` identity/scope as above and builds the runtime spec
   with the allocated `subuid_start/count` and `subgid_start/count`.
2. Runs Podman with `--uidmap 0:@<subuid_start>:<count>` and
   `--gidmap 0:@<subgid_start>:<count>` (rootless `@` host-ID resolution) plus
   `--user 0:0` instead of `--userns=keep-id`, while keeping the fixed
   read-only rootfs, tmpfs, `--cap-drop=ALL`, `no-new-privileges`, seccomp,
   PID/memory/CPU limits, `--pull=never`, private bind mounts and enforced
   network namespace wrapper unchanged. The container's host-visible UID/GID
   is the allocated subordinate range start, not the supervisor UID/GID.
3. Synchronizes POSIX ACLs on `project` and `env` with the mapped workspace UID
   and the supervisor UID (owner/default named-user entries and ACL mask), so
   container-created files remain readable/writable/deletable by the
   supervisor and supervisor-created files remain writable by the container.
   Rootless idmapped mounts are not available on this host, so ACLs are the
   verified mechanism rather than idmapped mounts.
4. Verifies the launched runtime PID's host UID/GID by reading
   `/proc/<pid>/status`: every real/effective/saved/fs UID and GID must lie in
   the allocated subordinate ranges and must differ from the supervisor IDs.
   On mismatch, launch fails closed: the runtime is stopped/removed, guard and
   network state are cleaned up, and the error is audited. Existing
   running/restarted mapped containers are re-verified; failure stops them via
   the local restart-block path.

Mapped containers launched inside the enforced namespace wrapper persist a
private `0600` wrapper-state file under the workspace runtime directory. Stop,
pause/unpause and remove re-enter that saved user+net namespace through the
fixed `nsenter`/`unshare` wrapper because host-side Podman cannot signal the
subordinate-UID process directly. Host-visible `TMPDIR` for mapped runs is
`/tmp` (not the private `0700` runtime temp dir) because crun creates
intermediate bind-mount mountpoints after entering the workspace user
namespace and cannot traverse the supervisor's private tree. Preflight when
mapping is enabled additionally requires executable `newuidmap`, `newgidmap`
and `setfacl`.

`_resources()['host_guard']` reports honest status fields: `enabled`,
`status`, `host_user`, allocated `subuid_*`/`subgid_*` range, configured and
resolved `backend`, systemd `unit` or cgroup path, `scope_active`,
`timer_enforced`, `limits`, `identity_mapping_requested`,
`runtime_uidmap_applied` (true only after verification against an active
scope), `runtime_process` (`pid`, `host_uid`, `host_gid`, `host_uids`,
`host_gids`) and `mapping_layout` (Podman specs/arguments and expected host
IDs) when applied, plus an `identity_note` describing the actual state.

Honest limits and what is **not** provided:

- **Rootless host identity mapping has real host-UID effect but no Linux
  account.** With `--host-guard-identity-mapping`, the verified rootless
  container process host credentials are subordinate UIDs/GIDs from
  `/etc/subuid`/`/etc/subgid` (not the supervisor UID/GID), using rootless
  `newuidmap`/`newgidmap` semantics. It still does not create a Linux account
  or `/etc/passwd` entry and remains an unprivileged rootless process; it is
  not a separate host login identity. Without the mapping flag (default),
  `--userns=keep-id` leaves the process on the supervisor host UID/GID and the
  old limitation applies.
- **No rootless idmapped mounts.** Unprivileged `mount_setattr` ID-mapping
  fails with `Operation not permitted` on this kernel/host and Podman
  documents its bind-mount `idmap` option as rootful-only. Bind mounts
  therefore use POSIX ACLs instead. Files created inside the container are
  owned by the workspace subordinate UID/GID on the host and the supervisor
  retains named-user ACL access; if container code explicitly changes its own
  file/directory modes to remove ACL/group access (for example `chmod 000`),
  the supervisor cannot chmod them back because it is not their owner. That
  can break snapshots/cleanup and is a remaining rootless/idmap limitation.
- **VM profiles cannot use subordinate identity mapping.** Enabling
  `--host-guard-identity-mapping` with a `kvm-vm` profile fails closed; QEMU
  runs as the unprivileged service user and no guest UID-range mapping is
  claimed. Network-enforced mapped containers also rely on the saved wrapper
  state; if that state is corrupted, the holder namespace exits, or the
  private runtime state is removed while a mapped container still runs,
  lifecycle/cleanup operations fail closed rather than silently using host
  networking or supervisor UID signals.
- **Cgroup attachment scope.** The supervisor attaches the verified container
  init PID (or verified QEMU PID) and relies on cgroup inheritance for its
  children. It does not independently enumerate/attach conmon or every
  pre-existing descendant, and rootless Podman's own cgroup manager may manage
  sibling scopes; Podman-under-systemd-unit nesting was not verified end-to-end
  on this host. Limits apply to processes actually present in the workspace
  scope; failure to attach fails closed.
- **Backend availability.** The configured backend must be usable when
  enabled: `systemd` requires `systemd-run`/`systemctl --user`; `cgroup`
  requires a user-owned writable delegated cgroup v2 subtree exposing
  `cpu`, `memory` and `pids`; `auto` tries systemd then delegated cgroup and
  fails closed if neither is available. Preflight checks private state
  directory usability, subordinate ID availability for the configured range
  size, and backend capability when enabled; disabled preflight reports a
  warning only.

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

## Optional companion services: package reporting and review worker

Both companions are disabled by default so the core lifecycle behavior is
unchanged unless explicitly configured. They run from `WorkspaceSupervisor.tick()`
after the workspace state report and before the local audit queue is flushed,
only while the control plane is online (`GET /state` succeeded or cached
offline mode is not active). They never change workspace lifecycle state,
policy, or reconciliation results; the `tick()` result keys are unchanged.
Each run is rate-limited by `companion_interval_seconds` (default `30`,
validated `5..3600`), persisted in local supervisor metadata, and every
executed run records one local audit event with `event_type='companion'`
(`action='package_reporting'` or `action='review_worker'`, outcome `applied`
or `failed`). Diagnostics are bounded and the bearer token is never included.

Enable package gate decision reporting with `--package-reporting` and
`--package-gate-data-dir PATH` (an existing real directory readable/writable
by the supervisor user; `/gate.sqlite3` is opened read/write, or created in
schema form on first sync), optionally `--package-gate-workspace ID`
(default `default`). Matching environment variables are
`GUARDIAN_SUPERVISOR_PACKAGE_REPORTING`,
`GUARDIAN_SUPERVISOR_PACKAGE_GATE_DATA` and
`GUARDIAN_SUPERVISOR_PACKAGE_GATE_WORKSPACE`. Each run opens
`guardian_package_gate.storage.Storage` on `gate.sqlite3`, constructs
`SupervisorPackageReporter` for the supervisor URL/workspace/token, and calls
`sync_decisions(storage, reporter, package_gate_workspace_id, limit=100)`.
It only reads the local package-gate decision DB and submits reports over the
supervisor API; it never executes package code.

Enable the dynamic review-analysis companion with `--review-worker`. Optional
flags are `--review-worker-command "python3 main.py"` (argv-only, parsed
without a shell and restricted to the review runner's allow-list: `python3`
plus a relative `.py` script, no shell metacharacters), `--review-worker-timeout`
(default `30`, validated `1..300` at configuration; the review runner itself
requires `5..120` and an out-of-range value is reported as a companion failure
without touching reviews), and `--review-worker-age-profile under8|eight12|teen`
(default `eight12`). Matching environment variables are
`GUARDIAN_SUPERVISOR_REVIEW_WORKER`,
`GUARDIAN_SUPERVISOR_REVIEW_WORKER_COMMAND`,
`GUARDIAN_SUPERVISOR_REVIEW_WORKER_TIMEOUT` and
`GUARDIAN_SUPERVISOR_REVIEW_WORKER_AGE_PROFILE`; the shared interval is
`--companion-interval` / `GUARDIAN_SUPERVISOR_COMPANION_INTERVAL`.

Each review-worker run polls `list_reviews()`, considers only reviews whose
status is `allowed`, `needs_parent_review` or `blocked` and whose serialized
record has no `dynamic_analysis`, and analyzes at most three per tick. Reviews
with an existing `dynamic_analysis` or already recorded in the bounded
(200-entry) processed-id local metadata are skipped. It requires the workspace
project directory to exist and the configured script path to be present in it,
then invokes `ReviewAnalysisWorker.analyze_review` with the current workspace
project directory, configured command/timeout and age profile, attaching the
bounded advisory payload through the supervisor review API. A missing project
or script is a clean skip; runner failures are recorded by the existing worker
as failed advisory evidence, and unexpected bridge/worker errors are audited as
non-fatal `companion` failures. Analysis never changes the review outcome or
workspace lifecycle, and failed processing is not marked as processed so it can
be retried.

Honest limits of the companion wiring:

- **Review snapshots are not stored by the control plane.** The control plane
  stores review metadata, not the project file snapshot from the original
  review request. The worker therefore analyzes the current workspace project
  directory using the configured command; it is not a historical snapshot of
  what was requested at review creation time.
- **Review analysis requires the current project layout.** If the workspace
  project directory or configured script is missing (for example before launch
  or after clean reset), the companion skips instead of fabricating evidence.
  It also relies on the review runner's runtime (`podman`/configured tools and
  local image) exactly as the standalone worker does; no separate sandbox is
  created by the supervisor.
- **Package gate storage is a local shared path.** Reporting reads whichever
  package gate SQLite database is mounted/configured at
  `package_gate_data_dir`; the supervisor does not run the package gate service,
  provision the path, or synchronize decisions from any other location.
- **No arbitrary shell or package execution.** The companion command is a
  validated argv list run by the review runner service; configuration rejects
  shell strings, non-`python3` interpreters, absolute/traversing script paths
  and unsupported arguments. Package reporting never imports or executes
  package artifacts.
- **Failures are non-fatal and rate-limited.** Network, storage, import or
  worker errors append a bounded local `companion` failure audit event and are
  otherwise ignored by reconciliation; the failed run still counts against the
  companion interval. Offline ticks skip both companions entirely.

Preflight adds informational/failing checks when companions are enabled:
`package_reporting` verifies the gate data directory is readable/writable and
any existing `gate.sqlite3` opens as SQLite; `review_worker` verifies the
review-runner sibling package is importable and reports the validated argv
command. Disabled companions are reported as warnings.

## Explicit limitations of this increment

Do **not** describe this as complete isolation or as making a workspace "safe".

- Default workspaces share the supervisor's host UID. Optional
  `guardian_host_guard` reserves per-workspace subordinate UID/GID ranges and
  enforces cgroup/systemd CPU/memory/PID/timer bounds. With
  `--host-guard-identity-mapping`, rootless Podman containers actually run
  with the allocated subordinate host UID/GID (verified via `/proc`) and bind
  mounts use POSIX ACLs because rootless idmapped mounts are unavailable. It
  still creates no host Linux account, does not map VM profiles, and explicit
  container `chmod` can remove supervisor ACL access; see the host guard
  limits above.
- Container profiles default to no network (`--network=none`). Optional
  `guardian_net_enforce` wiring supplies a rootless gateway-only namespace
  through the tested `nsenter`/`unshare` wrapper. `network_runtime_label`
  reports `gateway-configured` when a gateway admin is configured without
  enforcement; `_resources()` reports `gateway-enforced` only while a verified
  workspace namespace is active, and `none` for VMs. Network enforcement still
  requires subordinate UID/GID mappings for the service user and the host
  wrapper tools; without them launch fails closed.
- Gateway policy sync preserves existing gateway `package_mirrors`; the
  supervisor does not provision mirrors or wire package clients to them yet.
- The local image catalogue is verified as an Ed25519-signed manifest against
  locally trusted keys (`profile@version -> local sha256 image ID`). VM base
  images use a separate signed manifest (`profile@version -> base_image_path +
  sha256`). Signature verification of the image blobs/registry provenance
  itself remains a build pipeline gate, not a supervisor responsibility.
- Disk usage and session time are checked on each supervisor polling cycle by
  default. Optional `guardian_host_guard` with the `systemd` backend adds an
  independent kernel/systemd `RuntimeMaxSec` timer plus cgroup CPU/memory/PID
  bounds; its direct `cgroup` backend has no kernel timer. Scheduled snapshots
  are also tick-based on that poll and remain local-only; off-device encrypted
  backup and user-facing export are not implemented yet.
- Package reports and review requests can be submitted through the loopback
  services (`guardian-package-gate`, `guardian-review-runner`,
  `guardian-transfer`, `guardian-viewer`) or `scripts/workspace_simulator.py`;
  the supervisor daemon does not embed a package/review queue, only the
  optional opt-in companion loops described above (package decision reporting
  and one-shot review dynamic analysis, both disabled by default).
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
- For optional network enforcement: unprivileged user namespaces,
  subordinate UID/GID ranges for the service user in `/etc/subuid` and
  `/etc/subgid` (with `newuidmap`/`newgidmap`), `unshare`, `nsenter`, `nft`
  usable from a user+net namespace, `pasta` and `ip`. The supervisor's
  `PodmanRuntime` wrapper uses `nsenter` and `unshare` and fails closed if any
  of these are unavailable.
- For optional host identity/cgroup enforcement: subordinate UID/GID ranges
  for the service user in `/etc/subuid` and `/etc/subgid` large enough for the
  configured `host_guard_range_size` per workspace, plus a usable systemd user
  manager (`systemd-run`/`systemctl --user`) and/or a user-owned writable
  delegated cgroup v2 subtree with `cpu`, `memory` and `pids` controllers.
  With `--host-guard-identity-mapping`, also executable `newuidmap`,
  `newgidmap` and `setfacl`, plus an accessible host `/tmp` for mapped
  container mount helpers.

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
validated `/proc/<pid>/ns/net` path to `PodmanRuntime`, which runs Podman
inside that namespace through the fixed `nsenter`/`unshare` wrapper with
`--network=host` (only inside the wrapper). Without network enforcement the
existing `--network=none` behavior is unchanged. The supervisor cleans the
namespace up on stop, reset, delete, crash recovery and limit/gateway-failure
stops. Preparation or wrapper failures fail closed with an audited action error
and no fallback to host networking; the supervisor does not pass arbitrary
environment or arguments into the wrapper. `security-lab` VMs always remain
`-nic none` and never use this namespace.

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
and its state directory when enabled, host guard private state directory,
subordinate UID/GID availability for the configured range and
systemd/delegated-cgroup backend capability when enabled, identity-mapping
tool availability (`newuidmap`, `newgidmap`, `setfacl`) when enabled, and, when
configured, gateway admin reachability. Passing preflight is an installation check, not a security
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
`python -m pip install ./platform/vm_runtime ./platform/net_enforce ./platform/host_guard`.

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
PYTHONPATH=supervisor:host_guard:net_enforce ./server/.venv/bin/python -m pytest -q supervisor/tests
# 135 passed on this host (includes 3 real-host container tests)
PYTHONPATH=supervisor ./server/.venv/bin/python -m pytest -q server/tests/test_workspace_supervisor_integration.py
```

The integration test runs the real Flask app over HTTP and verifies key
registration, state reporting, launch/pause reconciliation and signed audit
batch chain continuation end to end.

Real-host identity mapping verification (allocates a real subordinate range,
launches a rootless Podman container with it, checks host `/proc` UID/GID,
project/env ACL writes and both direct and enforced-network-wrapper cleanup):
```bash
PYTHONPATH=supervisor:host_guard:net_enforce ./server/.venv/bin/python -m pytest -q \
  supervisor/tests/test_identity_mapping_real_host.py
```
On this Fedora 45 host (rootless Podman 6.2.1, `jordanh:524288:65536`), both
real-host tests passed: the workspace PID reported host UID/GID `524288`
(inside the allocated range, not supervisor `1000`), container-created files
were owned `524288:524288` and writable by the supervisor through ACLs, and
stop/remove/workspace deletion succeeded directly and inside an enforced
`nsenter`/`unshare` user+net namespace.

`test_network_enforcement_real_host.py` launches a real rootless container
through `PodmanRuntime` with `guardian_net_enforce`, using a locally built probe
image from a local Python base image. It skips only when the host lacks
rootless Podman, rootless nftables, user namespaces/subuid mappings, or a local
Python base image. On a capable host it asserts the container shares the holder
netns, allowed gateway-port traffic succeeds, a non-allowed host listener and
external `1.1.1.1:443` are dropped, bind mounts are writable, pasta/nft rules
are present, and host-side stop/remove work.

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
