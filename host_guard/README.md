# guardian_host_guard

Rootless Linux per-workspace **host identity** and **kernel cgroup** guard
primitives for the Guardian containment boundary. The package itself is
pure-stdlib Python (3.11+); the sibling workspace supervisor optionally wires
these primitives into its launch/stop lifecycle (disabled by default).

It provides:

1. **Subordinate UID/GID identity allocation** from `/etc/subuid` and
   `/etc/subgid`, with deterministic, non-overlapping, persistent reservations
   per workspace, rootless-Podman `--uidmap`/`--gidmap` argument helpers,
   mapping-layout reporting, `/proc` process host-ID verification and
   backing-path helpers.
2. **Kernel cgroup v2 enforcement** through a transient systemd user unit
   (`MemoryMax`, `MemorySwapMax=0`, `CPUQuota`, `TasksMax`, `RuntimeMaxSec`) or
   a directly managed delegated cgroup v2 subtree
   (`memory.max`, `memory.swap.max`, `cpu.max`, `pids.max`). Backend selection
   and operations fail closed when neither is safely available.
3. **`HostGuard` orchestration** of identity allocation + scope lifecycle with
   persisted, locked, private state, idempotency and stale-state cleanup that
   never signals stored/unverified PIDs.
4. A small CLI: `python -m guardian_host_guard status|allocate|release|prepare`.

## Rootless identity model and its limits

`WorkspaceIdentity` contains:

```
public_id, host_user,
subuid_start, subuid_count, subgid_start, subgid_count,
state ("active"|"released"), created_at, updated_at, released_at
```

Allocation behaviour:

- Reads `/etc/subuid` and `/etc/subgid` (paths are injectable for tests).
- Parses `owner:start:count` lines, ignores comments/blank lines, rejects
  malformed lines, out-of-range/invalid ranges and overlapping ranges
  (`IdentityError` / `IdentityCollisionError`).
- Allocates a configurable `range_size` (default `65536`) per workspace with
  deterministic first-fit in ascending host ID order, subtracting ranges owned
  by other users and all active workspace reservations. Subuid and subgid are
  allocated independently from their respective files.
- If no free gap of the requested size exists, raises
  `InsufficientSubordinateIdsError`; if active persisted allocations or input
  ranges overlap, raises `IdentityCollisionError`.
- `allocate(public_id, range_size=None)` / `reserve(...)` are idempotent for
  the same workspace and range size; changing range size requires release
  first. `release(public_id)` marks the record released (retained for audit)
  and frees the IDs for reuse. `get(...)`, `list_records(...)` expose state.
- Persisted in `state_dir/identity_state.json` (mode `0600`) with an exclusive
  `flock` on `state_dir/.identity.lock` (mode `0600`), atomic temp-file +
  `fsync` + rename writes, `state_dir` verified as a real user-owned `0700`
  directory, and all state reads/writes using `O_NOFOLLOW`/symlink rejection.
  Corrupt JSON, wrong `host_user`, wrong schema/mode or symlinked state fail
  closed with typed errors.

### What this is and is not

The allocated IDs are **subordinate host UID/GIDs authorized for the current
rootless user via newuidmap/newgidmap**. Rootless Podman can map them into a
container user namespace with explicit mappings (rootless Podman resolves host
IDs through an intermediate namespace, so `@<host_id>` specs are used). The
optional supervisor integration applies them when
`--host-guard-identity-mapping` is enabled and verifies the host-visible
process IDs. This package itself **does not**:

- create a Linux account or `/etc/passwd` entry (that requires root);
- give the workspace a separate host login identity from the host user;
- implement idmapped mounts: rootless `mount_setattr` ID-mapping is not
  permitted on this kernel/host and Podman documents bind `idmap` as
  rootful-only. The supervisor instead synchronizes POSIX ACLs on the
  bind-mounted `project`/`env` trees so both the supervisor and workspace UIDs
  can read/write files;
- escape or change the rootless host user's privileges; the host process is
  still an unprivileged user namespace credential, and mapping container UID 0
  to a subordinate host ID does not gain host-root rights;
- apply mappings by itself: callers must pass the returned Podman arguments
  and verify the launched process with `verify_process_identity`.

Helpers:

```python
uid_map_spec(identity)                 # "0:<subuid_start>:<subuid_count>"
gid_map_spec(identity)                 # "0:<subgid_start>:<subgid_count>"
uid_map_arguments(identity)            # ["--uidmap", "..."]
gid_map_arguments(identity)            # ["--gidmap", "..."]
idmap_arguments(identity)              # both literal map fragments
podman_uid_map_spec(identity)          # "0:@<subuid_start>:<subuid_count>"
podman_gid_map_spec(identity)          # "0:@<subgid_start>:<subgid_count>"
podman_uid_map_arguments(identity)     # ["--uidmap", "..."]
podman_gid_map_arguments(identity)     # ["--gidmap", "..."]
podman_idmap_arguments(identity)       # both rootless-Podman fragments
mapping_layout(identity)               # expected host/container IDs + args
process_host_identity(pid)             # /proc/<pid>/status Uid/Gid reader
verify_process_identity(pid, identity) # fail-closed range/supervisor check
backing_storage_dir(identity, root)    # root/identities/<public_id>
ensure_identity_storage(identity, root)# creates private 0700 directory
identity_environment(identity, storage_root=None)
```

`podman_*` helpers emit rootless-Podman `@<host_id>` specs for container UID/GID
0 mapped to the allocated subordinate start/count. `verify_process_identity`
reads `/proc/<pid>/status` and requires every real/effective/saved/fs UID and
GID to lie inside the allocated subordinate ranges and the effective IDs to
differ from the supervisor IDs; any mismatch raises `IdentityMappingError`.
`mapping_layout` reports the expected container/host IDs, Podman arguments,
supervisor IDs and `idmapped_mounts: false`.

`identity_environment` returns `GUARDIAN_WORKSPACE_ID`, `GUARDIAN_HOST_USER`,
`GUARDIAN_SUBUID_START/COUNT`, `GUARDIAN_SUBGID_START/COUNT`, `GUARDIAN_UIDMAP`,
`GUARDIAN_GIDMAP` and optional `GUARDIAN_IDENTITY_STORAGE`.

On the verification host `/etc/subuid` and `/etc/subgid` both contain
`jordanh:524288:65536`. With the default `range_size=65536` that single
65536-ID block supports **one** workspace; choose a smaller configured
`range_size` (for example `4096` or `8192`) to host multiple workspaces from
the same block.

## Resource limits and bounds

`CgroupLimits` is a frozen, strictly validated dataclass:

| field | bounds | default | systemd property / cgroup file |
|---|---|---|---|
| `cpu_cores` | `1..4` | `2` | `CPUQuota=<cores*100>%` / `cpu.max = <cores*100000> 100000` |
| `memory_mb` | `512..8192` | `4096` | `MemoryMax=<bytes>` (+ `MemorySwapMax=0`) / `memory.max`, `memory.swap.max=0` |
| `pids` | `1..256` | `256` | `TasksMax` / `pids.max` |
| `runtime_sec` | `1..28800` | `7200` | `RuntimeMaxSec` (systemd only) |

CPU and memory bounds match the supervisor policy (`cpu_cores 1..4`,
`memory_mb 512..8192`), PIDs matches `PIDS_LIMIT=256`, and the runtime ceiling
matches the 480-minute supervisor maximum. `from_policy(...)` accepts a
supervisor-style policy mapping (with or without a `quotas` wrapper) and
validates `session_minutes` strictly in `15..480`, converting it to
`runtime_sec`; the lower `runtime_sec=1` is allowed for short-lived scopes and
enforcement probes. Booleans, floats, wrong types and out-of-policy values
raise `LimitError`.

### systemd user backend (primary)

`CgroupGuard(backend="systemd")` uses a transient user service unit named
`guardian-workspace-<public_id>.service` via:

```
systemd-run --user --unit=guardian-workspace-<id>.service \
  --property=MemoryMax=<bytes> --property=MemorySwapMax=0 \
  --property=CPUQuota=<percent>% --property=TasksMax=<pids> \
  --property=RuntimeMaxSec=<seconds> --collect -- <command...>
```

The default command when none is supplied is `<sleep> infinity`, which holds
the bounded cgroup until `RuntimeMaxSec` expires. Callers can pass a fixed
argv command (no shell is used; command arguments follow `--` and cannot inject
options or shell syntax). All descendants inherit the unit cgroup; additional
verified PIDs can be attached by writing to the unit's `cgroup.procs` after
checking the unit is active and the control-group path is inside the cgroup
mount. The supervisor can later pass its long-lived service argv to
`HostGuard.prepare(..., command=[...])` so service children start inside the
bounded unit hierarchy. **Caveat:** whether rootless Podman's own cgroup manager
places conmon/container scopes as descendants of this unit or asks the user
manager for a sibling scope has not been verified here; that integration must
be checked (or processes attached/launched with the appropriate cgroup manager)
before relying on Podman-level nesting.

Operations (`start`, `attach`, `update`, `status`, `stop`, `cleanup`):

- `start` checks existing unit first; an active unit with matching limits is
  idempotent, an active unit with different mutable limits is updated, and
  stale/failed loaded units are stopped/reset before starting. After
  `systemd-run`, the unit must read back as active or start fails closed and
  cleans up.
- `update` applies `MemoryMax`, `MemorySwapMax=0`, `CPUQuota`, `TasksMax` via
  `systemctl --user set-property` and verifies read-back. **`RuntimeMaxSec` is
  immutable on an existing unit** (verified on this host: setting it via
  `set-property` fails with `Cannot set property RuntimeMaxUSec`); `update`
  raises before changing anything and the orchestrator fails closed (cleans up
  and releases) if a policy timer change is requested on a live workspace.
- `status` parses `systemctl --user show` (`LoadState`, `ActiveState`,
  `SubState`, `ControlGroup`, memory/CPU/PID/runtime properties) and reports
  `ScopeStatus` including `timer_enforced`.
- `stop` calls `systemctl --user stop <validated-unit>`; `cleanup` also
  `reset-failed` and verifies the unit is no longer active. Unit names are
  validated against a strict regex; no arbitrary unit or PID is ever signaled.

`build_systemd_run_argv(command, unit=..., limits=..., scope=False, wait=False,
collect=True, systemd_run_path=..., working_directory=...)` is a pure argv
builder usable independently. It rejects invalid/empty/NUL commands, unit name
injection, scope+wait conflicts and non-absolute paths.

### Direct delegated cgroup v2 backend (fallback)

`CgroupGuard(backend="cgroup")` is used when explicitly requested or when
`backend="auto"` finds systemd unavailable. It requires a delegated cgroup v2
subtree whose directory is owned and writable by the current euid and whose
`cgroup.controllers` includes `cpu`, `memory`, `pids`; missing controllers in
`cgroup.subtree_control` are enabled by writing `+cpu +memory +pids` (and
verified), otherwise it fails closed with `CgroupUnavailableError`.

- Default root discovery reads `/proc/self/cgroup` (`0::...`), walks up the
  cgroup mount and selects the highest user-owned writable ancestor exposing
  `cgroup.controllers`. On the verification host this resolves to
  `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service`. An explicit
  `cgroup_root=` can be injected (required for testing or non-standard layouts).
- Workspace directory: `<root>/guardian-workspace-<public_id>` (real directory,
  symlink rejected).
- `start`/`update` write `memory.max`, `memory.swap.max` (`0`) if present,
  `cpu.max` (`<quota> 100000`) and `pids.max`, then read them back. Any write
  failure on start/update removes the scope (killing its cgroup members via
  `cgroup.kill`) to fail closed.
- `attach` validates PID > 1, not the guard process, `/proc/<pid>` exists, and
  verifies the PID appears in `cgroup.procs`.
- `stop`/`cleanup` write `1` to the workspace's `cgroup.kill` (kernel kills
  only processes verified to be in that exact cgroup), then `rmdir` the
  workspace cgroup. If `cgroup.kill` is absent and the cgroup is populated,
  `rmdir` fails and the operation raises—**no PID is ever passed to
  `kill(2)`**.
- **Limitation:** the direct cgroup backend enforces CPU, memory, swap and PID
  bounds only. It has **no kernel timer** for `RuntimeMaxSec`; `ScopeStatus`
  reports `timer_enforced=False`. Only the systemd backend enforces the timer.

### Fail-closed behaviour

`backend="auto"` tries systemd (executable tools + `systemctl --user
show-environment` probe) then delegated cgroup v2. If neither works, all
operations raise `CgroupUnavailableError` with both reasons. Tests inject fake
systemd scripts and an in-memory `CgroupFS` to exercise these paths without
root.

## `HostGuard` orchestrator

```python
from pathlib import Path
from guardian_host_guard import HostGuard, HostGuardConfig

guard = HostGuard(HostGuardConfig(
    state_dir=Path("/path/to/private/state"),
    host_user="jordanh",
    range_size=4096,
    backend="auto",
))
prepared = guard.prepare("ws_example", {
    "cpu_cores": 2, "memory_mb": 4096, "session_minutes": 120,
})
```

- `prepare(public_id, policy, *, command=None, range_size=None)` validates the
  id/policy/command, allocates the identity, starts/enforces the scope and
  persists the workspace record in `state_dir/guard_state.json` (0600, locked
  with `.guard.lock`, atomic writes; `state_dir` is 0700).
  - Same workspace + same policy: idempotent (no new unit, same identity).
  - Live workspace with changed mutable policy: updates scope limits and
    record; immutable runtime change or update failure stops/cleans the scope
    and releases the identity (fail closed).
  - Stale inactive scope or mismatched identity record: cleans the old scope
    safely, releases/reallocates identity and starts fresh.
  - Start or state-write failure: cleans scope and newly allocated identity.
  - Returned dict contains `public_id`, `state`, `idempotent`, `identity`,
    `limits`, `backend`, `scope`, timestamps.
- `status(public_id=None)` returns one workspace status (`absent`, `allocated`,
  `released`, `active`, `stale`) or a listing with identities; it never mutates
  state.
- `cleanup(public_id)` cleans the recorded scope using its recorded backend,
  releases the identity and removes the guard record; safe to call repeatedly
  (`released` false when nothing was active). If there is no record and no
  backend, it still releases an identity-only allocation and marks
  `scope_cleanup_skipped=true`.
- `cleanup_stale()` scans recorded workspaces and cleans any whose scope is
  inactive or whose identity is inconsistent. Cleanup only calls exact
  validated systemd unit operations or writes `cgroup.kill`/`rmdir` on the
  exact workspace cgroup; **no recorded PID is stored or signaled**. Tests
  monkeypatch `os.kill`/`os.killpg` to fail and verify cleanup still succeeds.

## CLI

Common options go **after** the subcommand:

```bash
PYTHONPATH=platform/host_guard platform/server/.venv/bin/python -m guardian_host_guard \
  allocate --public-id ws_demo --state-dir /path/state --range-size 4096 \
  --subuid-file /etc/subuid --subgid-file /etc/subgid

python -m guardian_host_guard status --state-dir ./state --public-id ws_demo
python -m guardian_host_guard release --state-dir ./state --public-id ws_demo
python -m guardian_host_guard prepare --state-dir ./state --public-id ws_demo \
  --cpu-cores 1 --memory-mb 512 --pids 64 --runtime-sec 1
```

`--backend auto|systemd|cgroup`, `--systemd-run`, `--systemctl`,
`--cgroup-root`, `--cgroup-mount`, `--host-user`, `--subuid-file`,
`--subgid-file` and `--range-size` are accepted by every subcommand. Errors are
printed to stderr and exit code `2`; success prints JSON.

## Tests and verification actually performed

Run from `platform`:

```bash
PYTHONPATH=host_guard ./server/.venv/bin/python -m pytest -q host_guard/tests --disable-warnings
# 132 passed (includes 7 real-host tests; no skips on this host)
PYTHONPATH=host_guard ./server/.venv/bin/python -m pytest -q host_guard/tests/test_real_host.py
```

Unit tests (125 tests) use fake systemd scripts (logging argv and simulating
unit state/control-group dirs), an in-memory cgroup FS, synthetic
`subuid`/`subgid` files and monkeypatched `os.kill` to cover validation,
collision/insufficiency, locking/concurrency, permissions/symlinks, state
corruption, backend selection, argv construction, fail-closed cleanup,
idempotency and CLI (including a `python -m guardian_host_guard` subprocess).

### Real-host evidence on this host

Host facts observed: Linux rootless user `jordanh` (uid 1000);
`/etc/subuid` and `/etc/subgid` contain `jordanh:524288:65536`;
`newuidmap` and `newgidmap` are present at `/usr/bin`;
`podman 6.2.1`; cgroup v2 mounted at `/sys/fs/cgroup` with controllers
`cpuset cpu io memory hugetlb pids rdma misc dmem`;
`/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service` is owned by
`jordanh`, has `subtree_control` `cpu io memory pids`, and direct `mkdir`,
`memory.max`/`cpu.max`/`pids.max` writes and `cgroup.kill` work; systemd 262
(`262.2-1.fc45`), user manager state `degraded` but transient units work.

The real-host tests in `tests/test_real_host.py` actually verified:

1. **SubID parsing/allocation** from the real `/etc/subuid`/`/etc/subgid` into a
   temporary state dir: allocated a 1024-ID range inside
   `jordanh:524288:65536` (first-fit start `524288`), then released it.
2. **Required timer/memory probe**:
   `systemd-run --user --unit=... --collect --property=MemoryMax=64M
   --property=RuntimeMaxSec=1 --wait /bin/sh -c 'exec /bin/sleep 10'` exited
   non-zero in ~1.2 s with `Finished with result: timeout` (the kernel/systemd
   timer terminated it instead of waiting 10 s).
3. **Kernel memory enforcement probe**:
   `systemd-run --user ... --property=MemoryMax=32M
   --property=MemorySwapMax=0 --property=RuntimeMaxSec=10` running Python that
   touches 64 MiB was killed by the kernel: `result: oom-kill`,
   `Main processes terminated with: code=killed, status=9/KILL`,
   `Memory peak: 32M (swap: 0B)`.
4. **`CgroupGuard` systemd lifecycle**: started
   `guardian-workspace-ws_real_<hex>.service` with `cpu=1, memory=512MB,
   pids=64, runtime_sec=2`; status read back the limits and
   `timer_enforced=True`; the unit became inactive after the timer; cleanup
   stopped/reset it.
5. **`CgroupGuard` direct delegated cgroup lifecycle**: discovered the
   user-owned `user@1000.service` subtree, created a unique
   `guardian-workspace-ws_real_<hex>` cgroup, verified `memory.max=536870912`,
   `cpu.max` starting `100000`, `pids.max=32`, attached a real `sleep` child
   and confirmed its `/proc/<pid>/cgroup` membership, then `cgroup.kill` +
   `rmdir` removed the cgroup and killed the child.
6. **`HostGuard` real-host orchestration**: allocated a real subordinate range
   from `/etc/subuid`/`/etc/subgid`, started a 1-second systemd workspace unit
   with pinned limits and 0600 guard state, observed the timer make the
   workspace `stale`, and ran `cleanup_stale()` with `os.kill`/`os.killpg`
   monkeypatched to fail (allocation released, record removed, no PID signal).
7. Real `systemctl --user set-property` with `MemoryMax`, `MemorySwapMax`,
   `CPUQuota`, `TasksMax` returned success and read back; setting
   `RuntimeMaxSec` via `set-property` failed as documented.
8. **Real rootless Podman mapped identity**: allocated a 1024-ID subordinate
   range from `/etc/subuid`/`/etc/subgid`, launched a local Python container
   with `--uidmap 0:@<subuid_start>:1024 --gidmap 0:@<subgid_start>:1024
   --user 0:0 --network=none --read-only --cap-drop=ALL`, read host
   `/proc/<pid>/status` via `verify_process_identity` and confirmed the
   container init process host UID/GID equal the allocated subordinate starts
   (`524288`/`524288`), inside the reserved range and different from
   supervisor `jordanh` UID/GID `1000`/`1000`; removed the container and
   released the allocation. (The supervisor real-host tests additionally
   verify writable `project`/`env` mounts, supervisor/container file ownership,
   ACL cleanup and the enforced network namespace wrapper.)

### Explicit limitations and things not verified

- **No rootless idmapped mounts.** `mount --bind --map-users=...` inside a
  rootless user namespace failed with `mount_setattr() failed: cannot set
  ID-mapping: Operation not permitted` on this host, and Podman documents the
  volume `idmap` option as rootful-only. The supervisor therefore applies POSIX
  ACLs (`setfacl`) instead. Files created inside a mapped container are owned
  by the workspace subordinate UID/GID on the host; the supervisor retains
  access via ACL entries, but container code that explicitly `chmod`s its own
  files/directories to remove ACL access cannot be repaired by the supervisor
  because it is not the file owner.
- **No Linux account / host login identity.** No `/etc/passwd` entry or host
  account is created. The mapped workspace process is still an unprivileged
  rootless user namespace process; only its host-visible UID/GID credentials
  are mapped to the allocated subordinate range. VM profiles do not map
  subordinate identities and fail closed if mapping is requested.
- **Cgroup scope nesting remains unverified.** Rootless Podman cgroup nesting
  inside the systemd workspace unit was not verified end-to-end; Podman may
  create its own user-manager scope. No claim is made that `attach(pid)` or
  launching Podman under the unit captures every Podman child without
  supervisor-side verification.
- **Mapped namespace wrapper state.** Mapped containers launched inside the
  enforced network namespace wrapper store a private wrapper-state file so
  stop/pause/remove can re-enter that user+net namespace; host Podman cannot
  reliably signal the subordinate-UID process directly. If that private state
  or holder namespace is removed while a mapped container still runs, cleanup
  fails closed. Mapped runs also use host `/tmp` for `TMPDIR` because crun's
  intermediate mountpoint helper cannot traverse the supervisor's private
  `0700` runtime directory after entering the workspace user namespace.
- The direct cgroup backend does **not** enforce `RuntimeMaxSec` (no timer).
- The systemd user manager reports `degraded` (unrelated user units/services);
  transient units work, but this is not a claim of a fully healthy session.
- Packaging installation and release-check integration were not touched; this
  package remains self-contained in `platform/host_guard/`.

Supervisor integration (optional, disabled by default): `WorkspaceSupervisor`
can call `HostGuard.prepare`, `HostGuard.attach`, `HostGuard.status` and
`HostGuard.cleanup` around workspace launch/stop/reset/delete/limit/crash
recovery, and `--preflight` / `HostGuard.preflight()` probe identity range
availability and cgroup backend capability without allocating or starting a
scope. With the separate opt-in `--host-guard-identity-mapping`, the supervisor
uses `podman_idmap_arguments`/`mapping_layout`, applies mount ACLs and calls
`verify_process_identity` on the runtime PID, failing closed on mismatch. Its
real-host test `supervisor/tests/test_identity_mapping_real_host.py` verified
host UID/GID `524288`/`524288` for direct and enforced-network-namespace
containers, container-created file ownership `524288:524288`, supervisor ACL
read/write, and stop/remove/workspace cleanup. Podman-under-unit cgroup nesting
remains unverified as documented above.
