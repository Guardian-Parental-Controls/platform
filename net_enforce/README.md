# guardian_net_enforce

Rootless Linux per-workspace network enforcement for Guardian workspaces. Each
workspace gets a persistent user+network namespace whose nftables policy is
default-deny, plus a pasta instance that maps the guest-facing gateway address
(`10.0.2.2` by default) to the host loopback interface. Workspace traffic is
therefore restricted to:

- loopback (`lo`) inside the workspace namespace,
- established/related connections,
- TCP to `gateway_host` on the configured gateway ports (web/package/project lanes),
- UDP/TCP port 53 only to `gateway_host` and any configured `dns_servers`,
- optionally ICMPv4 to `gateway_host` when `allow_icmp=True`,
- everything else is dropped (including internet, LAN, metadata IPs, other
  loopback ports, UDP other than DNS, and IPv6 egress).

The package is pure-stdlib Python and is designed to be integrated into the
Guardian supervisor; it does not modify the supervisor itself.

## Requirements (host)

- Linux with unprivileged user namespaces enabled.
- Rootless networking tools available as executable files (defaults shown):
  - `/usr/bin/unshare`
  - `/usr/bin/nsenter`
  - `/usr/bin/ip`
  - `/usr/bin/nft` (with nftables usable from a user+net namespace)
  - `/usr/bin/pasta` (passt/pasta user-mode networking)
- A private `state_dir` owned by the service user, mode `0700`.
- Subordinate UID/GID ranges for the service user in `/etc/subuid` and
  `/etc/subgid` (plus `newuidmap`/`newgidmap`), because the namespace holder
  maps them with `unshare --map-auto`. Rootless Podman `--userns=keep-id`,
  explicit subordinate-identity mappings and ID-mapped storage layers also
  require these subordinate mappings.
- Host `/etc/resolv.conf` should contain a usable nameserver if gateway DNS
  forwarding is needed (the first IPv4 nameserver is passed to pasta as
  `--dns-host`).

Tested on this host with: `pasta 0^20261204.ga39d958-1.fc45.x86_64`,
rootless user uid 1000 with subordinate ranges in `/etc/subuid` and
`/etc/subgid`, unprivileged userns enabled, and `unshare`/`nsenter`/`ip`/`nft`
from `/usr/bin`.

### Real host behavior discovered during implementation

- `unshare --user --map-root-user --map-auto --net <sleep> infinity` creates a
  persistent namespace holder; the spawned PID is the holder whose
  `/proc/<pid>/ns/net` is the workspace namespace. `--map-auto` adds the
  service user's subordinate UID/GID range to the holder user namespace, which
  is required to run a rootless Podman container inside it (notably for
  `--userns=keep-id` and ID-mapped overlay layers).
- `nsenter --target <pid> --user --net --preserve-credentials <cmd>` works from
  the owning unprivileged user and is used for `ip link set lo up` and for
  `nft -c -f -` / `nft -f -` / `nft list table ...`.
- pasta's `--netns PATH` / `--netns-only` modes did not work rootless on this
  host (`Operation not permitted`). Attaching by target PID works, and requires
  `--no-netns-quit --foreground --config-net` plus explicit `-4`,
  `--address`, `--gateway`, `--map-host-loopback`, `--dns-forward`, and
  `--dns-host` options. The PID is passed as the final positional argument.
- Without an explicit `--dns-host`, pasta mapped DNS to host `127.0.0.1:53`
  instead of forwarding to the host resolver (`127.0.0.53` on systemd-resolved
  hosts). The enforcer reads `/etc/resolv.conf` and passes `--dns-host`.
- pasta's `-P/--pid FILE` is written once initialization is complete (also in
  `--foreground` mode), so `prepare()` waits for that file and never returns
  before the guest interface and rules are ready.

## Public API

```python
from pathlib import Path
from guardian_net_enforce import (
    NetEnforceConfig,
    NetworkEnforceError,
    NetworkEnforcer,
    network_rules,
    validate_nft_syntax,
)
```

### `NetEnforceConfig`

Frozen dataclass with explicit validation:

```python
NetEnforceConfig(
    state_dir: Path,
    gateway_ports: tuple[int, ...] = (80, 443, 8080),
    gateway_host: str = "10.0.2.2",          # IPv4 literal only; no hostnames
    dns_servers: tuple[str, ...] = (),       # IPv4 literals; gateway is also allowed
    unshare_path: Path = Path("/usr/bin/unshare"),
    pasta_path: Path = Path("/usr/bin/pasta"),
    nft_path: Path = Path("/usr/bin/nft"),
    nsenter_path: Path = Path("/usr/bin/nsenter"),
    allow_icmp: bool = False,
    command_timeout: float = 15.0,
)
```

Validation:

- `state_dir` must be (or is created as) a real directory, owned by the current
  user, mode `0700`, readable/writable/executable. Symlinks, non-directories,
  foreign owners, and group/other-accessible modes are rejected.
- `gateway_ports` must be a non-empty iterable of integers in `1..65535`
  (duplicates removed preserving order; booleans rejected).
- `gateway_host` and every `dns_servers` entry must be plain IPv4 addresses
  (hostnames, CIDRs, IPv6, unspecified/multicast/broadcast addresses rejected).
- executable paths must be absolute, existing, executable files.
- `allow_icmp` must be `bool`; `command_timeout` must be a positive finite
  number.

### `NetworkEnforcer(config)`

#### `prepare(public_id, *, gateway_ports=None, gateway_host=None) -> dict`

Creates or reuses a dedicated workspace namespace and returns:

```python
{
    "public_id": "ws_...",
    "namespace_path": "/proc/<holder_pid>/ns/net",
    "holder_pid": <int>,
    "gateway_host": "10.0.2.2",
    "gateway_ports": [80, 443, 8080],
    "mode": "gateway-only",
    "rules_installed": True,
    "pasta_started": True,
}
```

Behavior:

- Validates `public_id` as `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` without `..`.
  (Supervisor IDs such as `ws_<12..32 chars>` match.)
- Reuses an existing live holder only if the recorded PID still has the exact
  recorded start time, fixed holder cmdline, network namespace link, and user
  namespace link, and the recorded namespace is not the host/enforcer netns.
  Otherwise stale state is replaced without signaling any unverified PID.
- Starts the holder with fixed argv (no shell, no injection):

  ```
  <unshare_path> --user --map-root-user --map-auto --net <sleep_path> infinity
  ```

- Brings up `lo` with `nsenter --target PID --user --net
  --preserve-credentials <ip_path> link set lo up`.
- Generates rules with `network_rules(...)`, validates with `nft -c -f -`,
  applies atomically with `nft -f -` (all inside the namespace via nsenter and
  stdin), then verifies with `nft list table inet guardian_net`.
- Starts pasta attached to the holder PID with fixed argv (no shell):

  ```
  <pasta_path> --foreground --quiet --no-netns-quit --config-net -4
    --address <guest>/24 --gateway <gateway_host>
    --map-host-loopback <gateway_host> --dns <gateway_host>
    [--dns <dns_server>...] --dns-forward <gateway_host>
    [--dns-host <host resolv nameserver>] --pid <state>/pasta.ready <holder_pid>
  ```

  The guest address is derived in the same `/24` as `gateway_host`
  (for `10.0.2.2` it is `10.0.2.15`, the pasta-style default).
- **Fail closed:** if loopback setup, nft syntax check, nft apply, rules
  verification, or pasta startup fails, the recorded pasta/holder processes
  are stopped with exact-PID verification, workspace state is removed, and
  `NetworkEnforceError` is raised. A prepared namespace is never returned
  before rules are loaded and verified.

State layout under `state_dir`:

```
state_dir/net/<public_id>/
  holder.pid          # holder PID (decimal)
  holder.starttime    # /proc/<pid>/stat field 22
  pasta.pid
  pasta.starttime
  metadata.json       # public_id, holder/pasta argv + identity, netns/userns links, policy
  rules.nft           # last applied ruleset
  holder.log / pasta.log
  lock
```

#### `namespace_for(public_id) -> str | None`

Returns `/proc/<holder_pid>/ns/net` only when the recorded holder is still the
same live process, namespaces match the recorded links, and
`rules_installed` is true. Returns `None` for missing, stale, corrupt, or
unverified state. Intended for the supervisor to pass to the container runtime.

#### `status(public_id) -> dict | None`

Returns `None` when no state directory exists for the workspace. Otherwise
returns a dict with:

```
public_id, active, namespace_path, holder_pid, holder_alive,
pasta_pid, pasta_alive, pasta_started, gateway_host, gateway_ports,
mode ("gateway-only"), rules_installed
```

`active` is true only when the holder identity is valid and rules are recorded
as installed.

#### `cleanup(public_id) -> bool`

Idempotent. Returns `False` when there is no workspace state. Otherwise:

- Verifies the recorded pasta PID by `/proc` start time and exact recorded
  cmdline before signaling.
- Verifies the recorded holder by `/proc` start time, exact fixed cmdline,
  `/proc/<pid>/ns/net` link, and `/proc/<pid>/ns/user` link before signaling.
- Never kills a PID that does not match its recorded identity (protects against
  PID reuse/unrelated processes), and never uses process groups or shell.
- Sends `SIGTERM`, waits, escalates to `SIGKILL` only after re-verifying the
  same process, reaps its own children where possible, removes the workspace
  state directory, and returns `True`.

### Rules helpers

`network_rules(gateway_host, gateway_ports=(80, 443, 8080), dns_servers=(),
allow_icmp=False) -> str` is a pure generator producing an nftables script that
atomically replaces only `table inet guardian_net` (`add table` / `delete
table` / table definition in one batch). All three hooks (`input`, `output`,
`forward`) have `policy drop`. IPv4 only; IPv6 is dropped by default unless it
is loopback.

`validate_nft_syntax(rules, nft_path, *, nsenter_path=None, holder_pid=None,
timeout=15.0) -> None` runs `nft -c -f -` (optionally via
`nsenter --target PID --user --net --preserve-credentials`), feeding the script
on stdin with no shell, and raises `NetworkEnforceError` on failure.

## Supervisor integration contract

Suggested wiring (supervisor code itself is not part of this package):

1. Construct one enforcer at supervisor startup with a private state directory,
   e.g. `Path(supervisor_state_dir) / "net_enforce"` (created `0700`), and the
   gateway lane ports:

   ```python
   enforcer = NetworkEnforcer(NetEnforceConfig(
       state_dir=Path(supervisor_state_dir) / "net_enforce",
       gateway_ports=(web_port, package_port, project_port),
       gateway_host="10.0.2.2",
       dns_servers=(),          # gateway-only DNS via pasta forwarder
       command_timeout=15.0,
   ))
   ```

   Keep the gateway lane listeners bound on host loopback (`127.0.0.1`) at
   those ports (the gateway currently defaults to loopback). pasta maps guest
   `gateway_host` connections to host `127.0.0.1:<same port>`.

2. Before launching a workspace container:

   ```python
   result = enforcer.prepare(spec.public_id)
   # result["namespace_path"] == f"/proc/{result['holder_pid']}/ns/net"
   ```

   If the supervisor changes gateway ports or `gateway_host`, call `prepare`
   again with `gateway_ports=...` / `gateway_host=...`; rules are reapplied
   atomically and pasta is restarted if its fixed argv changed. Do not expose
   arbitrary workspace input to these arguments.

3. Obtain the namespace for the runtime:

   ```python
   ns_path = enforcer.namespace_for(spec.public_id)
   if ns_path is None:
       # call prepare() again or fail closed
   ```

   The container runtime must not pass this path directly to rootless Podman
   (`--network=ns:...` fails rootless; see the next section). The supervisor's
   `PodmanRuntime` launches a fixed wrapper that enters
   `/proc/<holder_pid>/ns/net` (and the holder user namespace) first, creates a
   private mount namespace inside it, and runs Podman with `--network=host`
   **inside that enforced namespace**. The container process therefore shares
   the holder netns, never the host netns. The container's `/etc/resolv.conf`
   (or runtime DNS configuration) must point at `gateway_host` or one of
   `dns_servers`; pasta's `--dns` option advertises the resolver via DHCP/NDP,
   but pasta does not edit container files.

4. On container stop/remove, workspace delete, failure, or crash recovery:
   stop/remove the container first, then call `enforcer.cleanup(spec.public_id)`.
   `cleanup` is idempotent. `status(public_id)` can be used for health checks.

### Rootless Podman integration (tested on this host)

Passing `--network=ns:/proc/<holder_pid>/ns/net` directly to rootless Podman
6.2.1 on this host failed before container creation with:

```
Error: cannot find specified network namespace path: faccessat /proc/<pid>/ns/net: permission denied
```

Rootless Podman re-executes in its own user namespace and cannot open the
`/proc/<pid>/ns/net` of a sibling user namespace owned by the service user,
even though the supervisor user itself can read it and `nsenter` works.

The supervisor runtime uses this tested workaround instead:

```
nsenter --target <holder_pid> --user --net --preserve-credentials \
  unshare --mount --propagation private \
  podman ... --network=host ...
```

- `nsenter` enters the verified holder user+net namespace before Podman starts,
  so Podman and its containers only ever see the enforced namespace. The
  holder's `--map-auto` mappings let Podman run rootless with
  `--userns=keep-id`.
- `unshare --mount --propagation private` gives Podman a private mount
  namespace inside the holder user namespace so overlay storage can be made
  private; without it Podman failed `failed to make mount private`.
- The wrapper sets the same internal environment Podman uses for its rootless
  re-exec (`_CONTAINERS_USERNS_CONFIGURED=done`, `_CONTAINERS_ROOTLESS_UID`,
  `_CONTAINERS_ROOTLESS_GID`) so Podman treats the already-entered holder user
  namespace as its rootless namespace and does not re-exec into a sibling one.
  It also uses a private `XDG_RUNTIME_DIR`/`TMPDIR` under the supervised
  workspace state directory so host add/remove/stop/pause/status operations use
  the same rootless runtime state. Image storage remains the service user's
  normal rootless storage so pinned local image IDs are found.
- Only inside the wrapper is the runtime argument translated from
  `--network=ns:<path>` to `--network=host`. All fixed isolation flags
  (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`, seccomp, limits,
  bind mounts) remain intact. On Podman 6.2.1 the literal
  `--security-opt=seccomp=default` token is resolved to the installed default
  profile path (`/usr/share/containers/seccomp.json`) because this Podman
  version treats the literal word `default` as a filename.
- Environment is allow-listed/sanitized; the supervisor token is never passed,
  no shell is used, and any wrapper or Podman failure fails closed with no
  fallback to host networking.
- When the supervisor enables `guardian_host_guard` identity mapping, the
  wrapped Podman args retain explicit rootless `--uidmap 0:@<subuid>:<count>`
  / `--gidmap 0:@<subgid>:<count>` and `--user 0:0`, so the container init
  process has the workspace subordinate host UID/GID inside the same enforced
  user+net namespace. The runtime stores a private `0600` wrapper-state file
  per wrapped container and uses the same `nsenter`/`unshare` wrapper for
  stop/pause/remove because host-side Podman cannot signal a subordinate-UID
  process directly. Real-host verification confirmed host UID/GID `524288`,
  same holder netns (not host netns), writable project/env ACL mounts, and
  successful stop/remove/workspace deletion.

Real-host verification through the supervisor runtime confirmed: the container
process shares the holder netns (not the host netns), allowed `10.0.2.2:<port>`
reaches a host loopback TCP listener, a non-allowed port with a real listener
is dropped, direct `1.1.1.1:443` is dropped, project bind mounts are writable,
nftables rules and pasta are active in the namespace, and host-side
stop/remove lifecycle operations succeed. Host-side `podman exec` is not used
by the supervisor and was not reliable in testing; the real-host test runs its
probe as the container's main command.

## Honest limitations

- Requires unprivileged user namespaces, subordinate UID/GID mappings
  (`/etc/subuid`/`/etc/subgid`), nftables usable in a user+net namespace, and
  pasta. Without them `prepare()` raises `NetworkEnforceError` (fail closed).
- This enforces traffic for processes that actually run inside the managed
  workspace netns. It does not isolate host processes or containers started
  without joining that netns. `--network=none` remains the supervisor default
  unless network enforcement is enabled; when enabled, the supervisor uses the
  tested namespace wrapper and never falls back to host networking.
- Only IPv4 is configured for the guest (`pasta -4`). nftables uses `inet`
  tables with default drop, so IPv6 egress is dropped (including link-local);
  only `lo` IPv6 is allowed. There is no IPv6 gateway/allowlist support.
- UDP is allowed only for DNS (port 53) to the gateway and configured
  `dns_servers`; all other UDP is dropped. TCP is allowed only to
  `gateway_host` on configured gateway ports. No inbound connections are
  allowed except established/related replies and loopback.
- ICMPv4 (when `allow_icmp=True`) is allowed only to `gateway_host`; there is no
  general ICMP allowance. ICMP error handling relies on conntrack
  established/related rules.
- No LAN/private/metadata allowlist; everything outside the gateway host and
  gateway ports/DNS is dropped by default. `gateway_host` itself is trusted, so
  configure it only as the pasta guest gateway address (default `10.0.2.2`).
- DNS to `gateway_host` is forwarded by pasta to the host's first nameserver
  parsed from `/etc/resolv.conf`. If the host resolver is unavailable or the
  config has no usable nameserver, gateway DNS may fail; explicitly configured
  IPv4 `dns_servers` are allowed directly and passed to pasta via `--dns`.
- The gateway listeners must be reachable from the host side of pasta's
  loopback mapping (e.g. bind `127.0.0.1` on the configured ports). If the
  gateway binds a different interface/address, it may not be reachable through
  `--map-host-loopback`.
- pasta maps the gateway guest address to host loopback; this relies on
  pasta's user-mode networking and cannot provide raw sockets or arbitrary
  protocols.
- The guest address is derived in the `/24` of `gateway_host`. A gateway
  address that is the network or broadcast address of its `/24` is rejected;
  custom subnets other than `/24` are not supported.
- Corrupt/unverifiable metadata causes `cleanup()` to remove state without
  killing the PID (to avoid signaling unrelated/reused processes), which can
  leave an orphaned holder/pasta process for manual cleanup. Valid metadata is
  always written atomically and includes start times and command lines.
- The holder PID process is `sleep infinity`; if the host reboots or the
  process is killed externally, the namespace disappears and `namespace_for`
  returns `None` until `prepare()` recreates it.
- No systemd unit, cgroup ownership, seccomp, or resource limits are provided
  by this package; those remain supervisor/runtime responsibilities.
- The supervisor's namespace wrapper relies on Podman's internal rootless
  environment variables (`_CONTAINERS_USERNS_CONFIGURED`,
  `_CONTAINERS_ROOTLESS_UID`, `_CONTAINERS_ROOTLESS_GID`). Those are tested
  with rootless Podman 6.2.1 on the development host; a future Podman change to
  that internal re-exec contract would fail closed rather than fall back to
  host networking.

## Tests

Run from `platform/`:

```bash
PYTHONPATH=net_enforce ./server/.venv/bin/python -m pytest -q net_enforce/tests --disable-warnings
```

The suite contains:

- `test_config.py`: config validation and private state directory.
- `test_rules.py`: pure ruleset generation, DNS/ICMP/ports, fake-nft syntax
  validation, fixed argv/no shell.
- `test_enforcer_unit.py`: fake executables for unshare/nsenter/nft/pasta,
  fixed argv and stdin rules verification, fail-closed behavior on nft/pasta
  failures, cleanup only exact verified PIDs, stale PID/PID reuse handling,
  idempotent cleanup, corrupt state handling.
- `test_real_host.py`: real unshare+nsenter+nft+pasta test. Skips only when
  kernel user namespaces/nftables/pasta tools are unavailable. It verifies
  `nft list ruleset` contains default-drop chains and the allowed port, that
  a local host TCP server on the allowed gateway port is reachable from the
  namespace, that the same gateway host on a non-allowed port (even with a
  host listener present) is dropped, that direct external TCP `1.1.1.1:443`
  is dropped, and that cleanup removes processes/state.
