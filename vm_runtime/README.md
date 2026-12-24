# guardian-vm-runtime

A fixed **QEMU/KVM process engine and control surface** for Guardian workspace
VMs. It boots a caller-supplied qcow2 base image into a per-workspace qcow2
overlay, exposes two host directories through 9p (`project` and `env`), optionally
attaches a read-only seed ISO, and controls the process over QMP.

It is designed to be usable as an alternate local runtime behind
`guardian_supervisor` with the same lifecycle shape:

```python
from pathlib import Path
from guardian_vm_runtime import VMRuntime, VMSpec

spec = VMSpec(
    public_id='ws_abcdefghijklmnop',
    image_path=Path('/srv/guardian/images/lab.qcow2'),
    project_dir=Path('/srv/guardian/ws/ws_abcdefghijklmnop/project'),
    env_dir=Path('/srv/guardian/ws/ws_abcdefghijklmnop/env'),
    cpu_cores=2,
    memory_mb=2048,
    base_sha256='<optional 64-char sha256>',
    display_port=None,          # or e.g. 5901 -> -display vnc=127.0.0.1:<value>
    seed_iso=None,              # optional regular, non-symlink ISO file
    sinkhole_port=None,         # optional review-only host loopback sinkhole port
)
runtime = VMRuntime(state_dir=Path('/srv/guardian/vm-state'))
runtime.status('ws_abcdefghijklmnop')          # None | 'running' | 'paused' | 'stopped'
runtime.launch(spec)                           # returns public_id
runtime.pause('ws_abcdefghijklmnop')           # returns 'paused'
runtime.unpause('ws_abcdefghijklmnop')         # returns 'running'
runtime.stop('ws_abcdefghijklmnop')
runtime.remove('ws_abcdefghijklmnop')          # True if removed
```

## Public API

* `VMSpec` — validated, immutable launch description:
  * `public_id`: `ws_` plus 12–32 `[A-Za-z0-9_-]` characters.
  * `image_path`: absolute path to an existing regular qcow2 file (never a symlink).
  * `base_sha256`: optional 64-character sha256 hex digest verified before launch.
  * `project_dir`, `env_dir`: absolute existing directories, owned by the current
    user, not symlinks, and containing no `:` or `,`.
  * `cpu_cores` 1–4, `memory_mb` 512–8192 (booleans rejected).
  * `display_port`: optional 1–65535; only appears as
    `-display vnc=127.0.0.1:<display_port>` (never another bind host).
  * `seed_iso`: optional absolute regular seed ISO file, never a symlink.
  * `sinkhole_port`: optional 1–65535 host loopback synthetic sinkhole port,
    default `None`/off. Only when set, replaces `-nic none` with a restricted
    QEMU user-mode network and one explicit `guestfwd` forward (see below).
* `VMRuntime(qemu_path, qemu_img_path, state_dir, kvm_device, command_timeout,
  require_kvm)` — refuses root, validates absolute executable paths, and (when
  `require_kvm=True`) requires Linux with readable/writable `/dev/kvm`.
* `status(public_id)`, `launch(spec)`, `pause(public_id)`, `unpause(public_id)`,
  `stop(public_id)`, `remove(public_id, missing_ok=False)`.
* `build_vm_argv(spec, vm_dir)` — pure helper returning the fixed QEMU argv
  (without the executable).
* `verify_base_image(spec, qemu_img_path=..., command_timeout=...)` — checks the
  qcow2 magic, optional pinned sha256, and `qemu-img info --output=json` metadata.
* `QMPClient` — small stdlib Unix-socket QMP client (greeting, capabilities,
  events, command errors, EOF and timeouts).
* `BoundaryError`, `RuntimeFailure`, `QMPError`, `VMError`.

### Fixed QEMU invocation

The only arguments ever constructed are:

```
-enable-kvm -machine q35 -cpu host -smp <cores> -m <mb>
-nodefaults -no-user-config
  -nic none
  # OR, only when sinkhole_port is set (review-only opt-in):
  -netdev user,id=guardsink,restrict=on,guestfwd=tcp:10.0.2.100:8080-cmd:/usr/bin/nc 127.0.0.1:<sinkhole_port>
  -device virtio-net-pci,netdev=guardsink
-drive file=<vm_dir>/overlay.qcow2,if=virtio,format=qcow2
-virtfs local,path=<project_dir>,mount_tag=project,security_model=none,readonly=off
-virtfs local,path=<env_dir>,mount_tag=env,security_model=none,readonly=off
-display none   OR   -display vnc=127.0.0.1:<display_port>
[-drive file=<vm_dir>/seed.iso,media=cdrom,readonly=on]
-qmp unix:<vm_dir>/qmp.sock,server=on,wait=off
-pidfile <vm_dir>/qemu.pid -daemonize
```

Calls use argv lists only (`shell=False`) with a sanitized environment (`PATH`,
locale, `TZ`, `TMPDIR` only) and timeouts. By default there is no networking,
USB, GPU, passthrough, arbitrary device, or arbitrary host mount. The optional
seed ISO is copied into the per-VM directory with mode `0400` and attached
read-only. State lives under `<state_dir>/vms/<public_id>` (mode `0700`);
`remove()` deletes that directory only and preserves `project_dir` and `env_dir`.

### Opt-in restricted sinkhole network

`sinkhole_port` is deliberately separate from the default no-network boundary.
When set (for example by `guardian_review_runner`'s review-only sinkhole test),
`-nic none` is replaced by a single QEMU user-mode netdev with `restrict=on`
(no host/general network routing) and one `guestfwd` rule that spawns the fixed
host command `/usr/bin/nc 127.0.0.1:<sinkhole_port>` per guest connection to
`10.0.2.100:8080`. There is no `hostfwd`, no `0.0.0.0` bind, and no arbitrary
netdev/device flags. Guest-side `/etc/hosts` mapping for the synthetic hostname
`sinkhole.guardian.invalid` is the guest agent's responsibility; this runtime
only builds the fixed QEMU arguments. The host sinkhole must bind `127.0.0.1`,
and `/usr/bin/nc` must exist on the host for guest connections to work.

## Status / process rules

* No VM directory → `status()` returns `None`.
* VM directory present but no live verified process → stale `qemu.pid` and
  `qmp.sock` are cleaned and `status()` returns `'stopped'`.
* A pidfile PID is trusted only when `/proc/<pid>/cmdline` contains both `qemu`
  and this VM's overlay path (and the process is not a zombie). On non-Linux /
  no `/proc`, liveness falls back to the pidfile.
* Live VMs are queried with QMP `query-status`: `running` / `paused` / other
  mapped to `stopped`.
* `pause` sends QMP `stop`; `unpause` sends QMP `cont`; `stop` sends QMP `quit`,
  waits briefly, then signals only the verified exact PID with `SIGTERM` and
  `SIGKILL` if needed. Unrelated processes whose PID is in a stale pidfile are
  never signalled.

## CLI selftest

```
PYTHONPATH=. python -m guardian_vm_runtime selftest --state-dir /tmp/guardian-vm-selftest
```

This creates a temporary blank qcow2 disk and performs a real lifecycle inside
`--state-dir` (requires QEMU, qemu-img and KVM).

## Tests

```
PYTHONPATH=vm_runtime ./server/.venv/bin/python -m pytest -q vm_runtime/tests --disable-warnings
```

Tests include fixed-argv and validation checks, a QMP client test server, a
fake QEMU wrapper exercising the full lifecycle, stale-PID safety, and a real
KVM/QEMU blank-disk test (skipped when `qemu-system-x86_64`, `qemu-img`,
`/dev/kvm` access, or a non-root user is unavailable).

## Honest limits

* **Process engine and control only.** No guest OS image, desktop environment,
  RFB/VNC server, 9p mount/service units, login flow, or guest agent is
  included. Supply a real qcow2 image and configure the guest (including 9p
  support) yourself.
* **No guest-side enforcement or visibility.** By default `-nic none` removes
  QEMU's network device, but this package does not inspect or enforce anything
  inside the guest; there is no guest agent, syscall filtering, cgroup memory
  limiting, or in-VM policy.
* **Review-only sinkhole option is not general network support.** When
  `sinkhole_port` is explicitly set, the guest has a restricted QEMU user-mode
  netdev with one `guestfwd` to a host loopback synthetic sinkhole and no
  external routing; it is not internet access, not a proxy, and not validated
  as a hardened security boundary. A guest could still reach any service the
  fixed netcat command is pointed at on host loopback, so only point it at a
  controlled synthetic sinkhole and keep it off by default.
* **Not a complete escape-proof boundary.** QEMU/KVM and the host kernel remain
  the security boundary. QEMU runs as the caller's non-root UID with access to
  `project_dir` and `env_dir`; 9p shares are host directories writable by the
  guest. Apply host hardening, patching and monitoring; this is not a guarantee
  against malicious guests.
* **Linux/KVM only.** No Windows host support and no non-KVM accelerator mode
  (`-enable-kvm -cpu host` is always used). Running as root is refused.
* **VNC is unauthenticated and loopback-only.** No password, TLS, or token is
  configured for VNC. Note that the value is passed verbatim as QEMU's
  `vnc=127.0.0.1:<value>` display argument (QEMU interprets it as a VNC display
  number and normally binds TCP port 5900+N; it is not a generic RFB proxy).
  Do not treat it as a hardened remote-desktop endpoint.
* **Base image trust is caller-provided.** qcow2 magic/format and optional
  sha256 are checked, but there is no signature verification, image signing,
  or protection against a caller-authorized base image being swapped between
  verification and guest boot.
* **No snapshots, migration, hotplug, USB/GPU passthrough, or arbitrary QEMU
  flags.** Overlays are ephemeral per launch; VMs use `q35`, virtio disk, and
  fixed CPU/memory arguments only.
* **QMP access is filesystem-permission based.** The QMP socket and pidfile live
  in a `0700` directory; there is no additional QMP authentication.
