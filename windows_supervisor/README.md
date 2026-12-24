# Guardian Workspaces Windows Supervisor

`guardian_windows_supervisor` is the Windows endpoint service for Guardian
Workspaces. It reconciles the same declarative control-plane contract as the
Linux supervisor in `platform/supervisor/`, but targets two Windows backends:

- **Hyper-V** (`--backend hyperv`): one isolated generation-2 Hyper-V VM per
  workspace using a per-workspace differencing `.vhdx` disk. The VM has **no
  network adapter and is never connected to a Hyper-V switch**, no GPU or USB
  passthrough, and CPU/memory bounds come from the policy quotas.
- **Hardened WSL2** (`--backend wsl2`): a fixed `wsl.exe -d <distro> -- ...`
  invocation runs a pre-loaded image with rootless Podman and fixed hardening
  flags (`--network=none`, read-only rootfs, `--cap-drop=ALL`,
  `no-new-privileges`, `userns=keep-id`, only the managed `project` and `env`
  directories shared).

## Honest status and test coverage

**This package and its tests have only been unit/fake-runner verified on
Linux. No actual Windows host, Hyper-V VM, or WSL2 distribution was run in
this environment.**

Specifically:

- Tests inject fake command runners, fake runtimes and fake API clients. They
  verify the fixed argv arrays, environment sanitization, boundary checks,
  signed bootstrap verification, audit chain, CLI/config parsing and reconcile
  flow. They do not prove that real Windows PowerShell/Hyper-V cmdlets or a
  real WSL2 distro behave identically.
- The Hyper-V `.vhdx` guest desktop image, PowerShell script execution, VM
  boot/desktop integration and per-workspace guest experience have **not** been
  validated end to end on Windows.
- WSL2 distro hardening (non-root default WSL user, rootless Podman install,
  `/etc/wsl.conf`, DrvFs permissions/caching, image pre-load) has **not** been
  validated end to end. Operators must configure and verify the distro.
- Project/env sharing in the Hyper-V backend is a documented seam **disabled in
  this MVP**: there is no guest mount yet. The host-side `project` and `env`
  directories are managed, reset and quota-checked by the supervisor, but the
  guest VM does not currently see them.
- The fixed isolation boundary is enforced **independently of the control
  plane** (`REQUIRED_BOUNDARY` in `security.py` is a local constant; a weakened
  bootstrap record is rejected). The control plane cannot send commands,
  mounts, network switches, GPU/USB options, environment variables or image
  URLs.
- **There is still no OS-level network routing through the Guardian gateway on
  Windows.** Workspaces remain offline at the runtime layer: WSL2 containers
  run with `--network=none`, and Hyper-V VMs have no network adapter. The fixed
  `package_gate_required` boundary flag does not mean gateway routing is wired
  up on Windows.
- This is not complete isolation and does not make a workspace "safe". Do not
  describe it as such.

## Implemented contract

- Polls `GET /api/workspaces/supervisor/<workspace>/state` with the
  workspace-scoped Bearer token (no environment proxy, no redirects).
- Creates or loads one Ed25519 signing key (mode `0600` where POSIX modes
  apply) and registers it with the control plane.
- Verifies an optional Ed25519 `control_signature` on every bootstrap using a
  pinned local `control_trusted_keys_file` JSON map (`key_id -> base64 raw
  Ed25519 public key`). The signed payload is canonical JSON of the bootstrap
  with `control_signature` removed, matching the server's
  `control_signing.py` algorithm exactly.
- Independently validates the fixed boundary map against the control-plane
  invariants before acting.
- Reconciles `desired_state` values `running`, `paused`, `stopped`, `deleted`
  and only the fixed pending actions `launch`, `pause`, `stop`, `reset_tools`,
  `reset_clean`, `delete`. Unknown actions/states are refused before any
  runtime call.
- `reset_tools` recreates only the managed `env` directory; `reset_clean`
  wipes managed `project` and `env` directories and restarts if the desired
  state is `running`.
- Reports observed state and resources (backend/runtime label, `network:
  none`, disk usage/quota, profile/policy version).
- Checks disk quota before launch and on each running poll, and enforces the
  policy session time limit. Exceeding a limit stops the workspace and blocks
  automatic relaunch until the desired revision changes.
- Caches the signed bootstrap locally and, when a control trusted-keys file is
  configured, re-verifies the signature before using the cache offline. Without
  a trust file, offline cache signature verification is disabled for legacy
  development setups (same caveat as the Linux supervisor).
- Maintains an append-only SQLite audit queue with triggers that reject deletes
  and edits of event content. Events are hash-chained, batches are Ed25519
  signed with the server-compatible batch payload, and failed flushes keep the
  queue for deterministic retry.
- The supervisor token and other host secrets are never forwarded into the
  WSL2/PowerShell child environment or runtime arguments.

## Configuration

`WindowsSupervisorConfig` accepts:

| Field | CLI flag | Environment (`GUARDIAN_WINDOWS_SUPERVISOR_*` or aliases) |
| --- | --- | --- |
| `server_url` | `--server-url` | `SERVER_URL` / `GUARDIAN_SUPERVISOR_SERVER_URL` |
| `workspace_public_id` | `--workspace` | `WORKSPACE` / `WORKSPACE_ID` / `GUARDIAN_WORKSPACE_ID` |
| token or `token_file` | `--token-file` | `TOKEN_FILE` / `TOKEN` (aliases and `GUARDIAN_WORKSPACE_TOKEN*`) |
| `state_dir` | `--state-dir` | `STATE_DIR` |
| `workspaces_root` | `--workspaces-root` | `WORKSPACES_ROOT` |
| `backend` (`hyperv`/`wsl2`) | `--backend` | `BACKEND` |
| `wsl_distro` (required for `wsl2`) | `--wsl-distro` | `WSL_DISTRO` |
| `hyperv_switch` (must be empty) | `--hyperv-switch` | `HYPERV_SWITCH` |
| `vm_image_path` (required for `hyperv`) | `--vm-image` | `VM_IMAGE` / `VM_IMAGE_PATH` |
| `images_file`, `image_trusted_keys_file` | `--images-file`, `--image-trusted-keys` | `IMAGES_FILE`, `IMAGE_TRUSTED_KEYS` |
| `control_trusted_keys_file` | `--control-trusted-keys` | `CONTROL_TRUSTED_KEYS` |
| `wsl_podman_path` | `--wsl-podman` | `WSL_PODMAN` |
| `poll_interval`, `supervisor_id`, `log_level` | `--poll-interval`, `--supervisor-id`, `--log-level` | same names |

Validation rules:

- `server_url` must be `https` or loopback `http` (`127.0.0.1`, `localhost`,
  `::1`) without credentials/query/fragment.
- Workspace id matches `^ws_[A-Za-z0-9_-]{12,32}$`; token starts `gws_sup_`.
- `state_dir`, `workspaces_root`, token, image/trusted-key and VM image paths
  must be absolute local paths. Both POSIX paths (used by Linux unit tests) and
  local Windows drive paths (`C:\...`, `D:\...`) are accepted; UNC paths and
  relative paths are rejected. `state_dir` and `workspaces_root` may not
  overlap (case-insensitive component comparison for Windows paths).
- Where host permission bits are meaningful (POSIX; including Linux tests),
  existing `state_dir` must be private (`0700`), `workspaces_root` must not be
  group/world writable, token files must be `0600` regular non-symlink files,
  and trusted-key files must not be group/other writable. On Windows the best
  available protection is the local profile ACL; POSIX mode-bit checks are
  skipped there.
- `hyperv_switch` must be empty; any non-empty switch value is rejected.
- `vm_image_path` must be an existing regular non-symlink `.vhdx` file on the
  local host for the `hyperv` backend.

### Example (WSL2, one cycle)

```powershell
python -m guardian_windows_supervisor `
  --server-url https://guardian.example `
  --workspace ws_REPLACE_WITH_ID `
  --token-file C:\ProgramData\Guardian\Supervisor\token `
  --state-dir C:\ProgramData\Guardian\Supervisor `
  --workspaces-root D:\Guardian\Workspaces `
  --backend wsl2 `
  --wsl-distro GuardianUbuntu `
  --images-file C:\ProgramData\Guardian\Supervisor\images.json `
  --image-trusted-keys C:\ProgramData\Guardian\Supervisor\image_trusted_keys.json `
  --control-trusted-keys C:\ProgramData\Guardian\Supervisor\control_trusted_keys.json `
  --once
```

### Example (Hyper-V, one cycle)

```powershell
python -m guardian_windows_supervisor `
  --server-url https://guardian.example `
  --workspace ws_REPLACE_WITH_ID `
  --token-file C:\ProgramData\Guardian\Supervisor\token `
  --state-dir C:\ProgramData\Guardian\Supervisor `
  --workspaces-root D:\Guardian\Workspaces `
  --backend hyperv `
  --vm-image D:\Guardian\Images\workspace-base.vhdx `
  --control-trusted-keys C:\ProgramData\Guardian\Supervisor\control_trusted_keys.json `
  --once
```

`--once` prints one JSON reconciliation result. One process per state
directory is enforced with an exclusive lock (`fcntl` on POSIX, `msvcrt` on
Windows; the Windows import is lazy so the package/tests run on Linux).

## Backend details and boundaries

### WSL2 backend

Fixed command shape (argv list, no shell):

```text
wsl.exe -d <distro> -- /usr/bin/podman run --detach
  --name guardian-ws-<workspace> --pull=never --restart=no
  --userns=keep-id --read-only
  --tmpfs /tmp:... --tmpfs /run:...
  --cap-drop=ALL --security-opt=no-new-privileges --security-opt=seccomp=default
  --pids-limit 256 --memory <N>m --memory-swap <N>m --cpus <N>
  --network=none
  --volume <project>:/workspace/project:rw
  --volume <env>:/workspace/env:rw
  --workdir /workspace/project --stop-timeout 10 <pinned sha256 image>
```

- Image IDs come only from a locally signed image catalogue
  (`guardian-workspace-image-catalogue-v1`, Ed25519, `profile@version ->
  sha256:<64 hex>`); the control plane cannot supply image URLs. Profiles with
  `requires_vm` or a non-`rootless-podman` runtime are rejected.
- Only the managed `project` and `env` host paths are translated to WSL mount
  paths (`C:\... -> /mnt/c/...`) and passed as the two volumes. Paths must be
  absolute, non-root, and free of comma/colon/quote/control injection
  characters.
- **WSL2 filesystem sharing limits:** the default WSL2 Windows filesystem
  bridge (DrvFs/9p or virtiofs depending on Windows/WSL version) gives the
  distro access to host directories under `/mnt/<drive>`. Permissions, file
  change notifications, case sensitivity, `chmod`/`chown`, symlink handling
  and performance differ from a native ext4 disk. A project directory on
  Windows storage is therefore shared across the WSL boundary, not isolated
  inside a separate VM filesystem. Operators should verify their distro's
  `/etc/wsl.conf` mount options and permissions; a future iteration can keep
  workspace data inside the distro VHDX instead.
- WSL2 is not a dedicated VM per workspace: all WSL2 workspaces share the
  supervisor's WSL2 distro/VM. Hardening depends on a dedicated non-root WSL
  default user, rootless Podman, no `WSLENV` secret forwarding (the runtime
  does not set `WSLENV` and sanitizes host environment to an allow-list), and
  distro patching. Rootless Podman is expected inside the distro at the fixed
  `/usr/bin/podman` path (configurable via `--wsl-podman` only as an absolute
  POSIX path).

### Hyper-V backend

PowerShell is invoked with a fixed argument list using `-NoLogo -NoProfile
-NonInteractive -ExecutionPolicy Bypass -File <package>\scripts\hyperv_control.ps1
-Action <Status|Launch|Pause|Unpause|Stop|Remove> -VmName guardian-ws-<id>` and
validated typed parameters. There is no `-Command` string, no
`Invoke-Expression`/`iex`, and no concatenated user input. The VM name is
derived only from the validated workspace id.

- **No network:** `New-VM` is called without a switch; the fixed script also
  removes any network adapter and asserts `Get-VMNetworkAdapter` returns none
  before start. `hyperv_switch` is forced empty in config and refused in the
  runtime.
- **No GPU/USB passthrough:** no GPU partition/host-assignable-device cmdlets
  exist in the fixed script or runner; the runtime refuses such options.
- **Resource bounds:** CPU and memory come from policy quotas and are validated
  (`1-4` cores, `512-8192` MB), then passed as typed PowerShell parameters.
- **Disk:** each workspace gets a differencing `.vhdx` under
  `<workspaces_root>\<workspace>\hyperv\guardian-ws-<workspace>.vhdx` whose
  parent is the configured base `.vhdx`. `Remove` runs `Remove-VM` and deletes
  only the differencing disk; the base image is never removed or used as a
  diff disk.
- **Lifecycle mapping:** `launch` creates/starts the VM (or resumes/restarts as
  needed), `pause` uses `Suspend-VM`, `unpause` uses `Resume-VM`, `stop` uses
  `Stop-VM`, `remove` uses `Remove-VM` plus diff-disk cleanup.
- **Project/env sharing seam:** disabled/no guest mount in this MVP. The guest
  VM has no file-sharing integration configured; host-side `project`/`env`
  directories are still managed for policy limits and reset actions, but are
  not visible inside the guest until a separately reviewed isolated sharing
  mechanism is added.

## Tests

```bash
cd platform
PYTHONPATH=windows_supervisor ./server/.venv/bin/python -m pytest -q \
  windows_supervisor/tests --disable-warnings
```

Tests use fake API clients, fake runtimes and fake command runners. They cover:

- config/CLI/env parsing, Windows path validation and overlap checks;
- signed bootstrap verification/tamper rejection, fixed boundary rejection and
  offline signed cache verification;
- WSL2 and Hyper-V argv invariants, forbidden flag/switch/GPU/USB refusal,
  environment/token stripping and fake-runner lifecycle handling;
- SQLite append-only triggers, event/batch hash chains and Ed25519 signatures;
- API client Bearer auth, no-proxy/no-redirect setup and error mapping;
- full reconcile flow for launch/pause/resume/stop, reset actions, delete,
  limits, quota and audit flush.
