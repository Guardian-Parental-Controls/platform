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
  root), rejects symlinked workspace paths and checks the disk quota before a
  launch.
- Runs rootless Podman with `--pull=never`, a pinned local image ID, read-only
  root filesystem, tmpfs `/tmp` and `/run`, all capabilities dropped,
  `no-new-privileges`, PID/memory/CPU limits and `--network=none`.
- Refuses to run as root, refuses `security-lab`/VM profiles and refuses to
  launch when no pinned local image is present.
- Writes lifecycle intent/result events to a local SQLite queue, signs
  hash-chained batches with Ed25519 and submits them to the control plane. A
  failed upload leaves the queue intact and retries with the same deterministic
  batch id so replay is idempotent.
- Never passes the supervisor token into Podman's environment.

## Explicit limitations of this increment

Do **not** describe this as complete isolation or as making a workspace "safe".

- Workspaces still share the supervisor's host UID. Per-workspace dedicated
  host identities are not implemented yet.
- The container has no network (`--network=none`). The gateway lanes, web proxy,
  package mirror/gate, scanners and project grants are not implemented.
- The local image catalogue is an operator-maintained trust anchor
  (`profile@version -> local sha256 image ID`). Cryptographic verification of a
  signed guest image is not implemented yet.
- Disk quota is checked before launch, not enforced continuously; session time
  limits and snapshots/exports are not implemented.
- Package reports and review requests are handled via the control-plane API /
  `scripts/workspace_simulator.py`, not yet by this daemon.
- There is no child viewer yet.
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

Example pinned image catalogue (`images.json`):
```json
{
  "starter@mvp-1": "sha256:REPLACE_WITH_LOCAL_IMAGE_ID"
}
```

The image must already exist in rootless Podman storage (`--pull=never`). There
is no URL field; the control plane cannot supply an image reference.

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
  --once
```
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
