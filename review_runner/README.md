# Guardian Review Runner (`guardian_review_runner`)

Dynamic and contextual analysis prototype for Guardian Workspaces. It is a
stdlib-first Python 3.11+ package that snapshots a small project, runs one
allow-listed command inside a disposable rootless Podman container, compares the
workspace before and after, and adds deterministic conservative analyzers and
contextual notes. It also includes a loopback-only synthetic sinkhole fixture,
an optional QEMU/KVM VM backend with a Cloud-init guest agent runner, and an
explicitly opt-in review-only restricted sinkhole network for that VM backend.

> **Status: prototype, not a production sandbox.**
> The default runtime is a disposable rootless container prototype with
> networking disabled by construction. It is **not** an escape-proof dynamic
> sandbox, **not** a real malware scanner, and the default container performs
> **no real network activity**. Only synthetic data and synthetic credentials
> should be used. The optional VM backend requires a caller-supplied qcow2 cloud
> image (for example Alpine cloud image) with Cloud-init and Python 3; no image
> binary, guest desktop environment or guest desktop image is shipped here. Its
> review-only sinkhole network is opt-in, default off, and exposes only a
> synthetic host-loopback fixture, never real internet access.

## What is implemented

- **Safe snapshots** (`snapshot.py`)
  - Copy from a list of `{path, content}` files or from a project directory
    within a configured allowed root into a disposable staging directory.
  - Reject symlinks, path traversal, absolute/home-relative paths, backslashes,
    special files (FIFOs/devices/sockets), empty or duplicate paths, excessive
    depth, too many files, oversized files and oversized totals.
  - Copy only regular files with normalized modes (`0644` files, `0755`
    directories). The source is only opened read-only and is never modified.
  - Deterministic SHA-256 manifest (`files[].sha256`, `manifest_sha256`) and
    deterministic `created` / `modified` / `deleted` diffs with sizes and
    hashes.
- **Disposable runtime seam and Podman adapter** (`runtime.py`)
  - `DisposableRuntime` protocol (`prepare` + `run`) so another isolation
    backend (for example a sealed VM provider) can be added without changing
    the runner.
  - `PodmanRuntime` refuses to run as root, uses argv-only `subprocess` calls
    (`shell=False`), and exposes no parameters for extra flags, network modes,
    volumes or environment variables.
  - Fixed containment flags only:
    `--network=none`, `--read-only`, `--cap-drop=ALL`,
    `--security-opt=no-new-privileges`, `--pids-limit`, `--memory`,
    `--memory-swap`, `--cpus`, `noexec,nosuid,nodev` tmpfs mounts for `/tmp`
    and `/run`, `--userns=keep-id`, `--pull=never`, `--rm`, a fixed workdir, a
    bounded timeout, and limits on captured stdout/stderr.
  - Only a disposable copy of the project (`/workspace`) and an empty output
    directory (`/output`) are mounted with the private `:rw,Z` SELinux label
    option so rootless containers can read them on enforcing SELinux hosts;
    both are created under a temporary directory owned by the adapter and
    deleted in a `finally` block.
  - Container environment is a fixed synthetic set (`HOME=/tmp/home`,
    `PATH=/usr/local/bin:/usr/bin:/bin`, placeholder AWS/GitHub tokens, etc.).
    Host environment is not forwarded to the container; the container engine
    subprocess receives only `PATH` plus `XDG_RUNTIME_DIR` when set (needed by
    rootless Podman), never application secrets.
  - The container is always stopped and force-removed in a `finally` block,
    including on timeout, non-zero exit or engine failure.
- **Analysis runner** (`runner.py`)
  - Accepts a JSON request with `files` or `source_dir` (within
    `allowed_source_root`), file limits, a timeout bounded to 5–120 seconds,
    optional static findings, and a command limited to
    `python3 <relative-script.py> [plain args...]`. Shell strings and other
    interpreters are rejected.
  - Never executes submitted code on the host; all execution goes through the
    `DisposableRuntime`.
  - Captures exit status, timeout state, duration, bounded stdout/stderr and
    truncation flags, filesystem diffs for workspace and output volumes, and
    deterministic observations:
    - network is disabled by construction (`--network=none`);
    - output wording associated with network URLs, libraries/calls or failure
      messages is flagged as an *indicator only* (no connection is possible);
    - timeout, non-zero exit, output truncation, file changes, and diff errors.
  - Returns JSON-serializable results with `analyzer_version` (`0.2.0`) and
    evidence line numbers/excerpts where available.
- **Conservative deterministic analyzers** (`analyzers.py`)
  - Adds advisory observations for network-attempt wording to non-loopback
    hosts (never claiming a connection occurred because networking is disabled),
    credential/secret-looking output patterns with redacted evidence excerpts
    and synthetic-placeholder filtering, credential-plus-transfer wording
    patterns (reported as a pattern only, never as an exfil claim),
    encoded-exec (`exec(base64.b64decode(...))`-style) and process-launch
    indicators, mass file deletion, encryption-like extension changes and
    ransom-note-like filenames (severity `high`).
  - Optional `age_profile` request field (`under8`, `eight12`, `teen`, or
    absent) enables conservative lexical content checks for explicit
    self-harm-encouragement phrases, credential/personal-data requests,
    password-input forms with non-loopback actions, and explicit
    secrecy-request phrases. Checks include citations, profile metadata and
    clear false-positive limitations; they are advisory observations only and
    never trigger automatic enforcement or deletion.
  - Analyzer output is capped and bounded; the worker bridge still enforces the
    server's 32768-character payload and per-field limits.
- **Loopback synthetic sinkhole fixture** (`sinkhole.py`)
  - `SyntheticSinkhole` is a stdlib HTTP/TCP fixture that binds only
    `127.0.0.1` (configurable `port=0`), serves fake login pages, fake records
    and clearly synthetic credentials, performs no outbound requests and is not
    a proxy.
  - Request recording is bounded (`max_records`, `max_body_bytes`,
    `max_record_body_chars`) and sanitized: sensitive header values and query
    values are never stored, control characters are stripped, and records are
    returned as defensive copies. Lifecycle is `start()`/`stop()` and context
    manager support.
  - Intended for local tests/experiments and the optional VM backend. The
    Podman review container uses `--network=none` and therefore cannot reach
    host loopback; container network isolation is deliberately not weakened and
    no `--sinkhole-url` option is wired into the container runtime.
  - The optional VM backend can be explicitly configured with the sinkhole's
    loopback port to expose a single restricted QEMU `guestfwd` forward and a
    guest-side `/etc/hosts` mapping for `sinkhole.guardian.invalid`; see the VM
    backend section below. This review-only mode is off by default.
- **Optional VM analysis backend and Cloud-init guest agent** (`vm_backend.py`,
  `guest_agent.py`)
  - `VMReviewBackend` validates a caller-supplied qcow2 analysis base image
    (regular non-symlink file, `QFI` magic, optional SHA-256 pin), optional
    seed ISO, optional review-only `sinkhole_port` (default `None`/off), and
    optional `guest_runner` hook, then builds a `guardian_vm_runtime.VMSpec`
    (sibling `vm_runtime` package import fallback). `guardian_vm_runtime` keeps
    the fixed QEMU argv with `-nic none` by default and attaches an optional
    seed ISO read-only.
  - `CloudInitGuestRunner` builds a per-run NoCloud seed ISO (via `mkisofs`)
    containing a fixed Python guest agent (`write_files` + `runcmd`) and
    returns it to `VMReviewRuntime` as the seed ISO before launch. It writes one
    bounded job JSON (`command`, timeout, output limits, optional sinkhole
    config) into the VM's writable output 9p share, waits for the guest agent's
    atomically written result JSON, removes the control files before diffing,
    and fails closed if no result arrives within a bounded boot/timeout budget.
  - The guest agent mounts the `project` and `env` 9p shares as `/workspace`
    and `/output`, runs the allow-listed `python3 <script.py>` command with a
    fixed synthetic environment, timeout and bounded stdout/stderr capture,
    writes result JSON, syncs, and powers the disposable guest off.
  - `VMReviewRuntime` implements the `DisposableRuntime` protocol, stages the
    project/output directories, launches through `VMRuntime`, invokes the guest
    runner (accepting a custom runner or the `"cloud-init"` mode), tolerates the
    guest having already powered off before `pause`, and always calls `stop`
    and `remove` in `finally`. Without a configured `guest_runner` it refuses
    to launch and raises `VMReviewUnavailable`.
  - Explicit opt-in sinkhole mode (`sinkhole_port`) replaces `-nic none` with a
    restricted QEMU user-mode netdev (`restrict=on`) and one
    `guestfwd` to the host loopback sinkhole via `/usr/bin/nc`; the guest agent
    configures DHCP, maps `sinkhole.guardian.invalid` in `/etc/hosts`, and
    external IP traffic was verified unreachable in the real-host test. Results
    are flagged with metadata `network=review_only_restricted_user_net_sinkhole_only`
    and a warning network observation.
- **Contextual explanation layer** (`contextual.py`)
  - Produces grounded `contextual_notes` saying what the code appears to do,
    an alternate benign explanation where relevant, and teaching hints, with
    citations to static findings, dynamic observations, or source lines.
  - Explicitly advisory: it never claims safety and never makes allow/block
    decisions. Note text is built from fixed templates; untrusted paths,
    snippets and output are carried only in sanitized plain-text fields.
  - `ContextProvider` seam with a deterministic, offline
    `TemplateContextProvider` default. Custom providers are validated:
    citations must be grounded in supplied evidence, note IDs must be unique,
    and decision/safety-claim language is rejected.
  - `TeachingExerciseMatcher` performs deterministic lexical matching for
    loopback URLs/addresses, local server patterns, security-lab terms and
    placeholder credential markers. It performs no network access.
- **Service and loopback HTTP skeleton** (`service.py`, `http_server.py`)
  - `ReviewRunnerService.analyze(payload)` and `.health()`.
  - Optional `create_server(...)` loopback-only HTTP server:
    - `GET /healthz`
    - `POST /analyze` (JSON body, required `Content-Length`, strict byte cap)
    - refuses non-loopback bind addresses (`0.0.0.0`, `::`, remote IPs,
      hostnames other than `localhost`);
    - optional shared-secret header `X-Guardian-Token` checked with
      constant-time comparison;
    - no shell endpoint and no outbound network requests.
- **CLI** (`cli.py`, `__main__.py`)
  - `--request-file`, `--workspace-dir`, `--allowed-root`, `--podman`,
    `--image`, `--timeout`.
  - Prints the JSON result on success, prints a JSON error to stderr and exits
    non-zero (2 validation, 3 runtime/context error) on failure.
- **Control-plane bridge and one-shot worker** (`bridge.py`, `worker.py`)
  - `SupervisorReviewClient` is a narrow stdlib HTTP client for
    `GET /api/workspaces/supervisor/<workspace>/reviews/<review_ref>` and
    `POST /api/workspaces/supervisor/<workspace>/reviews/<review_ref>/analysis`.
    It sends a workspace-scoped Bearer token, disables environment proxies and
    redirects, and allows plain `http` only for loopback development servers
    (otherwise `https`). Workspace ids must match `ws_<12-32 id chars>`.
  - Token loading accepts a private mode `0600` regular non-symlink token file
    (prefix `gws_sup_`, read with `lstat`) or `GUARDIAN_WORKSPACE_TOKEN`.
    Tokens are redacted from client/worker error text and never logged.
  - HTTP errors map to `ReviewBridgeError(status, code, transient)`; local
    validation errors are marked non-transient and network/5xx/429 failures
    transient.
  - `build_analysis_payload(result)` projects a runner result into only the
    keys accepted by `attach_review_analysis` (stdout/stderr and the full
    source manifest are omitted; only `source_manifest_digest` is sent). Values
    are bounded to the server limits (4000-char strings, 50 list items, 50
    object keys, nesting depth, and 32768 serialized chars); optional data is
    trimmed/omitted in a deterministic order and `metadata.payload_truncated`
    records when that happened.
  - `ReviewAnalysisWorker(client, service=None, runtime=None, ...)` fetches a
    review, refuses action types outside the server's review action allowlist,
    runs `ReviewRunnerService.analyze` against a local `source_dir` copy,
    converts the result, attaches it, and returns
    `{review, analysis_payload, runner_result_summary}`. Configured
    `allowed_source_root` is enforced before running. Runner/validation
    failures are attached as a bounded `status="failed"` advisory analysis
    with a sanitized `<=500`-char observation message rather than leaking raw
    errors.
  - CLI `guardian-review-worker` / `python -m guardian_review_runner.worker`
    takes `--server-url --workspace --token-file --review-id --source-dir
    [--command "python3 main.py"] [--timeout] [--podman] [--image]
    [--allowed-source-root]` and prints the JSON summary. It exits `0` when an
    analysis (including a bounded failed analysis) was attached, `2` for
    configuration/validation errors, and `1` for bridge/API failures.
- **Tests** (`review_runner/tests/`)
  - 141 normal pytest tests using fake runtimes, a fake `podman` executable,
    fake HTTP openers, a tiny loopback `ThreadingHTTPServer` recording GET/POST
    review requests, a local `SyntheticSinkhole` HTTP client test suite, fake
    `VMRuntime`/fake guest simulations for VM argv/lifecycle/guest-agent tests,
    and deterministic analyzer tests; no container engine, image download,
    external network or host code execution is required.
  - 2 optional real-host QEMU/KVM tests in `test_real_vm_guest.py` are skipped
    unless `GUARDIAN_VM_TEST_IMAGE` points at an existing regular non-symlink
    qcow2 Linux cloud image with Cloud-init and Python 3 (optional
    `GUARDIAN_VM_TEST_IMAGE_SHA256` pins its digest) and host prerequisites
    (`/dev/kvm` r/w, `qemu-system-x86_64`, `qemu-img`, `mkisofs`, `/usr/bin/nc`,
    non-root) are present. They exercise real guest command execution, 9p
    result retrieval, and opt-in sinkhole reachability with external IP blocked.

## What is NOT implemented (honest limitations)

- **No real VM or KVM by default.** The default `PodmanRuntime` isolation is
  ordinary OS-level rootless container isolation. There is no dedicated guest
  kernel, no hypervisor boundary and no hardware virtualization unless the
  caller explicitly configures the optional `VMReviewRuntime` with a qcow2 image.
  The VM path was validated against a downloaded Alpine 3.21.10 cloud image
  (non-desktop, no GUI stack), not a desktop guest image; without a configured
  guest runner the VM backend fails closed.
- **No escape-proof sandbox claim.** A container kernel/shared-kernel bug,
  Podman/runtime vulnerability, or host misconfiguration is out of scope for
  this prototype. Do not treat the container as an adversarial malware
  sandbox or run it on hosts holding real secrets. In the VM seam, QEMU/KVM and
  the host kernel remain the boundary and 9p shares are writable host
  directories.
- **OS-level isolation is not hardened beyond the listed flags.** No custom
  seccomp profile, AppArmor/SELinux policy, cgroup v2 delegation validation,
  read-only image verification, or host hardening is implemented here.
- **No real scanner or network analysis.** Output scanning and the new
  analyzers are deterministic lexical/structural heuristics for high-confidence
  indicators (network-attempt wording, redacted secret-like output, encoded
  exec/process patterns, filesystem damage names, and conservative age-profile
  content phrases). There is no packet capture, DNS/HTTP instrumentation,
  syscall tracing, or real network access. Networking is disabled by
  construction; no attempt can succeed. Heuristics can produce both false
  positives and false negatives (for example quoted prevention material,
  fiction, exercise forms, encryption demos, or cleanup scripts) and must never
  be used as an automatic enforcement, blocking or deletion decision.
- **Secret detection is lexical and bounded.** It looks for a small set of
  credential-like patterns, excludes obvious synthetic placeholders, and
  redacts evidence excerpts, but it is not exhaustive and should not be fed
  real secrets. Analysis output still includes raw stdout/stderr in the local
  runner result; the worker bridge omits stdout/stderr from the attached
  payload.
- **Synthetic sinkhole is a fixture, not a sandbox network service.** It binds
  only `127.0.0.1`, serves only fake data, stores only bounded sanitized request
  summaries, does no outbound traffic and is not a general proxy. It is not
  reachable from the `--network=none` Podman review container. In the optional
  VM backend it is reachable only through the explicitly flagged, opt-in
  restricted QEMU user-mode `guestfwd` (default off); the real-host test
  verifies the synthetic hostname works while an external IP fails, but this is
  not a general network sandbox or real internet simulation.
- **VM/guest path has honest limits.** No qcow2 image binary, desktop image,
  GUI stack, guest login hardening or snapshot/migration is included. The
  Cloud-init guest agent is Python 3 + 9p + `mkisofs` based, runs as root inside
  the disposable guest, relies on a caller-trusted image (qcow2 magic plus
  optional caller SHA-256 pin, no signature verification), requires host
  `mkisofs` and `/usr/bin/nc` for sinkhole mode, and allows an extra bounded
  guest `boot_timeout` before the command timeout begins. The 9p shares are
  writable host directories and QEMU/KVM/host kernel remain the security
  boundary. Unit tests use fakes; only the optional real-host tests (skipped
  unless env/asset configured) prove actual KVM boot and guest execution.
- **No real malware analysis or intent determination.** Observations and
  contextual notes are descriptive hints only and must never be used as an
  automatic enforcement verdict.
- **No container image is built or shipped here.** The operator must pre-load
  a local image (for example `localhost/guardian-review-runner:latest`) that
  contains `python3`, because `--pull=never` is enforced.
- **No persistence, queueing, multi-tenancy, rate limiting, TLS, or rotating
  tokens.** The local HTTP skeleton is intended for local admin use; its
  authentication is a single optional shared token header. The worker is a
  **one-shot** bridge: there is no daemon loop, review claiming/locking, job
  queue, retry scheduler, or concurrent worker coordination yet. Operators or
  an external supervisor must invoke it per review and handle retries using the
  error's `transient` flag.
- **No source fetch from the server.** The control plane stores review
  metadata, decisions and advisory analysis evidence, not the reviewed project
  source tree. The worker must be invoked with a local copy/source directory of
  the project being reviewed; it never downloads project files from the server.
- **Dynamic analysis is advisory only.** The attached payload is evidence for a
  parent/supervisor and does not change the review's status or outcome. The
  worker sends no `stdout`/`stderr` and only a manifest digest, not the full
  source manifest; observations, notes and metadata may be trimmed to fit the
  server's payload bounds.
- **Worker transport is not a hardened network client.** It uses stdlib
  `urllib` with proxy/redirect handlers disabled, a bounded response read and a
  timeout, but it is not an mTLS/proxy/client-certificate implementation. Plain
  `http` is intentionally limited to loopback development URLs; use `https`
  off-host.
- **No dynamic resource escaping checks beyond Podman flags.** CPU/memory/pids
  limits are passed to the engine and not independently verified from the host.
- **Contextual layer is template-only.** The provider seam is ready for a
  future AI provider, but no AI/network provider is included; all templates
  are deterministic.
- **Teaching matcher is lexical only.** It can produce false positives and
  false negatives and is not a classifier.

## Layout

```
review_runner/
├── README.md
├── guardian_review_runner/
│   ├── __init__.py
│   ├── __main__.py
│   ├── analyzers.py
│   ├── bridge.py
│   ├── cli.py
│   ├── contextual.py
│   ├── guest_agent.py
│   ├── http_server.py
│   ├── runner.py
│   ├── runtime.py
│   ├── service.py
│   ├── sinkhole.py
│   ├── snapshot.py
│   ├── vm_backend.py
│   └── worker.py
└── tests/
    ├── conftest.py
    ├── test_analyzers.py
    ├── test_cli.py
    ├── test_contextual.py
    ├── test_guest_agent.py
    ├── test_http.py
    ├── test_real_vm_guest.py
    ├── test_runner.py
    ├── test_runtime.py
    ├── test_service.py
    ├── test_sinkhole.py
    ├── test_snapshot.py
    ├── test_vm_backend.py
    └── test_worker.py
```

## Request payload

```json
{
  "files": [
    {"path": "main.py", "content": "print('hello')\n"},
    {"path": "data/input.txt", "content": "sample"}
  ],
  "command": ["python3", "main.py"],
  "timeout": 15,
  "limits": {
    "max_files": 100,
    "max_file_bytes": 500000,
    "max_total_bytes": 1000000
  },
  "static_findings": [
    {"id": "f1", "title": "Uses requests", "path": "main.py", "line": 1}
  ],
  "age_profile": "eight12"
}
```

- Provide exactly one of `files` or `source_dir`.
- `source_dir` is only accepted when the service/runtime is configured with an
  `allowed_source_root`; relative `source_dir` values are resolved against that
  root and may not escape it or be symlinks.
- `limits` may only lower the server-configured maxima.
- `timeout` is bounded to `5..120` seconds (default 15).
- `command` defaults to `["python3", "main.py"]`; only `python3` followed by a
  normalized relative `.py` path and plain non-flag arguments is allowed.
- `age_profile` is optional and must be `under8`, `eight12`, `teen`, or omitted;
  it enables conservative advisory content observations and is recorded in
  result metadata.
- Unknown top-level fields are rejected.

## Result shape (selected fields)

```json
{
  "analyzer": {"name": "guardian-review-runner", "version": "0.2.0", "runtime_kind": "..."},
  "analyzer_version": "0.2.0",
  "status": "completed",
  "exit_code": 0,
  "timed_out": false,
  "duration_ms": 42,
  "command": ["python3", "main.py"],
  "timeout_seconds": 15.0,
  "age_profile": null,
  "stdout": "...",
  "stderr": "...",
  "stdout_truncated": false,
  "stderr_truncated": false,
  "source_manifest": {"algorithm": "sha256", "file_count": 2, "total_bytes": 42, "files": [], "manifest_sha256": "..."},
  "filesystem_diff": {
    "workspace": {"created": [], "modified": [], "deleted": []},
    "output": {"created": [], "modified": [], "deleted": []},
    "errors": []
  },
  "observations": [
    {"id": "obs-0001", "kind": "network_policy", "severity": "info", "message": "...", "evidence": []}
  ],
  "contextual_notes": [
    {"id": "note-...", "kind": "dynamic_context", "text": "...", "citations": [], "advisory_only": true, "provider": "template"}
  ],
  "teaching_matches": [],
  "contextual_provider": "template",
  "disclaimer": "Contextual information only; not a verdict or enforcement decision.",
  "metadata": {
    "runtime_kind": "podman-rootless-disposable-prototype",
    "network": "disabled_by_construction",
    "host_execution": false,
    "isolation": "os_level_rootless_container_prototype_not_vm",
    "age_profile": null
  }
}
```

## CLI usage

```bash
cd platform
PYTHONPATH=review_runner ./server/.venv/bin/python -m guardian_review_runner \
  --request-file request.json \
  --podman /usr/bin/podman \
  --image localhost/guardian-review-runner:latest

# Analyze a directory (sets source_dir; allowed root defaults to its parent)
PYTHONPATH=review_runner ./server/.venv/bin/python -m guardian_review_runner \
  --request-file request.json \
  --workspace-dir ./samples/hello \
  --timeout 20
```

## Control-plane worker flow (`bridge.py`, `worker.py`)

The worker connects the local review runner to the workspace supervisor review
API. It is a prototype one-shot tool, not a daemon:

```bash
cd platform
PYTHONPATH=review_runner ./server/.venv/bin/python -m guardian_review_runner.worker \
  --server-url http://127.0.0.1:5000 \
  --workspace ws_abcdefghijklmnop \
  --token-file ~/.local/state/guardian-workspace-supervisor/token \
  --review-id req-123 \
  --source-dir /path/to/local/copy/of/project \
  --command "python3 main.py" \
  --timeout 20 \
  --podman /usr/bin/podman \
  --image localhost/guardian-review-runner:latest \
  --allowed-source-root /path/to/local/copy
```

Flow:

1. `GET .../reviews/<review_ref>` fetches review metadata.
2. The worker verifies `action_type` is one of `export_file`, `share`,
   `publish`, `project_network_grant`, or `hardware_access`; unsupported
   actions are refused before running anything.
3. `ReviewRunnerService.analyze({"source_dir": ..., "command": ...})` runs the
   existing snapshot + disposable-runtime analysis against the local source
   directory (within `--allowed-source-root`; it defaults to the source
   directory's parent in the CLI). The worker never downloads source from the
   control plane because the server does not store source files for it.
4. The result is projected into the server's bounded advisory analysis payload
   (only allowed keys; stdout/stderr/full manifest omitted/truncated). Optional
   worker `--age-profile` / `analyze_review(..., age_profile=...)` is forwarded
   in the service request and appears as metadata/observations evidence.
5. `POST .../reviews/<review_ref>/analysis` attaches the payload with the
   workspace Bearer token. A runner/validation failure is attached as
   `status="failed"` with sanitized observations, so the control plane records
   the failure as advisory evidence without changing the review outcome.

`--token-file` must be a regular non-symlink file with mode `0600` (extra group
or world bits are rejected) containing a `gws_sup_...` token; if omitted,
`GUARDIAN_WORKSPACE_TOKEN_FILE` and then `GUARDIAN_WORKSPACE_TOKEN` are checked.
`--server-url` and `--workspace` also fall back to
`GUARDIAN_SUPERVISOR_SERVER_URL` and `GUARDIAN_WORKSPACE_ID`. Plain `http` is
accepted only for loopback URLs; use `https` for non-loopback servers.

## Tests

```bash
cd platform
PYTHONPATH=review_runner ./server/.venv/bin/python -m pytest -q review_runner/tests --disable-warnings
```

The normal tests use a fake `podman` executable, in-process fake runtimes and
fake guest simulations; they never run submitted code on the host, never
download images, and never open external network connections. Optional real
QEMU/KVM tests are skipped unless configured explicitly:

```bash
GUARDIAN_VM_TEST_IMAGE=/tmp/opencode/vm-review/alpine-3.21.10-x86_64-bios-cloudinit-r0.qcow2 \
PYTHONPATH=review_runner ./server/.venv/bin/python -m pytest -q review_runner/tests/test_real_vm_guest.py --disable-warnings
```

## Synthetic sinkhole usage (local tests / fixtures only)

```python
from guardian_review_runner.sinkhole import SyntheticSinkhole

with SyntheticSinkhole(port=0, max_records=50) as sinkhole:
    base_url = sinkhole.base_url  # http://127.0.0.1:<ephemeral-port>
    # GET /login, /api/records, /api/secret; POST /login, /upload
    records = sinkhole.records()
```

The sinkhole binds only `127.0.0.1`, serves fake data only, never proxies or
makes outbound requests, and redacts sensitive headers/query values. It is not
reachable from the `--network=none` Podman review container; use it for local
clients/tests or the optional VM backend's explicitly enabled review-only
sinkhole network described below.

## Optional VM backend and real guest execution

`vm_backend.VMReviewRuntime` implements the same `DisposableRuntime` protocol
for the sibling QEMU/KVM `guardian_vm_runtime` engine. A real Cloud-init guest
runner is included (`guest_agent.CloudInitGuestRunner`), enabled explicitly
with `guest_runner="cloud-init"` or by passing a `CloudInitGuestRunner`
instance. A caller must supply a bootable Linux qcow2 cloud image with
Cloud-init, Python 3 and 9p support; the Alpine 3.21 cloud image was used for
validation. No image is bundled in the repo.

```python
from guardian_review_runner.service import ReviewRunnerService
from guardian_review_runner.vm_backend import VMReviewRuntime

runtime = VMReviewRuntime(
    base_image="/path/to/alpine-cloud.qcow2",
    base_sha256="<optional 64-char sha256>",
    state_dir="/tmp/guardian-vm-state",
    guest_runner="cloud-init",      # builds a NoCloud seed ISO per run
    boot_timeout=60.0,              # bounded extra boot allowance
)
service = ReviewRunnerService(runtime=runtime)
```

Without `guest_runner`, `run` fails closed with `VMReviewUnavailable` before
launching. With it, the backend validates the qcow2 base image, prepares a
NoCloud seed ISO containing the fixed agent, builds a `VMSpec`, launches
through `VMRuntime` (`-nic none` by default), stages one job JSON into the
output 9p share, retrieves the agent's bounded result JSON, removes control
files before diffing, pauses the VM (tolerating a guest that already powered
off), and always stops/removes the VM. The guest agent runs the allow-listed
command inside the VM as root in a disposable guest; this is still a
prototype, not a hardened escape-proof sandbox or a desktop environment.

### Review-only sinkhole network (opt-in, default off)

To let a guest reach a synthetic fixture without enabling real internet,
configure the host loopback sinkhole port explicitly:

```python
from guardian_review_runner.sinkhole import SyntheticSinkhole
from guardian_review_runner.vm_backend import VMReviewRuntime

with SyntheticSinkhole(port=0) as sinkhole:
    runtime = VMReviewRuntime(
        base_image="/path/to/alpine-cloud.qcow2",
        state_dir="/tmp/guardian-vm-state",
        guest_runner="cloud-init",
        sinkhole_port=sinkhole.port,
    )
    # Inside the guest: http://sinkhole.guardian.invalid:8080/... works;
    # external IP traffic fails (network unreachable).
```

When `sinkhole_port` is set (on `VMReviewRuntime` or `VMReviewBackend`), the
fixed QEMU argv replaces `-nic none` with:

```
-netdev user,id=guardsink,restrict=on,guestfwd=tcp:10.0.2.100:8080-cmd:/usr/bin/nc 127.0.0.1:<sinkhole_port>
-device virtio-net-pci,netdev=guardsink
```

The guest agent runs DHCP, maps `sinkhole.guardian.invalid` to `10.0.2.100`
in `/etc/hosts`, and runs the job. `restrict=on` prevents general host/outside
routing; only the single synthetic-hostname forward is allowed. The result is
flagged with `metadata.network=review_only_restricted_user_net_sinkhole_only`
and a warning `network_policy` observation. This mode is deliberately
review-only, default off, and not a general VM network feature. A seed ISO
passed statically to `VMReviewBackend` is overridden when the Cloud-init guest
runner generates its own seed for the run.

## Sealed VM provider seam (future work)

`runtime.DisposableRuntime` remains the extension point for a sealed VM
provider. The runner depends on `prepare` and `run` returning a `RuntimeResult`.
The `vm_runtime`-backed path above now provides a real Cloud-init guest
execution contract and optional restricted sinkhole network validated on a
non-desktop Alpine cloud guest, but a complete production provider would still
need a hardened/verified desktop image, signature-verified image supply, guest
isolation hardening, and broader analysis coverage. It must not forward host
environment variables or expose host paths beyond deliberate disposable shares,
and it should keep the same "evidence only, never a final decision" contract.
