# Guardian Review Runner (`guardian_review_runner`)

Dynamic and contextual analysis prototype for Guardian Workspaces. It is a
stdlib-first Python 3.11+ package that snapshots a small project, runs one
allow-listed command inside a disposable rootless Podman container, compares the
workspace before and after, and adds deterministic conservative analyzers and
contextual notes. It also includes a loopback-only synthetic sinkhole fixture and
an optional (unvalidated) QEMU/KVM VM backend seam.

> **Status: prototype, not a production sandbox.**
> This is a disposable rootless container prototype with networking disabled by
> construction. It is **not** a real VM/KVM out of the box, **not** an
> escape-proof dynamic sandbox, **not** a real malware scanner, and it performs
> **no real network activity**. Only synthetic data and synthetic credentials
> should be used. The optional VM backend seam requires a caller-supplied qcow2
> image and guest result retrieval interface; no guest desktop image or guest
> agent is shipped or validated here.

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
  - Intended for local tests/experiments and future local/VM backends. The
    Podman review container uses `--network=none` and therefore cannot reach
    host loopback; container network isolation is deliberately not weakened and
    no `--sinkhole-url` option is wired into the container runtime.
- **Optional VM analysis backend seam** (`vm_backend.py`)
  - `VMReviewBackend` validates a caller-supplied qcow2 analysis base image
    (regular non-symlink file, `QFI` magic, optional SHA-256 pin) and optional
    seed ISO, then builds a `guardian_vm_runtime.VMSpec` (sibling `vm_runtime`
    package import fallback). `guardian_vm_runtime` fixes `-nic none` and the
    optional seed ISO is attached read-only by that runtime.
  - `VMReviewRuntime` implements the `DisposableRuntime` protocol, stages the
    project/output directories, launches through `VMRuntime`, calls
    `pause` to freeze the guest before post-run diffing, and always calls
    `stop` and `remove` in `finally`. It refuses to run without a configured
    `guest_runner` result-retrieval interface (raising `VMReviewUnavailable`
    with no VM launch). No guest agent or desktop image is included or
    validated; this seam must not be represented as completed real VM dynamic
    analysis.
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
  - 134 pytest tests using fake runtimes, a fake `podman` executable, fake
    HTTP openers, a tiny loopback `ThreadingHTTPServer` recording GET/POST
    review requests, a local `SyntheticSinkhole` HTTP client test suite, a fake
    `VMRuntime` for VM seam argv/lifecycle tests, and deterministic analyzer
    tests; no container engine, external network or host code execution is
    required.

## What is NOT implemented (honest limitations)

- **No real VM or KVM by default.** The default `PodmanRuntime` isolation is
  ordinary OS-level rootless container isolation. There is no dedicated guest
  kernel, no hypervisor boundary and no hardware virtualization. The optional
  `vm_backend.py` seam wraps the sibling `vm_runtime` QEMU/KVM engine but has no
  shipped guest image/agent and is not validated as a working dynamic-analysis
  VM; without a configured guest result-retrieval interface it fails closed.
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
  reachable from the `--network=none` Podman review container; using it from a
  VM or another namespace would require a separate explicit design.
- **VM backend seam is not validated end-to-end.** No qcow2 analysis desktop
  image, guest agent, 9p mount units, guest login or output retrieval
  implementation is included. Tests use a fake `VMRuntime` and fake guest
  runner to verify spec/argv constraints (`-nic none`, seed ISO, no extra
  devices) and launch/pause/stop/remove cleanup; they do not prove real guest
  execution occurred. Base image checks are qcow2 magic plus optional caller
  SHA-256 pin, not signature verification.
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
    ├── test_http.py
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

The tests use a fake `podman` executable and an in-process fake runtime; they
never run submitted code on the host and never open external network
connections.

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
clients/tests or a future explicitly designed VM/namespace experiment.

## Optional VM backend seam

`vm_backend.VMReviewRuntime` implements the same `DisposableRuntime` protocol
for the sibling QEMU/KVM `guardian_vm_runtime` engine:

```python
from guardian_review_runner.service import ReviewRunnerService
from guardian_review_runner.vm_backend import VMReviewRuntime

runtime = VMReviewRuntime(
    base_image="/path/to/analysis-base.qcow2",
    base_sha256="<optional 64-char sha256>",
    seed_iso="/path/to/seed.iso",  # optional
    state_dir="/path/to/vm-state",
    guest_runner=my_guest_agent,  # required; no implementation is shipped
)
service = ReviewRunnerService(runtime=runtime)
```

Without `guest_runner`, `run` fails closed with `VMReviewUnavailable` before
launching. With one, the seam validates the qcow2 base image, builds a `VMSpec`,
launches through `VMRuntime` (`-nic none`, optional seed ISO), pauses to freeze
the workspace, and always stops/removes the VM. This path has **not** been
validated with a real guest desktop image or guest agent.

## Sealed VM provider seam (future work)

`runtime.DisposableRuntime` remains the extension point for a sealed VM
provider. The runner depends on `prepare` and `run` returning a
`RuntimeResult`. The `vm_runtime`-backed seam above provides the fixed
spec/argv/lifecycle adapter, but a complete implementation would still need a
real guest image, guest agent/result retrieval, in-guest command allow-listing,
and tested output/diff collection. It must not forward host environment
variables or expose host paths beyond deliberate disposable shares, and it
should keep the same "evidence only, never a final decision" contract.
