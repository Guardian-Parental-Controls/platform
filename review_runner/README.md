# Guardian Review Runner (`guardian_review_runner`)

Dynamic and contextual analysis prototype for Guardian Workspaces. It is a
stdlib-first Python 3.11+ package that snapshots a small project, runs one
allow-listed command inside a disposable rootless Podman container, compares the
workspace before and after, and adds deterministic contextual notes.

> **Status: prototype, not a production sandbox.**
> This is a disposable rootless container prototype with networking disabled by
> construction. It is **not** a real VM/KVM, **not** an escape-proof dynamic
> sandbox, **not** a real malware scanner, and it performs **no real network
> activity**. Only synthetic data and synthetic credentials should be used.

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
  - Returns JSON-serializable results with `analyzer_version` (`0.1.0`) and
    evidence line numbers/excerpts where available.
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
- **Tests** (`review_runner/tests/`)
  - 91 pytest tests using fake runtimes and a fake `podman` executable; no
    container engine, network or host code execution is required.

## What is NOT implemented (honest limitations)

- **Not a real VM or KVM.** Isolation is ordinary OS-level rootless container
  isolation. There is no dedicated guest kernel, no hypervisor boundary and no
  hardware virtualization.
- **No escape-proof sandbox claim.** A container kernel/shared-kernel bug,
  Podman/runtime vulnerability, or host misconfiguration is out of scope for
  this prototype. Do not treat the container as an adversarial malware
  sandbox or run it on hosts holding real secrets.
- **OS-level isolation is not hardened beyond the listed flags.** No custom
  seccomp profile, AppArmor/SELinux policy, cgroup v2 delegation validation,
  read-only image verification, or host hardening is implemented here.
- **No real scanner or network analysis.** Output scanning is simple
  deterministic keyword/line matching for network-related indicators. There is
  no packet capture, DNS/HTTP instrumentation, syscall tracing, or real
  network access. Networking is disabled by construction; no attempt can
  succeed.
- **No real malware analysis or intent determination.** Observations and
  contextual notes are descriptive hints only and must never be used as an
  automatic enforcement verdict.
- **No container image is built or shipped here.** The operator must pre-load
  a local image (for example `localhost/guardian-review-runner:latest`) that
  contains `python3`, because `--pull=never` is enforced.
- **No persistence, queueing, multi-tenancy, rate limiting, TLS, or rotating
  tokens.** The HTTP server is a loopback skeleton intended for local admin
  use; authentication is a single optional shared token header.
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
│   ├── cli.py
│   ├── contextual.py
│   ├── http_server.py
│   ├── runner.py
│   ├── runtime.py
│   ├── service.py
│   └── snapshot.py
└── tests/
    ├── conftest.py
    ├── test_cli.py
    ├── test_contextual.py
    ├── test_http.py
    ├── test_runner.py
    ├── test_runtime.py
    ├── test_service.py
    └── test_snapshot.py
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
  ]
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
- Unknown top-level fields are rejected.

## Result shape (selected fields)

```json
{
  "analyzer": {"name": "guardian-review-runner", "version": "0.1.0", "runtime_kind": "..."},
  "analyzer_version": "0.1.0",
  "status": "completed",
  "exit_code": 0,
  "timed_out": false,
  "duration_ms": 42,
  "command": ["python3", "main.py"],
  "timeout_seconds": 15.0,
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
    "isolation": "os_level_rootless_container_prototype_not_vm"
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

## Tests

```bash
cd platform
PYTHONPATH=review_runner ./server/.venv/bin/python -m pytest -q review_runner/tests --disable-warnings
```

The tests use a fake `podman` executable and an in-process fake runtime; they
never run submitted code on the host and never open external network
connections.

## Sealed VM provider seam (future work)

`runtime.DisposableRuntime` is the extension point for a future sealed VM
provider. The runner only depends on:

- `prepare(job, project_dir)` as a context manager yielding a
  `PreparedWorkspace(root, workspace, output, source_manifest)`; the provider
  creates disposable directories, copies the project into the workspace, and
  deletes its temporary state in `finally`.
- `run(job, prepared, stdout_limit=..., stderr_limit=...)` returning a
  `RuntimeResult(exit_code, timed_out, stdout, stderr, truncation flags,
  duration_ms, container_name, runtime_kind)`.

A sealed VM provider would need to boot an ephemeral minimal guest with no
network device, copy the project in via a host-only transport (for example
virtiofs/9p or a one-shot disk image), run the allow-listed command as an
unprivileged guest user, stream bounded stdout/stderr, collect output files,
and always destroy the VM in `finally`. It must not forward host environment
variables or expose host paths, and it should keep the same "evidence only,
never a final decision" contract for runner results. **No VM/KVM provider is
implemented in this repository yet.**
