# Guardian curated guest image pipeline (`guardian_images`)

A small, stdlib-first Python package for the **build inputs and provenance** of
curated Guardian Workspaces guest images:

1. Strict declarative recipe validation and deterministic build context
   generation (`Containerfile`, `files/manifest.json`, `files/recipe.json`,
   copied payload files).
2. Local rootless Podman build seam with fixed safety flags, argv-only
   subprocess execution, time and output budgets.
3. Deterministic CycloneDX-like SBOM generated from pinned recipe metadata
   (no network access).
4. Ed25519-signed local image catalogue compatible with the supervisor's
   `guardian-workspace-image-catalogue-v1` manifest format.

## Scope — what this actually does (and does not do)

**It does:**

- Reject unpinned base images/packages, arbitrary shell build steps, and
  recipes requesting host mounts, devices, GPU, USB, privileged mode, host
  networking, capabilities, or container runtime sockets.
- Generate a reproducible build context from a validated recipe.
- Invoke `podman build` as an unprivileged user with fixed flags:
  `--pull=never`, `--network=none`, `--userns=keep-id`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, a read-only context bind mount, a local
  `localhost/guardian-workspace-<profile>:<version>` tag and `--iidfile`.
- Parse the resulting local `sha256:<64 hex>` image ID and optionally verify,
  merge and atomically rewrite a signed catalogue mode `0600`.
- Generate a deterministic SBOM with a SHA-256 digest.
- Produce manifests whose canonical signed payload matches
  `platform/supervisor/guardian_supervisor/images.py` byte-for-byte.

**It does not:**

- Contain actual OCI image layers, desktop binaries, browsers, editors, or
  prebuilt guest images. The recipe and `Containerfile` are inputs; the real
  image is only produced if you run the pipeline with a working local rootless
  Podman and reachable pinned inputs. (With `--network=none` and `--pull=never`,
  a real build also needs the pinned base image and any package inputs already
  present locally, or a real curated build environment that stages them.)
- Prove that an image is vulnerability-free, malware-free, or safe. An SBOM is
  a declared-input inventory, not a vulnerability scan or a security guarantee.
- Push, export, publish, or pull from any registry. There is no push/export
  code path; `--pull=never` and `--network=none` are fixed flags.
- Build VM-only profiles such as `security-lab`; they are accepted by recipe
  validation only when explicitly marked `vm_only=true`/`requires_vm=true` and
  are refused by the rootless container builder. The catalogue also refuses VM
  profiles unless results are explicitly marked `vm_only`.
- Run real Podman or a real desktop image in its automated tests. Tests use a
  fake runner and a fake executable; a missing/unusable Podman produces a clear
  `BuildError`.

## Prerequisites

- Python 3.11+ with `cryptography` (available in `server/.venv`).
- For real builds: a working **rootless Podman** installation as a normal
  unprivileged user (`podman info` succeeds as that user). Never run as root or
  with `sudo`; the builder refuses `geteuid() == 0`.
- A base image pinned to an immutable digest (`sha256:<64 lowercase hex>`) and
  already present in local Podman storage for `--pull=never` builds.
- Package entries pinned to exact versions and lowercase 64-hex SHA-256 hashes.
- Private signing key and trusted public-key map kept mode `0600` (the tools
  create them that way and reject insecure permissions and symlinks).

## Workflow for a maintainer

Run from `platform/`:

```bash
# 0. Create/load the image catalogue Ed25519 key and trusted keys map (both 0600).
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images keygen \
  --key-file /secure/keys/image-catalogue.pem \
  --trusted-keys /secure/keys/trusted-image-keys.json \
  --key-id main-image-key

# 1. Write a strict recipe JSON file. Example shape:
# {
#   "profile": "starter",
#   "version": "mvp-1",
#   "base_image": "sha256:<64 hex of pinned base image>",
#   "packages": [
#     {"name": "python3", "version": "3.12.4-1", "sha256": "<64 hex>", "manager": "apt"}
#   ],
#   "tools": ["browser", "editor", "terminal", {"name": "python", "version": "3.12.4"}],
#   "entrypoint": ["/usr/bin/guardian-workspace-session"],
#   "labels": {"org.guardian.profile": "starter"},
#   "files": {"etc/guardian/session.conf": "mode=starter\n"},
#   "build": [
#     {"op": "copy", "src": "etc/guardian/session.conf", "dest": "/etc/guardian/session.conf"},
#     {"op": "run", "kind": "package-install", "manager": "apt", "packages": ["python3"]}
#   ]
# }

# 2. Inspect the deterministic SBOM without building or touching the network.
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images sbom \
  --recipe recipe.json --output sbom.json

# 3. Build with local rootless Podman, save artifacts and sign/merge the catalogue.
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images build \
  --recipe recipe.json \
  --podman podman \
  --output-dir out/ \
  --catalogue /etc/guardian/images.json \
  --key-file /secure/keys/image-catalogue.pem \
  --key-id main-image-key \
  --trusted-keys /secure/keys/trusted-image-keys.json

# 4. Verify the signed catalogue against the local trusted keys.
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images verify \
  --catalogue /etc/guardian/images.json \
  --trusted-keys /secure/keys/trusted-image-keys.json
```

`build` writes `out/context/` (generated context snapshot), `out/sbom.json` and
`out/build-result.json` (both mode `0600`). If `--catalogue` is supplied, the
existing signed manifest is verified against `--trusted-keys`, the new
`starter@<version> -> sha256:<image id>` entry is merged, re-signed with
`--key-id`/`--key-file`, and atomically replaced mode `0600`.

The resulting signed catalogue can be consumed by the local supervisor's
`ImageCatalogue.load(path, trusted_keys_path)`; it resolves
`profile@version` to the pinned local image ID.

## CLI

All commands emit JSON to stdout. Errors emit JSON
`{"ok": false, "error": {"code": "...", "message": "..."}}` to stderr.
Exit codes: `0` success, `2` config/recipe/signature/catalogue/usage error,
`3` build error.

- `keygen --key-file PATH --trusted-keys PATH [--key-id ID]`
- `build --recipe PATH [--podman PATH] [--output-dir DIR] [--catalogue PATH
  --key-file PATH --key-id ID --trusted-keys PATH] [--timeout SECONDS]
  [--max-output-bytes N] [--allowed-root DIR]`
- `sbom --recipe PATH [--output PATH] [--allowed-root DIR]`
- `verify --catalogue PATH --trusted-keys PATH`

## Layout

- `guardian_images/recipe.py` — strict recipe validation, Containerfile and
  deterministic context generation.
- `guardian_images/signed.py` — Ed25519 key loading/keygen and signed manifest
  creation/verification (independent of `guardian_supervisor`).
- `guardian_images/builder.py` — `PodmanRunner` and `ImageBuilder`.
- `guardian_images/sbom.py` — deterministic SBOM and digest.
- `guardian_images/catalogue.py` — validated merge/sign and atomic catalogue
  writes.
- `guardian_images/cli.py`, `__main__.py` — JSON CLI.
- `guardian_images/fsutils.py`, `errors.py` — symlink-safe atomic writes and
  error/exit codes.
- `tests/` — unit tests with fake runners/executables.

## Tests

```bash
PYTHONPATH=images ./server/.venv/bin/python -m pytest -q images/tests --disable-warnings
```
