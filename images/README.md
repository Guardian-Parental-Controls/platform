# Guardian curated guest image pipeline (`guardian_images`)

A small, stdlib + `cryptography` Python package for the **build inputs,
provenance and packaging** of curated Guardian Workspaces guest images:

1. Strict declarative recipe validation, including allowlisted desktop session
   metadata and deterministic build context generation (`Containerfile`,
   `files/manifest.json`, `files/recipe.json`, copied payload files, and
   verified offline package payloads).
2. A staged-input pipeline for real desktop image definitions:
   `guardian-images build-desktop` validates a curated or supplied recipe,
   verifies a local offline package artifact store, preflights the preloaded
   pinned base image, runs rootless `podman build` with fixed safety flags,
   computes SBOM/provenance, and optionally signs a catalogue entry and a
   distributable guest bundle.
3. Local rootless Podman build seam with fixed safety flags, argv-only
   subprocess execution, time and output budgets.
4. Deterministic CycloneDX-like SBOM generated from pinned recipe metadata
   (no network access).
5. Ed25519-signed local image catalogue compatible with the supervisor's
   `guardian-workspace-image-catalogue-v1` manifest format.
6. Signed distributable guest bundles (`package`, `verify-bundle`,
   `load-bundle`) containing an OCI archive, deterministic SBOM, recipe
   snapshot, provenance manifest and Ed25519 signature, with safe-archive
   validation and local rootless `podman load` verification.

## Scope — what this actually does (and does not do)

**It does:**

- Reject unpinned base images/packages, arbitrary shell build steps, and
  recipes requesting host mounts, devices, GPU, USB, privileged mode, host
  networking, capabilities, or container runtime sockets.
- Validate desktop metadata on an allowlist only:
  `desktop.session` (`xfce`, `lxqt`, `openbox`, `sway`), matching
  `desktop.display_server` (`x11` or `wayland`), `desktop.rfb`,
  `desktop.rfb_package` (optional; when provided with RFB enabled it must
  reference a package declared in `packages`), and an exact allowlisted
  `desktop.session_command`. Desktop
  metadata produces fixed `org.guardian.desktop.*` labels; recipes cannot
  supply those reserved labels themselves, overlay shell commands, or unknown
  desktop fields.
- Check in curated desktop definitions under `images/curated/`:
  - `starter-desktop.json` — Xfce/X11 desktop with TigerVNC RFB metadata and a
    pinned `apt` package set, entrypoint `/usr/bin/startxfce4`.
  - `security-lab-desktop.json` — VM-only `security-lab` desktop metadata
    template (validated, but refused by the container builder, pipeline,
    bundler and loader because there is no VM image builder here).
- Generate a reproducible build context from a validated recipe.
- Validate a local verified package artifact store listing (simple JSON with
  pinned manager/name/version/SHA-256/file/size), reject symlinks/traversal/
  hash or size mismatches, and stage package payloads into the build context.
- Render an **offline** shell-free Containerfile when staged inputs are
  supplied: allowlisted `COPY` of staged package files into
  `/run/guardian/packages/<manager>/` and fixed JSON-argv `RUN` commands per
  package manager (`apt-get`, `dnf`, `apk`, `pip`, `npm`) that install only
  from those local files.
- Invoke `podman build` as an unprivileged user with fixed flags:
  `--pull=never`, `--network=none`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, a read-only context bind mount, a local
  `localhost/guardian-workspace-<profile>:<version>` tag and `--iidfile`.
- Run a base-image preflight in the pipeline: the pinned
  `sha256:<digest>` base image must already be in local Podman storage and
  inspect to the same ID. The builder itself never pulls.
- Package a built local image with fixed
  `podman save --format oci-archive --output <temp file> <local ref>` into a
  private-mode signed bundle directory; verify signature, provenance hashes,
  archive size cap, safe OCI members and deterministic SBOM; and optionally
  load with fixed rootless `podman load --input <bundle archive>` followed by
  pinned-digest `podman image inspect`.
- Parse the resulting local `sha256:<64 hex>` image ID and optionally verify,
  merge and atomically rewrite a signed catalogue mode `0600`.
- Generate a deterministic SBOM with a SHA-256 digest, including desktop
  metadata properties when present.
- Produce manifests whose canonical signed payload matches
  `platform/supervisor/guardian_supervisor/images.py` byte-for-byte.

**It does not:**

- Download, resolve, mirror or trust packages from the network. There is no
  package downloader in this package. `package_gate` / an operator supplied
  verified upstream mirror must create the local artifact store listing and
  payload files with verified hashes, including any transitive dependencies
  required for offline installation. The curated JSON files in `images/curated/`
  use valid pinned-format base/package digests and real desktop package names,
  but their checked-in SHA-256 values are **illustrative placeholders**; you
  must replace the base image digest and package hashes with values verified
  from your preloaded image and offline mirror before a real build.
- Ship actual OCI image layers, desktop binaries, browsers, editors, or
  prebuilt guest images. Unit tests use synthetic package payloads, synthetic
  OCI archives and fake Podman runners/executables. No full real desktop image
  is built in the tests because there is no network, package mirror or
  preloaded base image in the test environment.
- Provide the runtime display-server/VNC/user-session supervisor wiring beyond
  the validated recipe metadata, labels, entrypoint and package installation.
  A real desktop runtime still needs a base image with the expected package
  manager, a display/RFB startup arrangement, a non-root session user and
  verified packages (plus dependencies) staged locally. The curated
  `starter-desktop` entrypoint is the allowlisted `/usr/bin/startxfce4`; it
  assumes the runtime supplies a working X/Wayland/RFB environment.
- Prove that an image is vulnerability-free, malware-free, or safe. An SBOM is
  a declared-input inventory, not a vulnerability scan or a security guarantee.
- Push, publish, export to a registry, or pull images. There is no push or
  registry code path; `--pull=never` and `--network=none` are fixed build
  flags, and `podman save` only writes a local OCI archive.
- Build VM-only profiles such as `security-lab` or `security-lab-desktop`.
  They are accepted by recipe validation/SBOM/context rendering only when
  explicitly marked `vm_only=true`/`requires_vm=true`, and are refused by the
  rootless container builder, desktop pipeline, bundle packager/verifier/loader
  and catalogue update unless results are explicitly marked `vm_only` for VM
  catalogue compatibility (there is no VM security-lab image builder here).
- Run real Podman or build a real desktop image in automated tests. Real
  builds require a working rootless Podman, a preloaded pinned base image and
  a verified local artifact store.

## Prerequisites

- Python 3.11+ with `cryptography` (available in `server/.venv`).
- For real builds: a working **rootless Podman** installation as a normal
  unprivileged user (`podman info` succeeds as that user). Never run as root or
  with `sudo`; the builder, packager and loader refuse `geteuid() == 0`.
- A base image pinned to an immutable digest (`sha256:<64 lowercase hex>`)
  and already present in local Podman storage for `--pull=never` builds. Pull
  or load it outside the builder using your verified upstream process, for
  example (outside this package's no-network build boundary):
  ```bash
  podman pull <upstream-registry>/<image>@sha256:<verified digest>
  podman image inspect --format '{{.Id}}' sha256:<verified digest>
  ```
  Then copy the matching `sha256:<verified digest>` into the recipe
  `base_image`. The pipeline preflight verifies it is present and matches.
- A local verified package artifact store (JSON listing + payload files,
  mode `0600` recommended) containing every package referenced by
  `package-install` build steps with the exact pinned version and SHA-256,
  plus any offline dependencies needed by the package manager.
- Private signing key and trusted public-key map kept mode `0600` (the tools
  create them that way and reject insecure permissions and symlinks). The same
  Ed25519 key workflow is used for the signed catalogue and guest bundles.

### Local artifact store format

The store listing is a JSON file; its parent directory is the store root, and
package `file` paths are relative to that root:

```json
{
  "format": "guardian-workspace-package-store-v1",
  "packages": [
    {
      "manager": "apt",
      "name": "xfce4",
      "version": "4.18.1-1",
      "sha256": "<64 lowercase hex sha256 of the local payload>",
      "file": "apt/xfce4_4.18.1-1_amd64.deb",
      "size": 1234567
    }
  ]
}
```

Staging rules:

- Format must be `guardian-workspace-package-store-v1`; unknown listing or
  entry fields are rejected.
- Every package-install step package must be present in the listing with the
  recipe's exact version and SHA-256.
- Paths must be relative, normalized, inside the store root, non-symlink and
  use an allowlisted extension (`apt` `.deb`, `dnf` `.rpm`, `apk` `.apk`,
  `pip` `.whl`, `npm` `.tgz`).
- On-disk file size (if listed) must match, be within per-file/total caps, and
  its SHA-256 must equal both listing and recipe pin before it is copied into
  the build context.
- Staged Containerfiles contain only allowlisted `COPY` lines and JSON-argv
  offline package-manager commands; there is no arbitrary `RUN`, shell string
  or network access in the build.

## Workflow for a maintainer

Run from `platform/`.

### 0. Keys

```bash
# Create/load the Ed25519 key and trusted keys map (both mode 0600).
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images keygen \
  --key-file /secure/keys/image-catalogue.pem \
  --trusted-keys /secure/keys/trusted-image-keys.json \
  --key-id main-image-key
```

### 1. Inspect the SBOM without building (no network)

```bash
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images sbom \
  --recipe images/curated/starter-desktop.json --output out/sbom.json
```

### 2. Dry-run the desktop pipeline (validates recipe + local store, no Podman)

```bash
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images build-desktop \
  --curated starter-desktop \
  --artifact-store /srv/guardian/mirror/store.json \
  --dry-run
```

The dry-run prints a deterministic JSON plan (profile/version, desktop
metadata, context/recipe/SBOM/Containerfile digests, staged package inventory
and planned steps) without invoking Podman or writing outputs.

### 3. Build a real desktop image from the curated definition

Concrete example using real desktop package names pinned in
`images/curated/starter-desktop.json` (`xfce4=4.18.1-1`,
`xfce4-terminal=1.0.4-1`, `tigervnc-standalone-server=1.13.1+dfsg-1`,
`dbus-x11=1.14.10-1`). Remember to replace the illustrative curated base and
package hashes with verified values and prepare the matching offline store and
preloaded base image first:

```bash
# Preload the pinned base image outside the builder (example; use your
# verified upstream digest). The builder itself keeps --pull=never.
podman pull <upstream-registry>/debian@sha256:<verified base digest>

# Validate + stage + offline rootless build + SBOM/provenance + signed bundle
# + signed catalogue update (catalogue is written last and atomically).
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images build-desktop \
  --curated starter-desktop \
  --artifact-store /srv/guardian/mirror/store.json \
  --output-dir out/starter-desktop \
  --bundle-dir out/starter-desktop.bundle \
  --catalogue /etc/guardian/images.json \
  --key-file /secure/keys/image-catalogue.pem \
  --key-id main-image-key \
  --trusted-keys /secure/keys/trusted-image-keys.json \
  --created-at 2026-01-01T00:00:00Z
```

`build-desktop` accepts exactly one of `--curated NAME` or `--recipe PATH`.
Outputs:

- `out/starter-desktop/context/` — generated Containerfile (offline `COPY` +
  allowlisted package-manager argv), recipe snapshot, manifest, payload files
  and staged package files.
- `out/starter-desktop/sbom.json` and `build-result.json` (mode `0600`).
- `out/starter-desktop.bundle/` — signed guest bundle (see below), only if
  `--bundle-dir` was supplied.
- `/etc/guardian/images.json` — verified, merged, re-signed catalogue (mode
  `0600`), only if `--catalogue` was supplied.

The pipeline preflights the pinned base image, stages all packages, builds
with fixed flags, verifies/saves the OCI archive, self-verifies the bundle,
and updates the catalogue **last**. Any failure before the catalogue step
leaves an existing catalogue byte-for-byte untouched; the catalogue write
itself is atomic (`0600`). A `security-lab-desktop` or other VM recipe is
refused before Podman is invoked.

### 4. Legacy/local recipe build and separate packaging

The original `build` command remains for backward-compatible recipe/SBOM/
catalogue flows and accepts `staged_packages` through the library builder.
`build` on a desktop recipe refuses unless staged package inputs are supplied
(use `build-desktop`). Ordinary non-desktop recipes without staged inputs keep
the legacy declarative package-install Containerfile; with `--network=none`
those online package-manager lines only work if the packages are already
available in the pinned base image.

```bash
# Existing workflow: build from an explicit recipe and sign/merge catalogue.
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images build \
  --recipe recipe.json \
  --podman podman \
  --output-dir out/ \
  --catalogue /etc/guardian/images.json \
  --key-file /secure/keys/image-catalogue.pem \
  --key-id main-image-key \
  --trusted-keys /secure/keys/trusted-image-keys.json

# Package an already-built local image from its build artifacts:
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images package \
  --recipe recipe.json \
  --artifact-dir out/ \
  --output-dir out/guest-bundle \
  --podman podman \
  --key-file /secure/keys/image-catalogue.pem \
  --key-id main-image-key \
  --trusted-keys /secure/keys/trusted-image-keys.json \
  --created-at 2026-01-01T00:00:00Z
```

### 5. Verify and load a signed guest bundle

```bash
# Offline verification against trusted keys:
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images verify-bundle \
  --bundle-dir out/starter-desktop.bundle \
  --trusted-keys /secure/keys/trusted-image-keys.json

# Verify, then load into local rootless Podman storage (fixed argv,
# no network, no push; root refused):
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images load-bundle \
  --bundle-dir out/starter-desktop.bundle \
  --trusted-keys /secure/keys/trusted-image-keys.json \
  --podman podman

# Verify the signed catalogue:
PYTHONPATH=images ./server/.venv/bin/python -m guardian_images verify \
  --catalogue /etc/guardian/images.json \
  --trusted-keys /secure/keys/trusted-image-keys.json
```

## Signed guest bundle format (`guardian-workspace-guest-bundle-v1`)

A bundle is a private-mode directory (directory `0700`, files `0600`),
created in a temporary sibling directory and atomically renamed into place
(an existing target directory is refused). It contains exactly:

- `image.oci.tar` — OCI archive produced by fixed
  `podman save --format oci-archive --output <temp archive> <local image ref>`
  with a configured size cap. Stored in the bundle as `image.oci.tar`.
- `manifest.json` — canonical sorted-key provenance manifest:
  - `format`: `guardian-workspace-guest-bundle-v1`
  - `profile`, `version`
  - `image_ref`, `image_id` (`sha256:<64 hex>`)
  - `archive`: `{path: "image.oci.tar", sha256, size}`
  - `config_digest` (OCI config digest parsed from the archive; must equal
    `image_id`)
  - `base_image_digest`
  - `recipe_sha256` (canonical recipe snapshot digest)
  - `sbom_sha256` (deterministic SBOM digest)
  - `builder_version`
  - `created_at` (normalized UTC ISO-8601; pass `--created-at` for
    reproducible builds)
  - `packages`: deterministically sorted declared package pins with manager,
    name, version and SHA-256 artifact hash
- `signature.json` — `{format: "guardian-workspace-guest-bundle-signature-v1",
  key_id, signature}`. The Ed25519 signature covers canonical JSON of
  `{"format": <signature format>, "key_id": <key id>, "manifest": <manifest>}`
  using the same key files / trusted key map workflow as the signed catalogue
  (a separate domain-separated payload format).
- `sbom.json` — deterministic SBOM bytes matching `sbom_sha256`.
- `recipe.json` — canonical recipe snapshot matching `recipe_sha256`.

Bundle creation (`package` / `package_image`) checks the signing key against
the trusted map, refuses VM-only profiles, refuses mismatched build result/
archive config digests, captures `podman save` to a temp file inside the temp
bundle directory, enforces the archive size cap, parses the OCI archive's
config digest, writes files `0600`, self-verifies the temp bundle, and only
then renames it into place.

Bundle verification (`verify-bundle` / `verify_bundle`) checks:

- Bundle directory is a real directory, exact file set, all regular
  non-symlink files, private size caps.
- Signature key id is in trusted keys and signature over canonical manifest
  is valid (tampered manifest/signature or untrusted key fails).
- Manifest schema, known container profile (VM profiles refused), version,
  expected local `image_ref`, config/image IDs, sorted package provenance,
  timestamp and normalized digest formats.
- Recipe snapshot sha256/canonical round-trip and consistency with profile,
  version, base image digest and package pins; deterministic SBOM bytes match
  regenerated SBOM and `sbom_sha256`.
- Archive size and SHA-256 match manifest; tar members are safe regular files/
  directories only (absolute paths, traversal, duplicate names, symlinks,
  hardlinks, devices/FIFOs all rejected); index/manifest/config JSON blobs are
  bounded and hash-verified, and archive config digest equals manifest
  `config_digest`.

`load-bundle` / `load_bundle` first verifies the bundle, refuses root, runs
fixed `podman load --input <bundle>/image.oci.tar` (no shell, no network, no
push), checks any reported `Loaded image:` ref matches the manifest, then
runs `podman image inspect --format '{{.Id}}' <manifest image_id>` and refuses
if the loaded pinned digest does not match the manifest. It returns the
parsed image id/ref and load result.

## Offline Containerfile rendering

With verified staged packages, the generated context installs from local
files only. For example, an `apt` step renders:

```dockerfile
COPY files/packages/apt/<name>-<sha16>.deb /run/guardian/packages/apt/<name>-<sha16>.deb
RUN ["apt-get","install","--yes","--no-install-recommends","--no-download","/run/guardian/packages/apt/<name>-<sha16>.deb"]
```

Fixed per-manager offline argv (no shell strings):

- `apt`: `apt-get install --yes --no-install-recommends --no-download <local .deb paths>`
- `dnf`: `dnf install --assumeyes --disablerepo=* <local .rpm paths>`
- `apk`: `apk add --no-network --no-cache <local .apk paths>`
- `pip`: `python3 -m pip install --no-index --no-cache-dir --no-deps <local wheel paths>`
- `npm`: `npm install --global --ignore-scripts --no-audit --no-fund --offline <local .tgz paths>`

Package managers still need all transitive dependencies supplied as staged
local files (or already present in the pinned base image); the pipeline does
not resolve or download them. If a dependency is missing, the real offline
build fails and no catalogue update occurs.

## CLI

All commands emit JSON to stdout. Errors emit JSON
`{"ok": false, "error": {"code": "...", "message": "..."}}` to stderr.
Exit codes: `0` success, `2` config/recipe/signature/catalogue/staging/bundle
error, `3` build/save/load/Podman error.

- `keygen --key-file PATH --trusted-keys PATH [--key-id ID]`
- `build --recipe PATH [--podman PATH] [--output-dir DIR] [--catalogue PATH
  --key-file PATH --key-id ID --trusted-keys PATH] [--timeout SECONDS]
  [--max-output-bytes N] [--allowed-root DIR]`
- `sbom --recipe PATH [--output PATH] [--allowed-root DIR]`
- `verify --catalogue PATH --trusted-keys PATH`
- `package --recipe PATH --artifact-dir DIR --output-dir DIR --key-file PATH
  --key-id ID --trusted-keys PATH [--podman PATH] [--created-at TIMESTAMP]
  [--max-archive-bytes N] [--allowed-root DIR] [--timeout SECONDS]
  [--max-output-bytes N]`
- `verify-bundle --bundle-dir DIR --trusted-keys PATH [--max-archive-bytes N]`
- `load-bundle --bundle-dir DIR --trusted-keys PATH [--podman PATH]
  [--max-archive-bytes N] [--timeout SECONDS] [--max-output-bytes N]`
- `build-desktop` (alias `pipeline`) `(--curated NAME | --recipe PATH) [--artifact-store PATH]
  [--output-dir DIR] [--bundle-dir DIR] [--catalogue PATH --key-file PATH
  --key-id ID --trusted-keys PATH] [--created-at TIMESTAMP] [--allowed-root
  DIR] [--podman PATH] [--dry-run] [--max-archive-bytes N] [--timeout SECONDS]
  [--max-output-bytes N]`

Installed entry points: `guardian-images` (unified CLI), plus convenience
wrappers `guardian-images-package`, `guardian-images-verify-bundle`,
`guardian-images-load-bundle`, and `guardian-images-build-desktop`.

## Layout

- `guardian_images/recipe.py` — strict recipe/desktop validation, staged/legacy
  Containerfile rendering, deterministic context generation.
- `guardian_images/curated.py` and `curated/*.json` — checked-in allowlisted
  desktop recipe definitions (`starter-desktop`, `security-lab-desktop`).
- `guardian_images/staging.py` — local verified artifact store validation and
  offline package staging.
- `guardian_images/builder.py` — `PodmanRunner`, `ImageBuilder` and pinned
  base-image preload preflight.
- `guardian_images/bundle.py` — OCI archive safety/digest inspection, signed
  bundle packaging/verification and rootless load verification
  (`guardian_images/packaging.py` re-exports the same packaging API).
- `guardian_images/pipeline.py` — desktop build pipeline orchestrator.
- `guardian_images/signed.py` — Ed25519 key loading/keygen and signed manifest
  creation/verification (independent of `guardian_supervisor`).
- `guardian_images/sbom.py` — deterministic SBOM and digest.
- `guardian_images/catalogue.py` — validated merge/sign and atomic catalogue
  writes.
- `guardian_images/cli.py`, `__main__.py` — JSON CLI.
- `guardian_images/fsutils.py`, `errors.py` — symlink-safe atomic writes and
  error/exit codes.
- `tests/` — unit tests with fake runners/executables, synthetic OCI archives
  and synthetic package payloads.

## Tests

```bash
PYTHONPATH=images ./server/.venv/bin/python -m pytest -q images/tests --disable-warnings
```

Automated tests do **not** download packages, pull base images, run real
Podman/containers, or build a full desktop image. They verify recipe/staging
logic, offline Containerfile/argv generation, bundle/signature/archive
tamper rejection, fake Podman save/load argv and the pipeline success/failure
paths including catalogue preservation.
