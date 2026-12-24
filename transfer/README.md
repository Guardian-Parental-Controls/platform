# Guardian transfer mediary

`guardian-transfer` is the file import/export model for Guardian Workspaces.
It separates workspace project files from host files so movement in and out is
explicit, safe-path validated and recorded.

## What is implemented

- **Import inbox**: copies selected regular files from a configured inbox root
  into the workspace project root. Rejects symlinks, traversal, absolute paths,
  special files and existing-file overwrites. Caps 200 files, 50 MiB per file
  and 200 MiB total. Files are written with no-follow temporary creation and
  rolled back if a later file fails.
- **Gated export**: reads selected text project files, submits an `export_file`
  review to the real supervisor API (`/reviews`) with the workspace token, and
  writes files to the outbox only when the review status is `allowed`. Pending
  parent review, blocked, held, learning and policy-denied reviews never
  create an outbox copy. Binary files are refused with
  `binary_review_unsupported` because this static review path cannot inspect
  them; they need the deeper review path.
- **Idempotent jobs**: `request_id` is required to be stable for retry. The same
  request ID with different content returns `request_id_conflict`. Completed
  repeats return the existing export without rewriting it.
- **Export output**: each allowed export gets its own `0700` folder in the
  outbox named after `job_id`, containing `0600` files and a `manifest.json`
  (reserved name; not allowed as an exported file path) with file digests,
  snapshot digest, review id and request id.
- **Local audit**: SQLite append/read table records import/export/review/failed
  events and job status. Events are append-only from this service's API. This
  is a local pending record only; it is not yet Ed25519 batch-synced to the
  control-plane audit store.

Roots (`project_root`, `import_root`, `export_root`, `state_dir`) must be
pairwise non-overlapping real directories. The state database is not stored in
the child-visible project.

## What is not implemented

- No long-running HTTP daemon or parent UI integration for transfer yet; the
  service API and CLI are the contract.
- Static text review only: no dynamic analysis or binary/asset inspection yet,
  so binary exports fail closed instead of being labelled reviewed.
- No scheduled signing/sync of transfer audit events into the supervisor signed
  batch; the supervisor/control-plane audit schema remains the authoritative
  record when integrated.
- No real OS-level containment here; path checks defend against symlinks and
  traversal but the file-copy service is expected to run under a dedicated
  service identity outside the workspace.

## CLI

```bash
cd platform/transfer
python -m guardian_transfer \
  --project-root /srv/guardian/workspaces/ws_x/project \
  --import-root /srv/guardian/inbox/ws_x \
  --export-root /srv/guardian/exports/ws_x \
  --state-dir /var/lib/guardian-transfer/ws_x \
  import notes.txt images/photo.png

python -m guardian_transfer ... export notes.txt \
  --supervisor-url http://127.0.0.1:5000 \
  --workspace ws_x \
  --token-file /run/guardian-transfer/supervisor-token \
  --request-id export-notes-001 --project-name "My Notes" --target "family drive"

python -m guardian_transfer ... events --limit 50
```

The token file must be a regular mode-600 file containing `gws_sup_...`.

## Tests

```bash
cd platform/transfer
PYTHONPATH=. ../../server/.venv/bin/python -m pytest -q tests --disable-warnings
```

Tests use a fake review gate plus a real HTTP supervisor review gate test; they
cover traversal/symlink rejection, size caps, rollback, allowed export,
blocked/pending export not writing files, idempotent retry/conflict, binary
refusal, outbox layout, audit records and CLI behavior.
