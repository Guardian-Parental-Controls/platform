# Guardian child viewer

The child viewer is the narrow interface a child uses while working in a
Guardian Workspace. It is a separate loopback service; it does not expose the
parent console, policy editor, lifecycle controls or supervisor token.

## What it does

- Shows outward-action reviews the child requested, in plain language.
- Shows evidence-linked findings (file, line, snippet) so the child can see
  what was paused and why.
- Lets the child add context notes to a review. Notes are records only. They
  cannot allow, block or resolve anything.
- Shows the same append-only audit events a parent sees, read-only.
- Runs as a local HTTP server bound only to `127.0.0.1` or `::1`, protected by
  a random per-launch link token exchanged for an `HttpOnly`, `SameSite=Strict`
  cookie. Mutating requests additionally require the `X-Guardian-Viewer: 1`
  header. No arbitrary URL proxy or shell endpoint exists.
- Sends only allow-listed review fields to the browser. The response never
  includes the supervisor token or upstream request headers.

## What it does not do

This package is the puzzle piece that gives the child a clear, calm view of
reviews and annotations. It is **not** a remote desktop or display transport,
does not edit files, does not open a shell, and does not implement OS
containment. Those stay behind the supervisor and a future streamed display
launcher. It relies on the workspace-scoped supervisor API; the token file must
be readable only by the viewer service (mode 600), and the child desktop must
not have access to that file or the viewer's process memory.

## Run

```bash
cd platform/viewer
python -m guardian_viewer \
  --supervisor-url http://127.0.0.1:5000 \
  --workspace ws_xxxxxxxxxxxx \
  --token-file /run/guardian-viewer/supervisor-token \
  --port 5180
```

The command prints a one-time launch URL like
`http://127.0.0.1:5180/?viewer_token=...`. Opening it sets an HttpOnly cookie
and redirects to `/`. Do not share that URL. Use `--port 0` to choose a free
loopback port, and `--bind ::1` for IPv6 loopback.

Supervisor token files must be regular files with no symlink, mode `600` or
stricter, containing a `gws_sup_...` workspace token.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/healthz` | Liveness (`{"success": true}`), no data |
| GET | `/?viewer_token=...` | Exchange local launch token for session cookie |
| GET | `/` | Child viewer page (session cookie required) |
| GET | `/api/reviews` | Projected outward-action reviews (session required) |
| GET | `/api/reviews/<id>` | One projected review (session required) |
| POST | `/api/reviews/<id>/annotations` | Add a note (session + `X-Guardian-Viewer: 1`, `{ "body": "..." }`) |
| GET | `/api/audit?limit=30` | Append-only audit events, limit 1–100 |

The projection removes internal snapshot/context fields and only keeps the
fields the child needs. Notes are validated to 1000 characters and sent to the
supervisor endpoint that forces `author="child"`.

## Tests

```bash
cd platform/viewer
PYTHONPATH=. ../../server/.venv/bin/python -m pytest -q tests --disable-warnings
```

Tests exercise config/token safety, the supervisor client, loopback-only
binding, launch-token exchange, cookie/session enforcement, CSRF header,
annotation validation and limits, data projection, audit read-only visibility,
security headers and absence of admin routes. A fake client stands in for the
supervisor; server integration is covered by the supervisor integration tests.
