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
- Can bridge a browser display canvas over a loopback WebSocket to a local
  RFB/VNC TCP endpoint configured with `--display-port` (or
  `GUARDIAN_VIEWER_DISPLAY_PORT`). Activation uses the one-time
  `gws_dsp_...` launch token through the supervisor API; the viewer issues its
  own short-lived single-use WebSocket tokens and requires the HttpOnly viewer
  cookie. The browser page contains a small RFB 3.8 client with Raw encoding
  and DesktopSize handling.
- Runs as a local HTTP server bound only to `127.0.0.1` or `::1`, protected by
  a random per-launch link token exchanged for an `HttpOnly`, `SameSite=Strict`
  cookie. Mutating requests additionally require the `X-Guardian-Viewer: 1`
  header. No arbitrary URL proxy or shell endpoint exists.
- Sends only allow-listed review and display-session fields to the browser.
  The response never includes the supervisor token or upstream request
  headers.

## What it does not do

This package is the puzzle piece that gives the child a clear, calm view of
reviews, annotations and, when configured, a local workspace display. It does
**not** create or host a desktop or VM, does not edit files, does not open a
shell, and does not implement OS containment. The display bridge only relays
bytes to a loopback RFB/VNC endpoint that must already exist inside the
workspace/VM; it is real WebSocket/TCP framing, not a complete desktop image.
The RFB client supports unauthenticated (`None`) security only, does not
support clipboard sharing, file transfer, audio or TLS, and is for loopback
use only. A future streamed display launcher and the supervisor provide the
workspace-side desktop. The viewer relies on the workspace-scoped supervisor
API; the token file must be readable only by the viewer service (mode 600),
and the child desktop must not have access to that file or the viewer's
process memory.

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
`http://127.0.0.1:5180/?viewer_token=...`. A display launch may append
`&display_token=gws_dsp_...`; the viewer keeps that token in memory as a
single bounded one-use slot and redirects to `/` without the token in the URL.
Opening it sets an HttpOnly cookie and redirects to `/`. Do not share that URL.
Use `--port 0` to choose a free loopback port, and `--bind ::1` for IPv6
loopback.

To enable the display section, point `--display-port` (or
`GUARDIAN_VIEWER_DISPLAY_PORT`) at a loopback RFB/VNC TCP port such as `5900`.
Only `127.0.0.1:display_port` is ever dialed; the browser cannot choose a host
or port. Idle display connections close after
`--display-idle-timeout`/`GUARDIAN_VIEWER_DISPLAY_IDLE_TIMEOUT_SECONDS`
(default 300 seconds). WebSocket tokens expire after 60 seconds, are
single-use, and only one display WebSocket connection is active per viewer
instance at a time.

Supervisor token files must be regular files with no symlink, mode `600` or
stricter, containing a `gws_sup_...` workspace token.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/healthz` | Liveness (`{"success": true}`), no data |
| GET | `/?viewer_token=...&display_token=...` | Exchange local launch token for session cookie; optional display token is held server-side |
| GET | `/` | Child viewer page (session cookie required) |
| GET | `/api/reviews` | Projected outward-action reviews (session required) |
| GET | `/api/reviews/<id>` | One projected review (session required) |
| POST | `/api/reviews/<id>/annotations` | Add a note (session + `X-Guardian-Viewer: 1`, `{ "body": "..." }`) |
| GET | `/api/audit?limit=30` | Append-only audit events, limit 1–100 |
| POST | `/api/display/session` | Activate a one-time display session (session + `X-Guardian-Viewer: 1`, optional `{ "display_token": "gws_dsp_..." }`) and mint a one-use WebSocket path |
| GET | `/display/ws?token=...` | WebSocket upgrade bridged only to the configured loopback RFB endpoint (session cookie + one-time token) |

The projection removes internal snapshot/context fields and only keeps the
fields the child needs. Notes are validated to 1000 characters and sent to the
supervisor endpoint that forces `author="child"`. Display session responses
only include allow-listed session fields and never the supervisor Bearer token
or upstream error details. If no display port is configured, activation
reports `display_available: false` and the WebSocket endpoint returns a clear
503 error. The page CSP keeps `connect-src 'self'`, which allows the
same-origin WebSocket in modern browsers.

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
