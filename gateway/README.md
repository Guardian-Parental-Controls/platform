# Guardian Workspaces Gateway Core

`guardian_gateway` is a standalone, standard-library-only Python package that
implements the per-workspace network gateway core for Guardian Workspaces
(Phase 2 of `guardian-workspaces-plan.md`):

- a forward HTTP proxy with opaque `CONNECT` tunnelling (no TLS interception);
- three lanes (`web`, `package`, `project`) exposed on separate listeners;
- public-destination validation using an injectable resolver, with connections
  made to the validated IP literal to prevent DNS rebinding;
- project network grants with exact/subdomain host rules, protocol allowlists,
  expiry and per-grant requests-per-minute token buckets;
- package mirror routing to operator-configured package gate upstreams, with
  direct public registry hosts blocked;
- per-workspace gateway token authentication (only token hashes are stored);
- a local admin/status API bound to loopback or a Unix socket, requiring an
  admin token;
- a durable, append-only SQLite audit log of network and grant events;
- bounded request/response sizes, hop-by-hop header stripping, timeouts and
  in-memory flood limits.

It has **no third-party runtime dependencies**.  `cryptography` is not required.

## Important scope and limitations

This package is **only the HTTP proxy/policy/audit core**.  It does **not**
provide OS-level enforcement that workspace traffic can *only* reach the
gateway.  In a real workspace deployment, the supervisor/runtime must wire the
guest network so that:

- the guest has no route to the host, LAN, metadata service, or public
  internet except the gateway's lane listeners;
- the guest's proxy/DNS/package-manager configuration points at the gateway
  and alternate resolvers/DoH/raw sockets are blocked by the network sandbox;
- the gateway process runs outside the guest under its own trusted identity.

Without that containment (for example a network namespace, iptables/nftables
rules, or a Podman network), this package is a policy-enforcing HTTP proxy, not
a containment boundary.  Do not claim egress isolation from this package
alone.

Other explicit limitations:

- **No TLS interception or CA installation.** `CONNECT` is relayed as raw bytes,
  end to end.  The gateway never sees or rewrites TLS plaintext and cannot
  filter HTTPS URLs or SNI content.
- **TCP + HTTP/1.1 forward proxy only; no IPv6, UDP, QUIC or raw sockets.**
  IPv6 destinations are rejected by destination validation
  (`destination_ipv6_unsupported`), and UDP/QUIC/raw sockets are never proxied
  by this package at all; the workspace network architecture must deny them.
  WebSockets/HTTP Upgrade are stripped as hop-by-hop.
- **No DNS listener.** Destination resolution for policy is inside this
  package via the injectable resolver; OS-level DNS control/DoH blocking is
  external and not implemented here.
- **No package scanning/quarantine.** The package lane only routes configured
  mirror hosts/path prefixes to operator-configured package gate upstreams.
  The package gate itself (fetch/quarantine/scan/cache) is a separate service.
- **Local audit only.** The SQLite audit log is append-only with triggers and
  no update/delete helpers, but signed batches, off-device sync, gap detection
  and hash chaining are later-phase work and are not implemented here.
  `audit_db_path` defaults to `:memory:` for tests/prototypes; production must
  set a filesystem path for durability across restarts.
- **Rate counters are in-memory** and reset on process restart.  Flood
  suspension state is also in-memory.
- **Single workspace per gateway instance.** Run one `Gateway` per workspace.
- Responses over plain HTTP are buffered up to `max_response_body_bytes`
  (default 8 MiB); `CONNECT` tunnels stream unbounded until idle timeout.

## Lanes and listeners

The gateway creates one listener per lane via `Gateway.create_proxy_server`:

- `web`: public HTTP/HTTPS browsing when `web_enabled` is true.
- `package`: only configured package mirror host/path routes; direct public
  registry hosts are blocked; unconfigured hosts are denied.
- `project`: default deny; only active project network grants matching the
  hostname and protocol are allowed, subject to expiry and the grant's RPM.

Using separate ports/lane listeners (instead of a client-supplied header) means
workspace code cannot claim a more permissive lane.

## Authentication

- **Proxy lanes:** `Proxy-Authorization: Basic base64("workspace:<gateway_token>")`
  or `Proxy-Authorization: Bearer <gateway_token>`.  Only the SHA-256 hash of
  the gateway token is stored by `Gateway`.  `trust_loopback_clients=True` can
  optionally allow unauthenticated loopback peers for co-located internal
  helpers; it is off by default.  `Proxy-Authorization` is never forwarded
  upstream.
- **Admin API:** `Authorization: Bearer <admin_token>` or
  `X-Guardian-Admin-Token: <admin_token>`.  All admin endpoints (including
  `/health`, `/stats` and `/audit`) require the admin token.  The admin server
  refuses non-loopback bind addresses via `create_admin_server`; use
  `create_admin_unix_server(path)` for a Unix domain socket.
- Generate tokens with `secrets.token_urlsafe(32)` (`generate_token()`), and
  keep them out of the guest.  The workspace token is given to the workspace
  proxy configuration; the admin token is only for the trusted supervisor.

## Destination validation

Every web/project destination is resolved **once** through the injectable
resolver and **all** returned addresses are validated.  Rejected categories
include loopback, private (RFC1918/ULA), link-local, cloud metadata, multicast,
unspecified, broadcast, IPv4-mapped IPv6, documentation/shared/non-global
ranges, invalid addresses and public IPv6 destinations (IPv6 is not proxied by
this core).  The proxy connects to the validated IPv4 literal, not the
hostname, so a second DNS answer cannot rebind the connection.  The original
`Host` header is preserved for plain HTTP virtual hosting, and `CONNECT` is
tunnelled unchanged so TLS SNI remains intact.

`GatewayConfig.allow_loopback_destinations_for_tests=True` is a clearly named
**test-only** switch that permits loopback destinations (and only loopback) so
tests can point a public-looking hostname at a local fake upstream.  Do not
enable it in production.

Package mirror routes connect to the operator-configured
`PackageGateUpstream(host, port)` selected by name from
`GatewayConfig.package_gate_upstreams`.  The admin API can only reference these
configured names; it cannot supply arbitrary upstream URLs.

## Policy and admin API

Admin endpoints (JSON, `Content-Type: application/json` required for bodies,
bounded body `admin_max_body_bytes` default 64 KiB):

- `GET /health` – readiness and policy version.
- `GET /stats` – request/block counters, policy summary, suspended grants,
  audit event count.
- `GET /policy` – current snapshot (`web_enabled`, `package_mirrors`, `grants`)
  plus `workspace_id` and `policy_version`.
- `PUT /policy` (or `POST /policy`) – replace snapshot.  Body keys:
  `web_enabled` (required boolean), `package_mirrors`, `grants` (optional
  lists).  Unknown fields are rejected.
- `GET /grants`, `POST /grants`, `DELETE /grants/<id>` – list, install and
  revoke grants.  Install/revoke/expiry append `grant_installed`,
  `grant_revoked`, `grant_expired` events to the audit log.
- `GET /audit?after=<seq>&limit=<n>` – tail append-only audit events
  (`limit` 1..500, default 100).

Grant shape:

```json
{
  "id": "grant-1",
  "project": "weather-app",
  "destinations": [
    {"host": "api.example.com", "include_subdomains": true}
  ],
  "protocols": ["https"],
  "rpm": 30,
  "expires_at": "2026-12-31T00:00:00Z"
}
```

Validation rules:

- `id`: 1–64 chars of letters/digits/`.`, `_`, `-`.
- `project`: non-empty string up to 128 chars.
- `destinations`: non-empty list; each `host` is a public DNS hostname
  (exact or, with `include_subdomains: true`, exact + subdomains).  Raw IPs,
  CIDR ranges, wildcards (`*`), URLs, ports, `localhost` and `.local` names are
  rejected.  `include_subdomains` defaults to `false`.
- `protocols`: non-empty unique subset of `["http", "https"]`.
- `rpm`: integer 1–6000, default 30.  Token bucket capacity = `rpm`, refilled
  at `rpm/60` tokens per second.
- `expires_at`: ISO-8601 timestamp with timezone or positive epoch seconds.
  Expired grants are removed from active policy and emit one `grant_expired`
  event.  Already-expired grants are swept on the next request, policy read,
  stats or audit read.

Package mirror shape:

```json
{"host": "mirror.workspace.test", "path_prefix": "/simple", "upstream": "gate"}
```

`upstream` must name a configured `PackageGateUpstream`.  `host` must be a DNS
hostname (no IP/wildcard/CIDR).  Package lane path matching is boundary-aware
(`/simple` does not match `/simplex`), longest prefix wins, and dot-segment or
encoded-slash path tricks are rejected.  `CONNECT` to a mirror host is routed
to the named upstream only when `path_prefix` is `/` (TLS stays end-to-end).

## Rate limits and flood handling

- `web_rpm` (default 120) per workspace web lane; blocks return `429` with
  `web_rate_limited`.
- `package_rpm` (default 120) per workspace package lane; blocks return `429`
  with `package_rate_limited`.
- Per-grant token bucket `rpm`, default 30; blocks return `429` with
  `grant_rate_limited`.
- Repeated rate-limit violations on a grant (default `flood_suspend_threshold`
  = 5) suspend the grant for `flood_suspend_seconds` (default 60), returning
  `429`/`grant_suspended` and appending a `grant_suspended` audit event.

Blocked and rate-limited requests are recorded in the audit log with their
reason and status.  Counters reset on restart.

## Proxy behavior details

- Allowed HTTP methods default to `GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS`
  (`allowed_http_methods`); others (e.g. `TRACE`) return `405`.
- Default allowed destination ports are `{80, 443}` for both HTTP and CONNECT;
  configure `allowed_destination_ports` with a safe allowlist when needed.
- Plain HTTP proxy requests must use absolute-form `http://...`; origin-form
  and `https://` absolute-form are rejected (`https` uses `CONNECT`).
- `Host` header must agree with the absolute URL host/port.
- Request header/body sizes are bounded (`max_request_header_bytes`,
  `max_request_body_bytes`), as are upstream response headers/bodies
  (`max_response_header_bytes`, `max_response_body_bytes`).
- `Transfer-Encoding` request bodies are rejected (only `Content-Length`
  request bodies are supported, bounded).
- Hop-by-hop headers (including those named by `Connection`), `Proxy-Authorization`
  and `Proxy-Connection` are stripped in both directions.
- Continuous read/write timeouts apply; `CONNECT` tunnels use
  `tunnel_idle_timeout`.

## Audit log

SQLite table `audit_events` with monotonically increasing `seq` and columns:
`timestamp` (epoch seconds), `event_type` (`network`, `policy_updated`,
`grant_installed`, `grant_revoked`, `grant_expired`, `grant_suspended`),
`action` (`allow`/`block` for network; `install`/`revoke`/`expire`/`suspend`/
`update` for control events), `block_reason`, `workspace_id`, `lane`, `host`,
`port`, `protocol`, `method`, `status`, `bytes`, `grant_id`, `policy_version`,
`detail` (JSON).  `AuditLog` exposes only `append`, `tail`, `latest_seq`,
`count`, `close`; SQLite triggers abort any `UPDATE` or `DELETE`.

`bytes` for network allow events is request body bytes + response body bytes
(HTTP) or total tunnelled bytes in both directions (`CONNECT`).  Blocked
requests record `bytes = 0`.

## Example

```python
from guardian_gateway import Gateway, GatewayConfig, PolicySnapshot

config = GatewayConfig(
    gateway_token="...long random secret...",
    admin_token="...different long random secret...",
    workspace_id="ws-demo",
    audit_db_path="/var/lib/guardian/gateway/audit.sqlite3",
    initial_policy=PolicySnapshot(web_enabled=True),
)
gateway = Gateway(config)
admin = gateway.create_admin_server("127.0.0.1", 8081)
web_proxy = gateway.create_proxy_server("web", "0.0.0.0", 3128)
```

Start servers with `serve_forever()` in threads, or use
`wait_for_background_server(server)` in tests/local prototypes.

## Tests

Run from this directory with the platform server virtualenv Python:

```bash
cd /home/jordanh/Documents/guardian/platform/gateway
/home/jordanh/Documents/guardian/platform/server/.venv/bin/python -m pytest -q
```
