"""Local workspace gateway admin client and policy bridge.

The supervisor is the only trusted caller of the loopback gateway admin API.
It translates the control plane's workspace policy/grants into the gateway
policy snapshot and converts gateway audit events into the supervisor's
append-only queue so they can be signed into control-plane audit batches.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .errors import GatewayError
from .security import parse_iso_datetime, utc_now

GATEWAY_PROTOCOLS = ('http', 'https')
GATEWAY_DESTINATION_PATTERN_ERROR = 'The control plane returned an invalid network grant.'
MAX_DETAIL_BYTES = 16000


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        # Never forward the gateway admin token to another location.
        return None


class GatewayAdminClient:
    """Minimal loopback HTTP client for the gateway admin API."""

    def __init__(self, base_url, admin_token, *, timeout=10, opener=None):
        self.base_url = base_url.rstrip('/')
        self._token = admin_token
        self.timeout = timeout
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )

    def _request(self, method, path, payload=None):
        data = None
        headers = {
            'Accept': 'application/json',
            'Authorization': f'Bearer {self._token}',
        }
        if payload is not None:
            data = json.dumps(payload, separators=(',', ':')).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status = response.status
                body = response.read().decode('utf-8')
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                parsed = json.loads(exc.read().decode('utf-8'))
                message = parsed.get('message') or f'Gateway admin API returned HTTP {status}.'
                code = parsed.get('error') or parsed.get('code')
            except (ValueError, OSError):
                message = f'Gateway admin API returned HTTP {status}.'
                code = None
            raise GatewayError(message, status=status, code=code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GatewayError('Workspace gateway admin API is not reachable.') from exc
        try:
            parsed = json.loads(body)
        except ValueError as exc:
            raise GatewayError('Gateway admin API returned a non-JSON response.', status=status) from exc
        if status >= 400 or not isinstance(parsed, dict):
            message = parsed.get('message') if isinstance(parsed, dict) else 'Gateway admin API rejected the request.'
            raise GatewayError(
                message,
                status=status,
                code=parsed.get('error') if isinstance(parsed, dict) else None,
            )
        return parsed

    def get_policy(self):
        policy = self._request('GET', '/policy')
        if not isinstance(policy, dict):
            raise GatewayError('Gateway admin API returned an invalid policy.')
        return policy

    def replace_policy(self, policy):
        updated = self._request('PUT', '/policy', policy)
        if not isinstance(updated, dict):
            raise GatewayError('Gateway admin API returned an invalid policy.')
        return updated

    def get_audit(self, *, after=0, limit=500):
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise GatewayError('Gateway audit cursor must be a non-negative whole number.')
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise GatewayError('Gateway audit limit must be between 1 and 500.')
        query = urllib.parse.urlencode({'after': after, 'limit': limit})
        result = self._request('GET', '/audit?' + query)
        if not isinstance(result, dict) or not isinstance(result.get('events'), list):
            raise GatewayError('Gateway admin API returned an invalid audit response.')
        return result


def _as_dict(value, what):
    if not isinstance(value, dict):
        raise GatewayError(f'Gateway policy field {what} is invalid.')
    return value


def _mapped_grant_id(value):
    if isinstance(value, bool):
        raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
    if isinstance(value, int):
        raw = f'grant-{value}'
    elif isinstance(value, str):
        raw = f'grant-{value}' if not value.startswith('grant-') else value
    else:
        raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
    if not (1 <= len(raw) <= 64) or any(
        not (ch.isalnum() or ch in '._-') for ch in raw
    ):
        raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
    return raw


def map_network_grant(grant, *, now=None):
    """Map a control-plane grant to the gateway shape, or None if not enforceable."""
    if not isinstance(grant, dict):
        raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
    if grant.get('status') not in (None, 'active') or grant.get('expired'):
        return None
    expires_raw = grant.get('expires_at')
    if not isinstance(expires_raw, str):
        raise GatewayError('The control plane returned a grant without an expiry.')
    try:
        expires = parse_iso_datetime(expires_raw).timestamp()
    except ValueError as exc:
        raise GatewayError('The control plane returned a grant with an invalid expiry.') from exc
    now_ts = utc_now().timestamp() if now is None else float(now)
    if expires <= now_ts:
        return None

    protocols = []
    for protocol in grant.get('protocols') or []:
        if isinstance(protocol, str) and protocol.lower() in GATEWAY_PROTOCOLS:
            normalized = protocol.lower()
            if normalized not in protocols:
                protocols.append(normalized)
    # The HTTP forward proxy cannot enforce SSH/git/websocket grant protocols;
    # omit a protocol subset that cannot be enforced rather than widening it.
    if not protocols:
        return None

    destinations_raw = grant.get('destinations')
    if not isinstance(destinations_raw, list) or not destinations_raw:
        raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
    destinations = []
    for destination in destinations_raw:
        if isinstance(destination, str):
            host = destination
        elif isinstance(destination, dict):
            include = destination.get('include_subdomains', False)
            if not isinstance(include, bool):
                raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
            # Server grants are exact-host by default; only an explicit boolean
            # from a structured destination may include subdomains.
            host = destination.get('host')
            if not isinstance(host, str):
                raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
            destinations.append({'host': host.lower().rstrip('.'), 'include_subdomains': include})
            continue
        else:
            raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
        destinations.append({'host': host.lower().rstrip('.'), 'include_subdomains': False})

    project = grant.get('project_name')
    if not isinstance(project, str) or not project.strip() or len(project) > 128:
        raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
    rpm = grant.get('rate_limit_rpm', 30)
    if isinstance(rpm, bool) or not isinstance(rpm, int) or not 1 <= rpm <= 6000:
        raise GatewayError(GATEWAY_DESTINATION_PATTERN_ERROR)
    return {
        'id': _mapped_grant_id(grant.get('id')),
        'project': project,
        'destinations': destinations,
        'protocols': protocols,
        'rpm': rpm,
        'expires_at': expires_raw,
    }


def build_gateway_policy(bootstrap, existing_policy=None, *, now=None):
    """Build the gateway policy snapshot while preserving gateway mirror routes."""
    policy = bootstrap.get('policy') if isinstance(bootstrap, dict) else None
    if not isinstance(policy, dict):
        raise GatewayError('The control plane returned an invalid workspace policy.')
    network = policy.get('network')
    if not isinstance(network, dict) or not isinstance(network.get('web_enabled'), bool):
        raise GatewayError('The control plane returned an invalid workspace network policy.')
    mirrors = []
    if isinstance(existing_policy, dict):
        raw_mirrors = existing_policy.get('package_mirrors')
        if raw_mirrors is not None and not isinstance(raw_mirrors, list):
            raise GatewayError('Gateway policy package_mirrors is invalid.')
        mirrors = list(raw_mirrors or [])

    raw_grants = bootstrap.get('network_grants')
    if raw_grants is None:
        raw_grants = []
    if not isinstance(raw_grants, list):
        raise GatewayError('The control plane returned invalid network grants.')
    grants = []
    seen = set()
    for raw in raw_grants:
        mapped = map_network_grant(raw, now=now)
        if mapped is None:
            continue
        if mapped['id'] in seen:
            raise GatewayError('The control plane returned duplicate network grant ids.')
        seen.add(mapped['id'])
        grants.append(mapped)
    return {
        'web_enabled': network['web_enabled'],
        'package_mirrors': mirrors,
        'grants': grants,
    }


def _comparable(policy):
    if not isinstance(policy, dict):
        return None
    return json.dumps({
        'web_enabled': policy.get('web_enabled'),
        'package_mirrors': policy.get('package_mirrors') or [],
        'grants': policy.get('grants') or [],
    }, sort_keys=True, separators=(',', ':')) if isinstance(policy.get('web_enabled'), bool) else None


def gateway_policy_changed(existing_policy, desired_policy):
    return _comparable(existing_policy) != _comparable(desired_policy)


def _bounded_detail(detail):
    if not isinstance(detail, dict):
        return {}
    try:
        encoded = json.dumps(detail, sort_keys=True, separators=(',', ':'))
    except (TypeError, ValueError):
        return {'info': str(detail)[:MAX_DETAIL_BYTES]}
    if len(encoded.encode('utf-8')) <= MAX_DETAIL_BYTES:
        return detail
    return {'truncated_json': encoded[:MAX_DETAIL_BYTES]}


def gateway_event_to_local(event, workspace_public_id):
    """Translate one gateway audit event into a supervisor local audit event."""
    if not isinstance(event, dict):
        raise GatewayError('Gateway audit event is invalid.')
    seq = event.get('seq')
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise GatewayError('Gateway audit event sequence is invalid.')
    gateway_type = event.get('event_type')
    if not isinstance(gateway_type, str) or not gateway_type:
        raise GatewayError('Gateway audit event type is invalid.')
    timestamp = event.get('timestamp')
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        raise GatewayError('Gateway audit event timestamp is invalid.')
    try:
        occurred = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise GatewayError('Gateway audit event timestamp is invalid.') from exc

    type_map = {
        'network': 'network',
        'policy_updated': 'policy',
        'grant_installed': 'network_grant',
        'grant_revoked': 'network_grant',
        'grant_expired': 'network_grant',
        'grant_suspended': 'network_grant',
    }
    block_reason = event.get('block_reason')
    if gateway_type == 'network':
        outcome = 'blocked' if block_reason else 'allowed'
    else:
        outcome = 'recorded'
    policy_version = event.get('policy_version')
    if isinstance(policy_version, bool) or not isinstance(policy_version, int) or policy_version < 1:
        policy_version = None
    detail = _bounded_detail(event.get('detail'))
    data = {
        'gateway_seq': seq,
        'gateway_event_type': gateway_type,
        'workspace_public_id': event.get('workspace_id'),
        'lane': event.get('lane'),
        'host': event.get('host'),
        'port': event.get('port'),
        'protocol': event.get('protocol'),
        'method': event.get('method'),
        'status': event.get('status'),
        'bytes': event.get('bytes'),
        'grant_id': event.get('grant_id'),
        'block_reason': block_reason,
        'detail': detail,
    }
    return {
        'event_type': type_map.get(gateway_type, 'network'),
        'action': f'gateway.{gateway_type}'[:80],
        'actor': 'gateway',
        'outcome': outcome,
        'target': workspace_public_id,
        'rule_id': 'gateway',
        'policy_version': policy_version,
        'data': data,
        'occurred_at': occurred,
    }
