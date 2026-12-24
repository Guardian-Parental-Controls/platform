import copy
from datetime import datetime, timezone

import pytest

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import ConfigError, GatewayError
from guardian_supervisor.gateway import (
    GatewayAdminClient,
    build_gateway_policy,
    gateway_event_to_local,
    map_network_grant,
)
from test_supervisor_flow import WS_ID, make_bootstrap, make_supervisor

GRANT = {
    'id': 7,
    'project_name': 'Weather',
    'destinations': ['api.example.com'],
    'protocols': ['https', 'git'],
    'rate_limit_rpm': 30,
    'expires_at': '2099-01-01T00:00:00Z',
    'status': 'active',
    'expired': False,
}


class FakeGateway:
    def __init__(self):
        self.policy = {
            'workspace_id': WS_ID,
            'policy_version': 1,
            'web_enabled': False,
            'package_mirrors': [
                {'host': 'mirror.workspace.test', 'path_prefix': '/simple', 'upstream': 'gate'},
            ],
            'grants': [],
        }
        self.audit = []
        self.replaced = []
        self.fail = False
        self._version = 1

    def _event(self, event_type, detail=None):
        seq = len(self.audit) + 1
        event = {
            'seq': seq,
            'timestamp': datetime.now(timezone.utc).timestamp(),
            'event_type': event_type,
            'action': event_type,
            'block_reason': None,
            'workspace_id': WS_ID,
            'lane': None,
            'host': None,
            'port': None,
            'protocol': None,
            'method': None,
            'status': None,
            'bytes': 0,
            'grant_id': None,
            'policy_version': self._version,
            'detail': detail or {},
        }
        self.audit.append(event)

    def get_policy(self):
        if self.fail:
            raise GatewayError('gateway admin unavailable')
        return copy.deepcopy(self.policy)

    def replace_policy(self, policy):
        if self.fail:
            raise GatewayError('gateway admin unavailable')
        self._version += 1
        self.replaced.append(copy.deepcopy(policy))
        self.policy.update({
            'policy_version': self._version,
            'web_enabled': policy['web_enabled'],
            'package_mirrors': copy.deepcopy(policy['package_mirrors']),
            'grants': copy.deepcopy(policy['grants']),
        })
        self._event('policy_updated', {'policy_version': self._version})
        old_ids = {grant['id'] for grant in self.policy.get('grants', [])}
        return copy.deepcopy(self.policy)

    def get_audit(self, *, after=0, limit=500):
        if self.fail:
            raise GatewayError('gateway admin unavailable')
        events = [copy.deepcopy(event) for event in self.audit if event['seq'] > after][:limit]
        return {
            'events': events,
            'next_after': events[-1]['seq'] if events else after,
            'latest_seq': len(self.audit),
        }


def test_gateway_config_validates_loopback_url_and_token_file(tmp_path):
    token_file = tmp_path / 'gateway-admin-token'
    token_file.write_text('gateway-admin-secret\n')
    token_file.chmod(0o600)
    config = SupervisorConfig.from_values(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token='gws_sup_' + 'x' * 32,
        state_dir=str(tmp_path / 'state'),
        workspaces_root=str(tmp_path / 'workspaces'),
        images_file=str(tmp_path / 'images.json'),
        gateway_admin_token_file=str(token_file),
        env={'GUARDIAN_SUPERVISOR_GATEWAY_ADMIN_URL': 'http://127.0.0.1:18555/'},
    )
    assert config.gateway_admin_url == 'http://127.0.0.1:18555'
    assert config.gateway_admin_token == 'gateway-admin-secret'
    common = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': 'gws_sup_' + 'x' * 32,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
    }
    with pytest.raises(ConfigError):
        SupervisorConfig(**{**common, 'gateway_admin_url': 'https://gateway.example:18555', 'gateway_admin_token': 'x'})
    with pytest.raises(ConfigError):
        SupervisorConfig(**{**common, 'gateway_admin_url': 'http://127.0.0.1:18555', 'gateway_admin_token': ''})
    with pytest.raises(ConfigError):
        SupervisorConfig(**{**common, 'gateway_admin_url': 'http://127.0.0.1:18555', 'gateway_admin_token': 'a b'})
    token_file.chmod(0o644)
    with pytest.raises(ConfigError):
        SupervisorConfig.from_values(
            server_url='http://127.0.0.1:5000', workspace_public_id=WS_ID,
            token='gws_sup_' + 'x' * 32, state_dir=str(tmp_path / 'state'),
            workspaces_root=str(tmp_path / 'workspaces'), images_file=str(tmp_path / 'images.json'),
            gateway_admin_url='http://127.0.0.1:18555', gateway_admin_token_file=str(token_file),
            env={},
        )


def test_gateway_policy_mapping_preserves_mirrors_and_skips_unenforceable_grants():
    bootstrap = make_bootstrap(network_grants=[
        GRANT,
        {**GRANT, 'id': 8, 'project_name': 'GitOnly', 'protocols': ['git']},
        {**GRANT, 'id': 9, 'expires_at': '2000-01-01T00:00:00Z'},
    ])
    existing = {'web_enabled': False, 'package_mirrors': [
        {'host': 'mirror.workspace.test', 'path_prefix': '/simple', 'upstream': 'gate'},
    ], 'grants': []}
    desired = build_gateway_policy(bootstrap, existing, now=datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())
    assert desired == {
        'web_enabled': True,
        'package_mirrors': existing['package_mirrors'],
        'grants': [{
            'id': 'grant-7',
            'project': 'Weather',
            'destinations': [{'host': 'api.example.com', 'include_subdomains': False}],
            'protocols': ['https'],
            'rpm': 30,
            'expires_at': '2099-01-01T00:00:00Z',
        }],
    }
    with pytest.raises(GatewayError):
        map_network_grant({**GRANT, 'rate_limit_rpm': 0})


def test_gateway_event_mapping_creates_network_audit_fields():
    event = {
        'seq': 3, 'timestamp': 1700000000.0, 'event_type': 'network',
        'action': 'request', 'block_reason': 'default_deny', 'workspace_id': WS_ID,
        'lane': 'project', 'host': 'api.example.com', 'port': 443, 'protocol': 'https',
        'method': 'CONNECT', 'status': 403, 'bytes': 0, 'grant_id': None,
        'policy_version': 2, 'detail': {'rule': 'default_deny'},
    }
    local = gateway_event_to_local(event, WS_ID)
    assert local['event_type'] == 'network'
    assert local['action'] == 'gateway.network'
    assert local['actor'] == 'gateway'
    assert local['outcome'] == 'blocked'
    assert local['rule_id'] == 'gateway'
    assert local['policy_version'] == 2
    assert local['data']['gateway_seq'] == 3
    assert local['data']['host'] == 'api.example.com'
    assert local['occurred_at'].year == 2023


def test_supervisor_syncs_gateway_policy_grants_and_polls_audit_idempotently(tmp_path):
    bootstrap = make_bootstrap(network_grants=[GRANT])
    gateway = FakeGateway()
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, bootstrap, gateway=gateway)
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert len(gateway.replaced) == 1
    assert gateway.replaced[0]['web_enabled'] is True
    assert gateway.replaced[0]['package_mirrors'] == gateway.policy['package_mirrors']
    assert gateway.replaced[0]['grants'][0]['id'] == 'grant-7'
    assert runtime.container == 'running'
    actions = [event['action'] for batch in api.batches for event in batch['events']]
    assert 'gateway.policy_updated' in actions
    assert store.get_meta('gateway_audit_last_seq') == '1'

    # No policy change and no new gateway audit: no repeated replacement or events.
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert len(gateway.replaced) == 1
    assert store.get_meta('gateway_audit_last_seq') == '1'

    # Revoking the server grant removes it from the gateway policy and forwards events.
    api.bootstrap['network_grants'] = []
    gateway._event('grant_revoked', {'grant_id': 'grant-7'})
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert len(gateway.replaced) == 2
    assert gateway.policy['grants'] == []
    all_actions = [event['action'] for batch in api.batches for event in batch['events']]
    assert 'gateway.grant_revoked' in all_actions


def test_gateway_failure_fails_closed_but_shutdown_actions_still_apply(tmp_path):
    gateway = FakeGateway()
    supervisor, api, runtime, _paths, store = make_supervisor(tmp_path, gateway=gateway)
    assert supervisor.tick()['state'] == 'running'
    gateway.fail = True
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'gateway is unavailable' in result['detail']
    assert runtime.container == 'stopped'
    assert api.reports[-1]['state'] == 'error'
    failed_events = [event for batch in api.batches for event in batch['events']
                     if event['event_type'] == 'gateway_sync' and event['outcome'] == 'failed']
    assert len(failed_events) == 1

    # A repeated failure does not spam audit events, and the workspace stays down.
    assert supervisor.tick()['state'] == 'error'
    failed_events = [event for batch in api.batches for event in batch['events']
                     if event['event_type'] == 'gateway_sync' and event['outcome'] == 'failed']
    assert len(failed_events) == 1
    assert runtime.container == 'stopped'

    # A parent stop is still applied while the gateway is down.
    api.bootstrap.update(desired_state='stopped', desired_revision=2, pending_action='stop')
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert api.reports[-1]['desired_revision'] == 2

    # Recovery re-syncs the gateway and relaunches on the next running desired state.
    gateway.fail = False
    api.bootstrap.update(desired_state='running', desired_revision=3, pending_action='launch')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert runtime.container == 'running'
    recovered = [event for batch in api.batches for event in batch['events']
                 if event['event_type'] == 'gateway_sync' and event['outcome'] == 'applied']
    assert len(recovered) == 1
    assert store.get_meta('gateway_sync_state') == ''


def test_gateway_admin_client_requires_token_and_handles_errors():
    class Response:
        status = 200
        def __init__(self, payload):
            self.payload = payload
        def read(self):
            import json
            return json.dumps(self.payload).encode()
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    class Opener:
        def __init__(self, result):
            self.result = result
            self.requests = []
        def open(self, request, timeout):
            self.requests.append(request)
            if isinstance(self.result, Exception):
                raise self.result
            return self.result

    opener = Opener(Response({'web_enabled': True, 'package_mirrors': [], 'grants': []}))
    client = GatewayAdminClient('http://127.0.0.1:18555', 'admin-secret', opener=opener)
    assert client.get_policy()['web_enabled'] is True
    request = opener.requests[0]
    assert request.get_header('Authorization') == 'Bearer admin-secret'
    assert request.full_url == 'http://127.0.0.1:18555/policy'

    import io
    import json
    import urllib.error
    body = io.BytesIO(json.dumps({'error': 'unauthorized', 'message': 'admin token required'}).encode())
    bad = Opener(urllib.error.HTTPError('http://127.0.0.1:18555/policy', 401, 'Unauthorized', {}, body))
    client = GatewayAdminClient('http://127.0.0.1:18555', 'wrong', opener=bad)
    with pytest.raises(GatewayError) as captured:
        client.get_policy()
    assert captured.value.status == 401
    assert captured.value.code == 'unauthorized'
    assert captured.value.transient is False
