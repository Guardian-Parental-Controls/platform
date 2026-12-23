#!/usr/bin/env python3
"""Manual / integration test harness for the Guardian Workspaces supervisor API.

This script acts like a local workspace supervisor for the control-plane MVP.
It does NOT launch containers or implement isolation. It exercises the real
supervisor HTTP API: polling desired state, reporting observed state, signing
and submitting an audit batch, and sending demo package and review reports.

Example:
    ./.venv/bin/python scripts/workspace_simulator.py \
        --base-url http://127.0.0.1:5000 \
        --workspace ws_xxxxxxxxxxxx \
        --token gws_sup_xxxxxxxx \
        --key-file /tmp/opencode/workspace-sim-key.pem

Create the workspace through the parent API or UI and copy the one-time token.
Only a real supervisor inside a separate isolated host/VM should hold such a
token in production.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from src.workspaces.audit import batch_signature_payload, compute_event_hash  # noqa: E402
from src.workspaces.security import GENESIS_HASH, canonical_json, isoformat_z  # noqa: E402


def raw_public_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode('ascii')


def load_or_create_key(path_arg: str | None, *, must_exist: bool = False):
    if path_arg:
        path = Path(path_arg).expanduser()
        if path.exists():
            data = path.read_bytes()
            key = serialization.load_pem_private_key(data, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise SystemExit(f'{path} is not an Ed25519 private key.')
            return key, path
        if must_exist:
            raise SystemExit(
                f'A signing key is already registered on the server and {path} does not exist. '
                'Pass the same --key-file used on the first run.'
            )
        key = Ed25519PrivateKey.generate()
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        path.write_bytes(pem)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return key, path
    if must_exist:
        raise SystemExit(
            'A signing key is already registered on the server. Pass the same --key-file used on the first run.'
        )
    return Ed25519PrivateKey.generate(), None


class SupervisorClient:
    def __init__(self, base_url: str, workspace: str, token: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip('/')
        self.workspace = workspace
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'Accept': 'application/json',
            'Authorization': f'Bearer {token}',
        })
        self.prefix = f'/api/workspaces/supervisor/{workspace}'

    def request(self, method: str, path: str, payload=None, *, allow=(200, 201)):
        url = self.base_url + self.prefix + path
        response = self.session.request(method, url, json=payload, timeout=self.timeout)
        try:
            body = response.json()
        except ValueError:
            body = {'raw': response.text[:500]}
        if response.status_code not in allow:
            detail = body.get('message') if isinstance(body, dict) else body
            code = body.get('code') if isinstance(body, dict) else None
            raise SystemExit(f'{method} {path} failed ({response.status_code}, {code}): {detail}')
        return response.status_code, body

    def get(self, path: str):
        return self.request('GET', path)[1]

    def post(self, path: str, payload=None):
        return self.request('POST', path, payload)


def build_signed_batch(private_key, key_id, workspace_public_id, events, batch_id):
    """Fill hashes and sign an already-ordered list of local supervisor events."""
    prev_event_hash = events[0]['prev_hash']
    for event in events:
        event['prev_hash'] = prev_event_hash
        event['hash'] = compute_event_hash(event)
        prev_event_hash = event['hash']
    prev_batch_hash = events[0]['_prev_batch_hash']
    for event in events:
        event.pop('_prev_batch_hash', None)
    signature = private_key.sign(batch_signature_payload(
        workspace_public_id,
        batch_id,
        key_id,
        prev_batch_hash,
        events,
    ))
    wire_events = []
    for event in events:
        item = dict(event)
        item['occurred_at'] = isoformat_z(event['occurred_at'])
        wire_events.append(item)
    return {
        'batch_id': batch_id,
        'key_id': key_id,
        'events': wire_events,
        'signature': base64.b64encode(signature).decode('ascii'),
    }


def submit_audit_batch(client, private_key, key_id, workspace_public_id, state, run_id):
    audit = client.get('/audit?limit=1000')
    last_sequence = int(audit.get('last_sequence') or 0)
    prev_batch_hash = audit.get('last_batch_hash') or GENESIS_HASH
    last_event_hash = None
    if last_sequence:
        for event in audit.get('events', []):
            if event.get('sequence') == last_sequence and event.get('origin') == 'supervisor':
                last_event_hash = event.get('hash')
                break
        if not last_event_hash:
            raise SystemExit(
                'Could not find the previous signed event hash in the audit response; '
                'use a fresh workspace or a later chunked audit fetch.'
            )
    now = datetime.now(timezone.utc)
    event_base = {
        'occurred_at': now,
        'actor': 'simulator',
        'policy_version': state.get('policy_version'),
        'target': workspace_public_id,
    }
    events = [
        {
            **event_base,
            'event_id': f'sim-{run_id}-1',
            'sequence': last_sequence + 1,
            'event_type': 'lifecycle',
            'action': 'supervisor.preflight',
            'outcome': 'passed',
            'rule_id': 'mvp-simulator',
            'data': {'note': 'Simulator-only preflight. No real container isolation is implemented by this harness.'},
            'prev_hash': last_event_hash or GENESIS_HASH,
            '_prev_batch_hash': prev_batch_hash,
        },
        {
            **event_base,
            'occurred_at': now + timedelta(seconds=1),
            'event_id': f'sim-{run_id}-2',
            'sequence': last_sequence + 2,
            'event_type': 'package',
            'action': 'package.gate_local_cache',
            'outcome': 'recorded',
            'rule_id': 'mvp-simulator',
            'data': {'cached_items': 0, 'note': 'Simulator event, not a real scan.'},
            '_prev_batch_hash': prev_batch_hash,
        },
        {
            **event_base,
            'occurred_at': now + timedelta(seconds=2),
            'event_id': f'sim-{run_id}-3',
            'sequence': last_sequence + 3,
            'event_type': 'lifecycle',
            'action': 'supervisor.state_report',
            'outcome': 'running',
            'rule_id': 'mvp-simulator',
            'data': {'desired_revision': state.get('desired_revision'), 'note': 'Simulator acknowledged the desired state.'},
            '_prev_batch_hash': prev_batch_hash,
        },
    ]
    payload = build_signed_batch(
        private_key, key_id, workspace_public_id, events, batch_id=f'sim-batch-{run_id}',
    )
    status, body = client.post('/audit-batches', payload)
    return status, body


def package_payload(request_id, **overrides):
    payload = {
        'request_id': request_id,
        'ecosystem': 'npm',
        'name': 'sim-clean-package',
        'version': '1.0.0',
        'source': 'registry.npmjs.org',
        'source_verified': True,
        'artifact_digest': 'sha256:' + 'a' * 64,
        'scan_status': 'completed',
        'cached': False,
        'signature_verified': True,
        'malicious_findings': [],
        'vulnerabilities': [],
        'is_rescan': False,
        'scan_engine': 'simulator',
    }
    payload.update(overrides)
    return payload


def run(args):
    client = SupervisorClient(args.base_url, args.workspace, args.token)

    key_info = client.get('/signing-key')['key']
    registered = bool(key_info.get('registered'))
    private_key, key_path = load_or_create_key(args.key_file, must_exist=registered)
    public_b64 = raw_public_b64(private_key)
    if registered:
        if key_info.get('public_key') != public_b64:
            raise SystemExit(
                f'{key_path} does not match the signing key already registered for {args.workspace}.'
            )
        key_id = key_info['key_id']
    else:
        key_id = args.key_id or key_info.get('key_id') or 'workspace-simulator-key-1'
        _, body = client.post('/signing-key', {'key_id': key_id, 'public_key': public_b64})
        key_id = body['key']['key_id']
        print(f'Registered supervisor signing key {key_id!r} (public {public_b64[:16]}...).')

    state = client.get('/state')['state']
    if state.get('desired_state') == 'deleted':
        raise SystemExit('This workspace is deleted; create a new workspace for the demo.')
    revision = state.get('desired_revision') or 1
    report_state = state.get('desired_state')
    if report_state in {'deleted'} or report_state not in {'running', 'paused', 'stopped'}:
        report_state = 'running'
    _, state_body = client.post('/state', {
        'state': report_state,
        'state_detail': 'Simulator ready (control-plane harness only; no container launched)',
        'desired_revision': revision,
        'supervisor_id': f'workspace-simulator-{args.label}',
        'resources': {'cpu_cores': 2, 'memory_mb': 4096, 'disk_mb': 20480, 'simulated': True},
    })
    state = state_body['state']
    print(f'Reported state {report_state!r} for revision {revision}; pending action: {state.get("pending_action")}')

    run_id = args.run_id or datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
    results = {'run_id': run_id, 'state': report_state, 'packages': [], 'reviews': [], 'audit_batch': None}

    if not args.skip_demo:
        demo_packages = [
            package_payload(f'sim-{run_id}-pkg-clean', name='sim-clean-package', version='1.0.0'),
            package_payload(
                f'sim-{run_id}-pkg-vuln', name='sim-vulnerable-package', version='1.0.0',
                artifact_digest='sha256:' + 'b' * 64,
                vulnerabilities=[{
                    'id': 'CVE-2026-DEMO', 'severity': 'high',
                    'summary': 'Simulated known vulnerability for UI testing',
                    'fixed_versions': ['1.0.1'],
                }],
            ),
            package_payload(
                f'sim-{run_id}-pkg-malicious', name='sim-malicious-package', version='6.6.6',
                artifact_digest='sha256:' + 'c' * 64,
                malicious_findings=[{'id': 'MAL-DEMO-1', 'summary': 'Simulated malicious-package match'}],
            ),
            package_payload(f'sim-{run_id}-pkg-unscanned', name='sim-unscanned-package', version='0.1.0', scan_status='not_scanned'),
        ]
        for payload in demo_packages:
            status, body = client.post('/package-reports', payload)
            decision = body['decision']
            results['packages'].append({
                'name': decision['name'], 'status': status, 'verdict': decision['verdict'],
                'reason': decision['reason_code'],
                'suggested_versions': (decision.get('remediation') or {}).get('suggested_versions'),
            })
            print(f"Package {decision['name']}: {decision['verdict']} ({decision['reason_code']})")

        reviews = [
            {
                'request_id': f'sim-{run_id}-review-export', 'action_type': 'export_file',
                'project_name': 'Simulator clean project', 'target': 'clean-project.zip',
                'description': 'Simulator clean export for testing allowed reviews.',
                'files': [{'path': 'main.py', 'content': 'def add(a, b):\n    return a + b\n'}],
            },
            {
                'request_id': f'sim-{run_id}-review-content', 'action_type': 'share',
                'project_name': 'Simulator draft story', 'target': 'story-draft.zip',
                'description': 'Simulator draft with a blocked content observation so a parent decision can be tested in the UI.',
                'files': [{'path': 'chapter-1.txt', 'content': 'A graphic gore scene follows in the story draft.\n'}],
            },
            {
                'request_id': f'sim-{run_id}-review-network', 'action_type': 'project_network_grant',
                'project_name': 'Simulator weather project',
                'target': 'api.example.com',
                'description': 'Simulator project network grant request.',
                'destinations': ['api.example.com'], 'protocols': ['https'], 'expires_in_minutes': 60,
                'files': [{'path': 'weather.py', 'content': 'print("simulated fetch request")\n'}],
            },
        ]
        content_review_id = None
        for payload in reviews:
            status, body = client.post('/reviews', payload)
            review = body['review']
            grant = body.get('grant')
            results['reviews'].append({
                'id': review['id'], 'request_id': review['request_id'], 'action': review['action_type'],
                'status': review['status'], 'outcome': review['outcome'],
                'grant_id': grant['id'] if grant else None,
            })
            print(f"Review {review['action_type']}: {review['status']} ({review['outcome']})")
            if payload['action_type'] == 'share':
                content_review_id = review['id']

        if content_review_id:
            try:
                client.post(f'/reviews/{content_review_id}/annotations', {
                    'body': 'Simulator child note: this is a fictional draft for testing. Notes cannot change the outcome.',
                })
            except SystemExit as exc:
                print(f'Warning: could not add simulator child annotation: {exc}')

    status, batch_body = submit_audit_batch(
        client, private_key, key_id, args.workspace, state, run_id,
    )
    results['audit_batch'] = {
        'batch_id': batch_body['batch']['batch_id'],
        'duplicate': batch_body.get('duplicate'),
        'start_sequence': batch_body['batch']['start_sequence'],
        'end_sequence': batch_body['batch']['end_sequence'],
        'event_count': batch_body['batch']['event_count'],
    }
    if key_path is not None:
        results['key_file'] = str(key_path)
    print(f"Submitted signed audit batch {batch_body['batch']['batch_id']} "
          f"(sequences {batch_body['batch']['start_sequence']}-{batch_body['batch']['end_sequence']}).")
    parent_url = f"{args.base_url.rstrip('/')}/workspaces/{args.workspace}"
    print(f'Parent UI: {parent_url}')
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description='Guardian Workspaces supervisor API simulator (MVP test harness).')
    parser.add_argument('--base-url', default='http://127.0.0.1:5000', help='Guardian server base URL')
    parser.add_argument('--workspace', required=True, help='Workspace public id (ws_...)')
    parser.add_argument('--token', default=os.environ.get('GUARDIAN_WORKSPACE_TOKEN'), help='One-time supervisor token (or set GUARDIAN_WORKSPACE_TOKEN)')
    parser.add_argument('--key-file', help='Path to an Ed25519 private key PEM file (created on first run)')
    parser.add_argument('--key-id', default='workspace-simulator-key-1', help='Signing key id when registering')
    parser.add_argument('--label', default='local', help='Supervisor id suffix reported to the control plane')
    parser.add_argument('--run-id', help='Optional unique run id for demo request and batch ids')
    parser.add_argument('--skip-demo', action='store_true', help='Only report state and submit a signed simulator audit batch')
    args = parser.parse_args(argv)
    if not args.token:
        parser.error('--token or GUARDIAN_WORKSPACE_TOKEN is required')
    return run(args)


if __name__ == '__main__':
    raise SystemExit(main())
