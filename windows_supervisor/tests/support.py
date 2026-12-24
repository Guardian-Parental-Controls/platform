"""Shared fakes and fixtures for Windows supervisor unit tests."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from guardian_windows_supervisor.audit import compute_batch_hash
from guardian_windows_supervisor.config import WindowsSupervisorConfig
from guardian_windows_supervisor.errors import ApiError
from guardian_windows_supervisor.images import ImageCatalogue
from guardian_windows_supervisor.security import GENESIS_HASH, REQUIRED_BOUNDARY, canonical_json
from guardian_windows_supervisor.storage import WorkspacePaths
from guardian_windows_supervisor.supervisor import WorkspaceSupervisor

WS_ID = 'ws_abcdefghijklmnop'
VALID_TOKEN = 'gws_sup_' + 'x' * 32
IMAGE = 'sha256:' + 'c' * 64
BASE_IMAGE = 'sha256:' + 'a' * 64


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeApi:
    def __init__(self, bootstrap):
        self.bootstrap = copy.deepcopy(bootstrap)
        self.reports = []
        self.registered = []
        self.batches = []
        self.accepted = {}
        self.fail_reports = 0
        self.fail_submits = 0
        self.offline = False
        self.last_batch_hash = GENESIS_HASH

    def register_signing_key(self, key_id, public_key):
        if self.offline:
            raise ApiError('offline')
        self.registered.append((key_id, public_key))
        return {'key_id': key_id, 'public_key': public_key, 'duplicate': len(self.registered) > 1}

    def get_state(self):
        if self.offline:
            raise ApiError('offline')
        return copy.deepcopy(self.bootstrap)

    def report_state(self, **kwargs):
        if self.offline:
            raise ApiError('offline')
        if self.fail_reports:
            self.fail_reports -= 1
            raise ApiError('temporary report failure', status=503)
        self.reports.append(kwargs)
        revision = kwargs.get('desired_revision')
        if revision is not None and revision >= self.bootstrap['desired_revision']:
            self.bootstrap['pending_action'] = None
        return {'public_id': WS_ID}

    def submit_audit_batch(self, payload):
        if self.offline:
            raise ApiError('offline')
        if self.fail_submits:
            self.fail_submits -= 1
            raise ApiError('temporary audit failure', status=503)
        self.batches.append(payload)
        if payload['batch_id'] in self.accepted:
            duplicate = True
            batch_hash = self.accepted[payload['batch_id']]
        else:
            duplicate = False
            batch_hash = compute_batch_hash(
                WS_ID,
                payload['batch_id'],
                payload['key_id'],
                self.last_batch_hash,
                payload['events'],
            )
            self.accepted[payload['batch_id']] = batch_hash
            self.last_batch_hash = batch_hash
        return {
            'success': True,
            'duplicate': duplicate,
            'batch': {'batch_id': payload['batch_id'], 'hash': batch_hash},
        }

    def get_audit(self, limit=1, event_type=None):
        if self.offline:
            raise ApiError('offline')
        return {'success': True, 'events': [], 'append_only': True}


class FakeRuntime:
    def __init__(self):
        self.container = None
        self.calls = []

    def status(self, public_id):
        return self.container

    def launch(self, spec):
        self.calls.append(('launch', spec))
        self.container = 'running'
        return 'fake-id'

    def pause(self, public_id):
        self.calls.append(('pause', public_id))
        self.container = 'paused'

    def unpause(self, public_id):
        self.calls.append(('unpause', public_id))
        self.container = 'running'

    def stop(self, public_id):
        self.calls.append(('stop', public_id))
        self.container = 'stopped'

    def remove(self, public_id, missing_ok=False):
        self.calls.append(('remove', public_id))
        existed = self.container is not None
        self.container = None
        if not existed and not missing_ok:
            raise RuntimeError('missing container')
        return existed


def make_bootstrap(**overrides):
    payload = {
        'workspace': {'public_id': WS_ID},
        'desired_state': 'running',
        'desired_revision': 1,
        'pending_action': 'launch',
        'policy_version': 1,
        'policy': {
            'presentation_mode': 'automatic',
            'network': {'web_enabled': True, 'allow_project_grants': True},
            'packages': {'allow_unscanned': True},
            'review': {'external_actions': {'hardware_access': 'blocked_in_normal_workspace'}},
            'content': {'age_profile': 'eight12', 'blocked_categories': []},
            'audit': {'retention_days': 90},
            'quotas': {
                'cpu_cores': 2,
                'memory_mb': 4096,
                'disk_mb': 20480,
                'session_minutes': 120,
            },
            'updates': {'channel': 'stable'},
        },
        'profile': {
            'key': 'starter',
            'profile_version': 'mvp-1',
            'runtime': 'rootless-podman',
            'requires_vm': False,
        },
        'boundary': dict(REQUIRED_BOUNDARY),
        'supervisor': {'key_id': None, 'public_key': None, 'revision_ack': None},
        'network_grants': [],
    }
    payload.update(overrides)
    return payload


def make_config(tmp_path, *, backend='wsl2', **overrides):
    base_image = tmp_path / 'base.vhdx'
    if not base_image.exists():
        base_image.parent.mkdir(parents=True, exist_ok=True)
        base_image.write_bytes(b'fake-vhdx-base-image')
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'backend': backend,
        'wsl_distro': 'GuardianUbuntu' if backend == 'wsl2' else '',
        'vm_image_path': base_image if backend == 'hyperv' else None,
        'poll_interval': 0.2,
    }
    values.update(overrides)
    return WindowsSupervisorConfig(**values)


def make_supervisor(tmp_path, bootstrap=None, *, backend='wsl2', images=None, api=None,
                    runtime=None, clock=None, config_overrides=None):
    config = make_config(tmp_path, backend=backend, **(config_overrides or {}))
    api = api or FakeApi(bootstrap or make_bootstrap())
    runtime = runtime or FakeRuntime()
    if images is None:
        if backend == 'wsl2':
            images = ImageCatalogue({'starter@mvp-1': IMAGE})
        else:
            images = ImageCatalogue({})
    paths = WorkspacePaths(config.workspaces_root)
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        paths=paths,
        images=images,
        clock=clock or FakeClock(),
    )
    return supervisor, api, runtime, paths, supervisor.store


def keypair():
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes_raw()
    public_b64 = base64.b64encode(public_raw).decode('ascii')
    key_id = 'cp-' + hashlib.sha256(public_raw).hexdigest()[:16]
    return private, key_id, public_b64


def sign_bootstrap(bootstrap, key_id, private):
    payload = canonical_json({
        key: value for key, value in bootstrap.items() if key != 'control_signature'
    }).encode('utf-8')
    signature = base64.b64encode(private.sign(payload)).decode('ascii')
    signed = dict(bootstrap)
    signed['control_signature'] = {
        'algorithm': 'ed25519',
        'key_id': key_id,
        'public_key': base64.b64encode(private.public_key().public_bytes_raw()).decode('ascii'),
        'signature': signature,
    }
    return signed


def write_trusted(path: Path, keys: dict):
    path.write_text(json.dumps(keys), encoding='utf-8')
    path.chmod(0o600)
    return path
