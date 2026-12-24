import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import BoundaryError, ConfigError
from guardian_supervisor.images import ImageCatalogue
from guardian_supervisor.security import key_id_for, load_or_create_signing_key, public_key_b64
from guardian_supervisor.storage import WorkspacePaths
from guardian_supervisor.supervisor import WorkspaceSupervisor
from guardian_supervisor.vm_images import VMImageCatalogue, create_signed_vm_manifest

from test_supervisor_flow import (
    IMAGE,
    VALID_TOKEN,
    WS_ID,
    FakeApi,
    FakeClock,
    FakeRuntime,
    make_bootstrap,
)


class FakeVMRuntime:
    def __init__(self):
        self.state = None
        self.calls = []
        self.specs = []

    def status(self, public_id):
        return self.state

    def pid(self, public_id):
        return 4343 if self.state in {'running', 'paused'} else None

    def launch(self, spec):
        self.calls.append(('launch', spec))
        self.specs.append(spec)
        self.state = 'running'
        return spec.public_id

    def pause(self, public_id):
        self.calls.append(('pause',))
        self.state = 'paused'

    def unpause(self, public_id):
        self.calls.append(('unpause',))
        self.state = 'running'

    def stop(self, public_id):
        self.calls.append(('stop',))
        self.state = 'stopped'

    def remove(self, public_id, missing_ok=False):
        self.calls.append(('remove',))
        existed = self.state is not None
        self.state = None
        if not existed and not missing_ok:
            raise RuntimeError('missing VM')
        return existed


def vm_bootstrap(**overrides):
    profile = {
        'key': 'security-lab',
        'profile_version': 'mvp-1',
        'runtime': 'kvm-vm',
        'requires_vm': True,
    }
    bootstrap = make_bootstrap(profile=profile)
    bootstrap.update(overrides)
    return bootstrap


def make_vm_base(tmp_path, name='base.qcow2'):
    base = tmp_path / name
    base.write_bytes(b'QFI\xfb' + b'1' * 128)
    return base, hashlib.sha256(base.read_bytes()).hexdigest()


def make_vm_supervisor(tmp_path, bootstrap=None, *, base=None, digest=None,
                       vm_runtime=None, runtime=None, config_overrides=None):
    if base is None:
        base, digest = make_vm_base(tmp_path)
    bootstrap = bootstrap or vm_bootstrap()
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
        'poll_interval': 0.2,
        'vm_display_port': 5901,
    }
    if config_overrides:
        values.update(config_overrides)
    config = SupervisorConfig(**values)
    vm_runtime = vm_runtime or FakeVMRuntime()
    runtime = runtime or FakeRuntime()
    api = FakeApi(bootstrap)
    vm_images = VMImageCatalogue({
        'security-lab@mvp-1': {
            'base_image_path': str(base),
            'sha256': digest,
        },
    })
    supervisor = WorkspaceSupervisor(
        config,
        api=api,
        runtime=runtime,
        vm_runtime=vm_runtime,
        vm_images=vm_images,
        paths=WorkspacePaths(config.workspaces_root),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
    )
    return supervisor, api, runtime, vm_runtime, config


def test_security_lab_vm_lifecycle_reset_and_delete(tmp_path):
    supervisor, api, podman, vm, config = make_vm_supervisor(tmp_path)
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert result['detail'] == 'Workspace started.'
    launch_call, spec = vm.calls[0]
    assert launch_call == 'launch'
    assert spec.public_id == WS_ID
    assert str(spec.image_path) == str(tmp_path / 'base.qcow2')
    assert spec.base_sha256 == hashlib.sha256((tmp_path / 'base.qcow2').read_bytes()).hexdigest()
    assert spec.cpu_cores == 2
    assert spec.memory_mb == 4096
    assert spec.display_port == 5901
    assert spec.project_dir.name == 'project'
    assert spec.env_dir.name == 'env'
    assert podman.calls == []
    report = api.reports[-1]
    assert report['resources']['runtime_kind'] == 'kvm-vm'
    assert report['resources']['network'] == 'none'
    events = [event for batch in api.batches for event in batch['events']]
    assert events[0]['rule_id'] == 'kvm-vm'

    layout = supervisor.paths.layout(WS_ID)
    (layout['project'] / 'main.py').write_text('print(1)')
    (layout['env'] / 'tool.txt').write_text('tool')

    api.bootstrap.update(desired_state='paused', desired_revision=2, pending_action='pause')
    assert supervisor.tick()['state'] == 'paused'
    assert vm.state == 'paused'

    api.bootstrap.update(desired_state='running', desired_revision=3, pending_action='launch')
    assert supervisor.tick()['state'] == 'running'
    assert ('unpause',) in vm.calls
    assert [call[0] for call in vm.calls].count('launch') == 1

    api.bootstrap.update(desired_state='running', desired_revision=4, pending_action='reset_tools')
    result = supervisor.tick()
    assert result['state'] == 'running'
    assert (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'tool.txt').exists()
    assert [call[0] for call in vm.calls].count('launch') == 2

    api.bootstrap.update(desired_state='stopped', desired_revision=5, pending_action='reset_clean')
    result = supervisor.tick()
    assert result['state'] == 'stopped'
    assert not (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'tool.txt').exists()
    assert layout['project'].is_dir() and layout['env'].is_dir()
    assert vm.state is None

    # Launching again creates a fresh VM with preserved directories.
    api.bootstrap.update(desired_state='running', desired_revision=6, pending_action='launch')
    assert supervisor.tick()['state'] == 'running'
    assert vm.state == 'running'

    api.bootstrap.update(desired_state='deleted', desired_revision=7, pending_action='delete')
    result = supervisor.tick()
    assert result['state'] == 'deleted'
    assert vm.state is None
    assert not supervisor.paths.workspace_exists(WS_ID)


def test_security_lab_without_vm_runtime_fails_closed(tmp_path):
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        poll_interval=0.2,
    )
    base, digest = make_vm_base(tmp_path)
    vm_images = VMImageCatalogue({
        'security-lab@mvp-1': {'base_image_path': str(base), 'sha256': digest},
    })
    podman = FakeRuntime()
    supervisor = WorkspaceSupervisor(
        config,
        api=FakeApi(vm_bootstrap()),
        runtime=podman,
        vm_images=vm_images,
        clock=FakeClock(),
    )
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'VM runtime' in result['detail']
    assert podman.calls == []


def test_security_lab_missing_vm_catalogue_entry_reports_error(tmp_path):
    base, digest = make_vm_base(tmp_path)
    supervisor, api, podman, vm, config = make_vm_supervisor(tmp_path, base=base, digest=digest)
    supervisor.vm_images = VMImageCatalogue({})
    result = supervisor.tick()
    assert result['state'] == 'error'
    assert 'pinned local VM base image' in result['detail']
    assert vm.calls == []
    assert podman.calls == []


def test_profile_runtime_mismatch_is_rejected(tmp_path):
    # A starter profile claiming a VM runtime is rejected before any action.
    bootstrap = make_bootstrap()
    bootstrap['profile']['requires_vm'] = True
    supervisor, api, _runtime, vm, _config = make_vm_supervisor(tmp_path, bootstrap=bootstrap)
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert vm.calls == []
    assert api.reports == []

    # A security-lab profile claiming container metadata is also rejected.
    bootstrap = vm_bootstrap()
    bootstrap['profile']['runtime'] = 'rootless-podman'
    supervisor, api, _runtime, vm, _config = make_vm_supervisor(tmp_path, bootstrap=bootstrap)
    with pytest.raises(BoundaryError):
        supervisor.tick()
    assert vm.calls == []


def test_vm_supervisor_auto_builds_configured_runtime_and_signed_catalogue(tmp_path):
    base, digest = make_vm_base(tmp_path)
    key = load_or_create_signing_key(tmp_path / 'vm-signing.pem')
    key_id = key_id_for(key)
    trusted = tmp_path / 'vm_trusted.json'
    trusted.write_text(
        json.dumps({key_id: public_key_b64(key)}),
    )
    manifest = create_signed_vm_manifest({
        'security-lab@mvp-1': {'base_image_path': str(base), 'sha256': digest},
    }, key_id, key)
    vm_images = tmp_path / 'vm_images.json'
    vm_images.write_text(json.dumps(manifest))
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=tmp_path / 'state',
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        vm_images_file=vm_images,
        vm_image_trusted_keys_file=trusted,
        poll_interval=0.2,
    )
    supervisor = WorkspaceSupervisor(
        config,
        api=FakeApi(vm_bootstrap()),
        runtime=FakeRuntime(),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
    )
    # The constructor loaded the signed catalogue and attempted to construct
    # the real VMRuntime (on non-KVM hosts the error is held until a VM launch).
    assert 'security-lab@mvp-1' in supervisor.vm_images.entries
    if supervisor.vm_runtime is not None:
        from guardian_vm_runtime import VMRuntime
        assert isinstance(supervisor.vm_runtime, VMRuntime)


REAL_QEMU = shutil.which('qemu-system-x86_64')
REAL_QEMU_IMG = shutil.which('qemu-img')
REAL_KVM = os.path.exists('/dev/kvm') and os.access('/dev/kvm', os.R_OK | os.W_OK)


@pytest.mark.skipif(
    not (REAL_QEMU and REAL_QEMU_IMG and REAL_KVM and os.geteuid() != 0),
    reason='real VM supervisor test requires non-root, /dev/kvm access, qemu-system-x86_64 and qemu-img',
)
def test_real_qemu_security_lab_workspace_lifecycle(tmp_path):
    base = tmp_path / 'base.qcow2'
    subprocess.run(
        [REAL_QEMU_IMG, 'create', '-f', 'qcow2', str(base), '64M'],
        check=True, capture_output=True,
    )
    digest = hashlib.sha256(base.read_bytes()).hexdigest()
    key = load_or_create_signing_key(tmp_path / 'vm-signing.pem')
    key_id = key_id_for(key)
    trusted = tmp_path / 'vm_trusted.json'
    trusted.write_text(json.dumps({key_id: public_key_b64(key)}))
    vm_images = tmp_path / 'vm_images.json'
    vm_images.write_text(json.dumps(create_signed_vm_manifest({
        'security-lab@mvp-1': {'base_image_path': str(base), 'sha256': digest},
    }, key_id, key)))
    # Unix-domain QMP socket paths must stay below Linux's 108-byte limit, so
    # use a short private state directory instead of pytest's long tmp path.
    short_state = Path(tempfile.mkdtemp(prefix='gvm-'))
    short_state.chmod(0o700)
    config = SupervisorConfig(
        server_url='http://127.0.0.1:5000',
        workspace_public_id='ws_realvmsupervisor01',
        token=VALID_TOKEN,
        state_dir=short_state,
        workspaces_root=tmp_path / 'workspaces',
        images_file=tmp_path / 'images.json',
        vm_images_file=vm_images,
        vm_image_trusted_keys_file=trusted,
        qemu_path=REAL_QEMU,
        qemu_img_path=REAL_QEMU_IMG,
        poll_interval=0.2,
    )
    bootstrap = vm_bootstrap()
    bootstrap['workspace']['public_id'] = 'ws_realvmsupervisor01'
    supervisor = WorkspaceSupervisor(
        config,
        api=FakeApi(bootstrap),
        runtime=FakeRuntime(),
        images=ImageCatalogue({'starter@mvp-1': IMAGE}),
        clock=FakeClock(),
    )
    base_ws = supervisor.paths.layout('ws_realvmsupervisor01')
    (base_ws['project'] / 'guest.txt').write_text('keep me')
    try:
        first = supervisor.tick()
        assert first['state'] == 'running', first
        assert supervisor.vm_runtime.status('ws_realvmsupervisor01') == 'running'
        bootstrap['pending_action'] = 'pause'
        bootstrap['desired_state'] = 'paused'
        bootstrap['desired_revision'] = 2
        api = supervisor.api
        api.bootstrap = bootstrap
        assert supervisor.tick()['state'] == 'paused'
        assert supervisor.vm_runtime.status('ws_realvmsupervisor01') == 'paused'
        bootstrap['pending_action'] = 'launch'
        bootstrap['desired_state'] = 'running'
        bootstrap['desired_revision'] = 3
        assert supervisor.tick()['state'] == 'running'
        assert supervisor.vm_runtime.status('ws_realvmsupervisor01') == 'running'
        bootstrap['pending_action'] = 'delete'
        bootstrap['desired_state'] = 'deleted'
        bootstrap['desired_revision'] = 4
        assert supervisor.tick()['state'] == 'deleted'
        assert not supervisor.paths.workspace_exists('ws_realvmsupervisor01')
    finally:
        try:
            supervisor.vm_runtime.remove('ws_realvmsupervisor01', missing_ok=True)
        except Exception:
            pass
        shutil.rmtree(short_state, ignore_errors=True)
