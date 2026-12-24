import os
from pathlib import Path

import pytest

from guardian_vm_runtime import VMRuntime, VMSpec, verify_base_image

from conftest import (
    KVM_DEVICE,
    QEMU_IMG,
    QEMU_SYSTEM,
    WS_ID,
    create_qcow2,
    make_workspace_dirs,
    mode_of,
    sha256_file,
)

REAL_HOST_READY = (
    os.name == 'posix'
    and Path('/dev/kvm').exists()
    and os.access('/dev/kvm', os.R_OK | os.W_OK)
    and bool(QEMU_SYSTEM)
    and bool(QEMU_IMG)
    and (os.geteuid() != 0)
)

pytestmark = pytest.mark.skipif(
    not REAL_HOST_READY,
    reason='real QEMU/KVM test requires non-root user, /dev/kvm r/w access, qemu-system-x86_64 and qemu-img',
)

SELFTEST_WS_ID = 'ws_realtestqemu00001'


def test_real_qemu_kvm_blank_disk_lifecycle(tmp_path):
    project, env = make_workspace_dirs(tmp_path)
    (project / 'guest.txt').write_text('keep me')
    base = create_qcow2(tmp_path / 'base.qcow2', qemu_img=QEMU_IMG, size='64M')
    spec = VMSpec(
        public_id=SELFTEST_WS_ID,
        image_path=base,
        project_dir=project,
        env_dir=env,
        cpu_cores=1,
        memory_mb=512,
        base_sha256=sha256_file(base),
    )
    info = verify_base_image(spec, qemu_img_path=QEMU_IMG, command_timeout=30)
    assert info['format'] == 'qcow2'

    runtime = VMRuntime(
        qemu_path=QEMU_SYSTEM,
        qemu_img_path=QEMU_IMG,
        state_dir=tmp_path / 'state',
        kvm_device=str(KVM_DEVICE),
        command_timeout=15,
        require_kvm=True,
    )
    vm_dir = tmp_path / 'state' / 'vms' / SELFTEST_WS_ID
    try:
        assert runtime.status(SELFTEST_WS_ID) is None
        assert runtime.launch(spec) == SELFTEST_WS_ID
        assert vm_dir.is_dir()
        assert mode_of(vm_dir) == 0o700
        assert (vm_dir / 'overlay.qcow2').is_file()
        assert (vm_dir / 'qmp.sock').exists()
        assert (vm_dir / 'qemu.pid').is_file()
        assert (vm_dir / 'qemu.log').is_file()

        status = runtime.status(SELFTEST_WS_ID)
        assert status in {'running', 'paused'}
        if status == 'paused':
            runtime.unpause(SELFTEST_WS_ID)
        assert runtime.status(SELFTEST_WS_ID) == 'running'

        assert runtime.pause(SELFTEST_WS_ID) == 'paused'
        assert runtime.status(SELFTEST_WS_ID) == 'paused'
        assert runtime.unpause(SELFTEST_WS_ID) == 'running'
        assert runtime.status(SELFTEST_WS_ID) == 'running'

        runtime.stop(SELFTEST_WS_ID)
        assert runtime.status(SELFTEST_WS_ID) == 'stopped'
        assert not (vm_dir / 'qemu.pid').exists()
        assert not (vm_dir / 'qmp.sock').exists()
        assert (vm_dir / 'overlay.qcow2').is_file()

        assert runtime.remove(SELFTEST_WS_ID) is True
        assert runtime.status(SELFTEST_WS_ID) is None
        assert not vm_dir.exists()
        assert (project / 'guest.txt').read_text() == 'keep me'
        assert env.is_dir()
    finally:
        try:
            runtime.remove(SELFTEST_WS_ID, missing_ok=True)
        except Exception:
            pass
