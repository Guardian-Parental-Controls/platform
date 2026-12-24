import os
import stat
import subprocess
from pathlib import Path

import pytest

from guardian_vm_runtime import (
    BoundaryError,
    RuntimeFailure,
    VMRuntime,
    VMSpec,
    build_vm_argv,
    verify_base_image,
)

from conftest import KVM_DEVICE, QEMU_IMG, WS_ID, make_spec, make_workspace_dirs, mode_of, sha256_file


def _valid_spec(tmp_path):
    return make_spec(tmp_path)


def test_vm_spec_valid_and_normalizes_paths(tmp_path):
    project, env = make_workspace_dirs(tmp_path)
    base = tmp_path / 'base.qcow2'
    base.write_bytes(b'QFI\xfb' + b'\0' * 128)
    spec = VMSpec(
        public_id=WS_ID,
        image_path=str(base),
        project_dir=str(project),
        env_dir=str(env),
        cpu_cores=4,
        memory_mb=8192,
        base_sha256='a' * 64,
        display_port=5901,
    )
    assert spec.image_path == base
    assert spec.project_dir == project
    assert spec.env_dir == env
    assert spec.base_sha256 == 'a' * 64
    assert spec.display_port == 5901
    assert spec.seed_iso is None


@pytest.mark.parametrize('bad_id', [
    None, '', 'ws_short', 'x_abcdefghijklmnop', 'ws_../escape',
    'ws_' + 'a' * 33, 'ws_abc defghijklmno',
])
def test_vm_spec_rejects_bad_ids(tmp_path, bad_id):
    project, env = make_workspace_dirs(tmp_path)
    base = tmp_path / 'base.qcow2'
    base.write_bytes(b'x')
    with pytest.raises(BoundaryError):
        VMSpec(bad_id, base, project, env, 1, 512)


@pytest.mark.parametrize('field,value', [
    ('cpu_cores', 0), ('cpu_cores', 5), ('cpu_cores', True), ('cpu_cores', 1.5),
    ('memory_mb', 511), ('memory_mb', 8193), ('memory_mb', True), ('memory_mb', '1024'),
    ('display_port', 0), ('display_port', 65536), ('display_port', True), ('display_port', '1'),
    ('base_sha256', 'a' * 63), ('base_sha256', 'g' * 64), ('base_sha256', 123),
])
def test_vm_spec_rejects_invalid_limits_and_checksums(tmp_path, field, value):
    project, env = make_workspace_dirs(tmp_path)
    base = tmp_path / 'base.qcow2'
    base.write_bytes(b'QFI\xfb' + b'\0' * 16)
    kwargs = {
        'public_id': WS_ID,
        'image_path': base,
        'project_dir': project,
        'env_dir': env,
        'cpu_cores': 1,
        'memory_mb': 512,
    }
    kwargs[field] = value
    with pytest.raises(BoundaryError):
        VMSpec(**kwargs)


def test_vm_spec_rejects_symlinks_and_unowned_or_unsafe_paths(tmp_path):
    project, env = make_workspace_dirs(tmp_path)
    base = tmp_path / 'base.qcow2'
    base.write_bytes(b'QFI\xfb' + b'\0' * 16)

    real_base = tmp_path / 'real-base.qcow2'
    real_base.write_bytes(b'QFI\xfb' + b'\0' * 16)
    link_base = tmp_path / 'link-base.qcow2'
    os.symlink(real_base, link_base)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, link_base, project, env, 1, 512)

    link_project = tmp_path / 'link-project'
    os.symlink(project, link_project)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, link_project, env, 1, 512)

    link_env = tmp_path / 'link-env'
    os.symlink(env, link_env)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, project, link_env, 1, 512)

    not_a_dir = tmp_path / 'file-dir'
    not_a_dir.write_text('x')
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, not_a_dir, env, 1, 512)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, tmp_path / 'missing-dir', env, 1, 512)

    colon_dir = tmp_path / 'colon:dir'
    colon_dir.mkdir()
    comma_dir = tmp_path / 'comma,dir'
    comma_dir.mkdir()
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, colon_dir, env, 1, 512)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, project, comma_dir, 1, 512)

    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, Path('relative.qcow2'), project, env, 1, 512)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, Path('project'), env, 1, 512)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, project, env, 1, 512, seed_iso=Path('seed.iso'))
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, project, env, 1, 512, seed_iso=tmp_path)

    seed = tmp_path / 'seed.iso'
    seed.write_bytes(b'seed')
    link_seed = tmp_path / 'link-seed.iso'
    os.symlink(seed, link_seed)
    with pytest.raises(BoundaryError):
        VMSpec(WS_ID, base, project, env, 1, 512, seed_iso=link_seed)


def test_build_vm_argv_is_fixed_and_hardened(tmp_path):
    spec = _valid_spec(tmp_path)
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    argv = build_vm_argv(spec, vm_dir)
    expected = [
        '-enable-kvm',
        '-machine', 'q35',
        '-cpu', 'host',
        '-smp', '2',
        '-m', '1024',
        '-nodefaults',
        '-no-user-config',
        '-nic', 'none',
        '-drive', f'file={vm_dir / "overlay.qcow2"},if=virtio,format=qcow2',
        '-virtfs', f'local,path={spec.project_dir},mount_tag=project,security_model=none,readonly=off',
        '-virtfs', f'local,path={spec.env_dir},mount_tag=env,security_model=none,readonly=off',
        '-display', 'none',
        '-qmp', f'unix:{vm_dir / "qmp.sock"},server=on,wait=off',
        '-pidfile', str(vm_dir / 'qemu.pid'),
        '-daemonize',
    ]
    assert argv == expected
    assert argv.count('-virtfs') == 2
    assert argv.count('-drive') == 1
    assert argv.count('-display') == 1
    lowered = [value.lower() for value in argv]
    for forbidden in (
        '-netdev', '-net', '-device', '-usb', '-usbdevice', '-spice', '-vnc',
        '-serial', '-monitor', '-chardev', '-hostfwd', '-kernel', '-initrd',
        '-append', '-fsdev', 'bridge', 'tap', 'user,', 'hostfwd=', '0.0.0.0',
    ):
        assert forbidden not in lowered
    assert argv[-1] == '-daemonize'
    assert all(isinstance(value, str) for value in argv)

    with pytest.raises(BoundaryError):
        build_vm_argv(spec, Path('relative'))

    with pytest.raises(BoundaryError):
        build_vm_argv(object(), vm_dir)


def test_build_vm_argv_loopback_display_and_readonly_seed(tmp_path):
    seed = tmp_path / 'lab-seed.iso'
    seed.write_bytes(b'seed-data')
    spec = make_spec(tmp_path, display_port=5901, seed_iso=seed)
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    argv = build_vm_argv(spec, vm_dir)
    display_index = argv.index('-display')
    assert argv[display_index + 1] == 'vnc=127.0.0.1:5901'
    assert 'none' not in argv[display_index:display_index + 2]
    assert f'file={vm_dir / "seed.iso"},media=cdrom,readonly=on' in argv
    assert argv.count('-drive') == 2
    assert not any(str(seed) in value for value in argv)
    # exactly the two virtfs mounts, no extra host paths
    virtfs = [argv[i + 1] for i, value in enumerate(argv) if value == '-virtfs']
    assert len(virtfs) == 2
    assert any('mount_tag=project' in value and str(spec.project_dir) in value for value in virtfs)
    assert any('mount_tag=env' in value and str(spec.env_dir) in value for value in virtfs)
    assert all('127.0.0.1' in value for value in [argv[display_index + 1]])


def test_runtime_init_validates_environment(tmp_path, monkeypatch):
    fake_qemu = tmp_path / 'qemu-system-x86_64'
    fake_qemu.write_text('#!/bin/sh\nexit 1\n')
    fake_qemu.chmod(0o700)
    fake_img = tmp_path / 'qemu-img'
    fake_img.write_text('#!/bin/sh\nexit 1\n')
    fake_img.chmod(0o700)

    with monkeypatch.context() as ctx:
        ctx.setattr(os, 'geteuid', lambda: 0)
        with pytest.raises(BoundaryError):
            VMRuntime(fake_qemu, fake_img, tmp_path / 'state', require_kvm=False)

    with pytest.raises(BoundaryError):
        VMRuntime(fake_qemu, fake_img, None, require_kvm=False)
    with pytest.raises(RuntimeFailure):
        VMRuntime(tmp_path / 'missing-qemu', fake_img, tmp_path / 'state', require_kvm=False)
    with pytest.raises(RuntimeFailure):
        VMRuntime(fake_qemu, tmp_path / 'missing-img', tmp_path / 'state', require_kvm=False)
    with pytest.raises(RuntimeFailure):
        VMRuntime('qemu-system-x86_64', fake_img, tmp_path / 'state', require_kvm=False)
    non_exec = tmp_path / 'non-exec'
    non_exec.write_text('x')
    non_exec.chmod(0o600)
    with pytest.raises(RuntimeFailure):
        VMRuntime(non_exec, fake_img, tmp_path / 'state', require_kvm=False)

    with pytest.raises(BoundaryError):
        VMRuntime(fake_qemu, fake_img, tmp_path / 'state', require_kvm=True,
                  kvm_device=str(tmp_path / 'missing-kvm'))
    with pytest.raises(BoundaryError):
        VMRuntime(fake_qemu, fake_img, tmp_path / 'state', command_timeout=0, require_kvm=False)
    with pytest.raises(BoundaryError):
        VMRuntime(fake_qemu, fake_img, tmp_path / 'state', command_timeout=True, require_kvm=False)

    comma_state = tmp_path / 'state,dir'
    with pytest.raises(BoundaryError):
        VMRuntime(fake_qemu, fake_img, comma_state, require_kvm=False)

    state_dir = tmp_path / 'state'
    runtime = VMRuntime(fake_qemu, fake_img, state_dir, require_kvm=False)
    assert runtime.state_dir == state_dir
    assert (state_dir / 'vms').is_dir()
    assert mode_of(state_dir / 'vms') == 0o700

    # Symlinked state directories are rejected rather than followed.
    real_dir = tmp_path / 'real'
    real_dir.mkdir()
    link_state = tmp_path / 'link-state'
    os.symlink(real_dir, link_state)
    with pytest.raises(BoundaryError):
        VMRuntime(fake_qemu, fake_img, link_state, require_kvm=False)

    bad_vms = tmp_path / 'bad-state'
    bad_vms.mkdir()
    os.symlink(real_dir, bad_vms / 'vms')
    with pytest.raises(BoundaryError):
        VMRuntime(fake_qemu, fake_img, bad_vms, require_kvm=False)

    # require_kvm checks only Linux and r/w access to the configured device.
    if os.path.exists('/dev/kvm'):
        fake_kvm = tmp_path / 'fake-kvm'
        fake_kvm.write_bytes(b'')
        fake_kvm.chmod(0o600)
        VMRuntime(fake_qemu, fake_img, tmp_path / 'state2', kvm_device=fake_kvm, require_kvm=True)


@pytest.mark.skipif(not QEMU_IMG, reason='qemu-img is not installed')
def test_verify_base_image_with_qemu_img(tmp_path):
    spec = make_spec(tmp_path)
    info = verify_base_image(spec, qemu_img_path=QEMU_IMG, command_timeout=30)
    assert info['format'] == 'qcow2'
    assert info['guardian_sha256'] == sha256_file(spec.image_path)
    assert info['virtual-size'] > 0

    good_sha = sha256_file(spec.image_path)
    spec_good = make_spec(tmp_path, base_sha256=good_sha)
    verify_base_image(spec_good, qemu_img_path=QEMU_IMG)

    spec_bad = VMSpec(
        public_id=WS_ID,
        image_path=spec.image_path,
        project_dir=spec.project_dir,
        env_dir=spec.env_dir,
        cpu_cores=1,
        memory_mb=512,
        base_sha256='0' * 64,
    )
    with pytest.raises(BoundaryError, match='sha256'):
        verify_base_image(spec_bad, qemu_img_path=QEMU_IMG)

    raw = tmp_path / 'raw.img'
    raw.write_bytes(b'not a qcow2 image' * 100)
    spec_raw = VMSpec(
        public_id=WS_ID,
        image_path=raw,
        project_dir=spec.project_dir,
        env_dir=spec.env_dir,
        cpu_cores=1,
        memory_mb=512,
    )
    with pytest.raises(BoundaryError):
        verify_base_image(spec_raw, qemu_img_path=QEMU_IMG)

    fake_magic = tmp_path / 'fake.qcow2'
    fake_magic.write_bytes(b'QFI\xfb' + b'garbage' * 100)
    spec_fake = VMSpec(
        public_id=WS_ID,
        image_path=fake_magic,
        project_dir=spec.project_dir,
        env_dir=spec.env_dir,
        cpu_cores=1,
        memory_mb=512,
    )
    with pytest.raises(BoundaryError):
        verify_base_image(spec_fake, qemu_img_path=QEMU_IMG)


def test_verify_base_image_rejects_swapped_symlink_and_bad_tool(tmp_path):
    spec = make_spec(tmp_path)
    evil = tmp_path / 'evil.qcow2'
    evil.write_bytes(spec.image_path.read_bytes())
    spec.image_path.unlink()
    os.symlink(evil, spec.image_path)
    with pytest.raises(BoundaryError):
        verify_base_image(spec, qemu_img_path=QEMU_IMG)
    with pytest.raises(RuntimeFailure):
        verify_base_image(spec, qemu_img_path=str(tmp_path / 'missing-qemu-img'))
