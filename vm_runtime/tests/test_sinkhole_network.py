"""Unit tests for the opt-in review-only sinkhole network argv."""

import pytest

from guardian_vm_runtime import (
    BoundaryError,
    SINKHOLE_GUEST_HOST,
    SINKHOLE_GUEST_IP,
    SINKHOLE_GUEST_PORT,
    SINKHOLE_NETCAT_PATH,
    SINKHOLE_NETDEV_ID,
    VMSpec,
    build_vm_argv,
)
from conftest import WS_ID, make_workspace_dirs, make_spec


def test_default_spec_keeps_nic_none_and_no_sinkhole_network(tmp_path):
    spec = make_spec(tmp_path)
    assert spec.sinkhole_port is None
    argv = build_vm_argv(spec, tmp_path / 'state' / 'vms' / WS_ID)
    assert argv[argv.index('-nic') + 1] == 'none'
    assert '-netdev' not in argv
    assert '-device' not in argv
    assert not any('guestfwd' in value or 'hostfwd' in value for value in argv)
    assert not any('restrict=on' in value for value in argv)


def test_sinkhole_spec_builds_restricted_single_forward_argv(tmp_path):
    project, env = make_workspace_dirs(tmp_path)
    base = tmp_path / 'base.qcow2'
    base.write_bytes(b'QFI\xfb' + b'\0' * 16)
    spec = VMSpec(
        public_id=WS_ID,
        image_path=base,
        project_dir=project,
        env_dir=env,
        cpu_cores=2,
        memory_mb=1024,
        sinkhole_port=45678,
    )
    argv = build_vm_argv(spec, tmp_path / 'state' / 'vms' / WS_ID)
    assert '-nic' not in argv
    netdev_index = argv.index('-netdev')
    netdev = argv[netdev_index + 1]
    assert netdev == (
        f'user,id={SINKHOLE_NETDEV_ID},restrict=on,'
        f'guestfwd=tcp:{SINKHOLE_GUEST_IP}:{SINKHOLE_GUEST_PORT}-cmd:'
        f'{SINKHOLE_NETCAT_PATH} 127.0.0.1 45678'
    )
    device_index = argv.index('-device')
    assert argv[device_index + 1] == f'virtio-net-pci,netdev={SINKHOLE_NETDEV_ID}'
    # Boundary: no host forwarding, no arbitrary address, no extra netdevices.
    assert argv.count('-netdev') == 1
    assert argv.count('-device') == 1
    assert 'hostfwd' not in netdev
    assert '0.0.0.0' not in netdev
    assert 'guestfwd=' in netdev
    assert 'restrict=on' in netdev
    assert netdev.count('guestfwd=') == 1
    # The fixed KVM/memory/cpu and 9p boundary remains in place.
    assert '-enable-kvm' in argv
    assert argv[argv.index('-smp') + 1] == '2'
    assert argv[argv.index('-m') + 1] == '1024'
    assert argv.count('-virtfs') == 2
    assert SINKHOLE_GUEST_HOST == 'sinkhole.guardian.invalid'
    assert SINKHOLE_GUEST_IP == '10.0.2.100'
    assert SINKHOLE_GUEST_PORT == 8080
    assert SINKHOLE_NETCAT_PATH == '/usr/bin/nc'


@pytest.mark.parametrize('bad_port', [0, -1, 65536, True, False, '8080', 80.0, None])
def test_sinkhole_port_rejects_invalid_values(tmp_path, bad_port):
    if bad_port is None:
        # None is the valid default and explicitly disables the feature.
        spec = make_spec(tmp_path, sinkhole_port=None)
        assert spec.sinkhole_port is None
        return
    project, env = make_workspace_dirs(tmp_path)
    base = tmp_path / 'base.qcow2'
    base.write_bytes(b'QFI\xfb' + b'\0' * 16)
    with pytest.raises(BoundaryError, match='Sinkhole port'):
        VMSpec(
            public_id=WS_ID,
            image_path=base,
            project_dir=project,
            env_dir=env,
            cpu_cores=1,
            memory_mb=512,
            sinkhole_port=bad_port,
        )
