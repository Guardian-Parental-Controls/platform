import hashlib
import json
import os

import pytest

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import BoundaryError, ConfigError, RuntimeFailure
from guardian_supervisor.security import key_id_for, load_or_create_signing_key, public_key_b64
from guardian_supervisor.vm_images import (
    VM_CATALOGUE_FORMAT,
    VMImageCatalogue,
    create_signed_vm_manifest,
)

WS_ID = 'ws_abcdefghijklmnop'
VALID_TOKEN = 'gws_sup_' + 'x' * 32


def make_base_image(tmp_path, name='base.qcow2'):
    path = tmp_path / name
    path.write_bytes(b'QFI\xfb' + b'0' * 128)
    return path


def make_config(tmp_path, **overrides):
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'images_file': tmp_path / 'images.json',
    }
    values.update(overrides)
    return SupervisorConfig(**values)


def make_signed_vm_catalogue(tmp_path, *, profile='security-lab', version='mvp-1'):
    image = make_base_image(tmp_path)
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    key = load_or_create_signing_key(tmp_path / 'vm-catalogue-signing.pem')
    key_id = key_id_for(key)
    trusted_path = tmp_path / 'vm_trusted_keys.json'
    trusted_path.write_text(json.dumps({key_id: public_key_b64(key)}))
    entries = {
        f'{profile}@{version}': {
            'base_image_path': str(image),
            'sha256': digest,
        },
    }
    manifest = create_signed_vm_manifest(entries, key_id, key)
    path = tmp_path / 'vm_images.json'
    path.write_text(json.dumps(manifest))
    return path, trusted_path, manifest, key, key_id, entries


def test_vm_catalogue_round_trip_and_vm_catalogue_tool(tmp_path):
    from guardian_supervisor.vm_catalogue import main as vm_catalogue_main

    image = make_base_image(tmp_path)
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    key_file = tmp_path / 'vm_catalogue.pem'
    trusted = tmp_path / 'vm_trusted.json'
    entries = tmp_path / 'entries.json'
    manifest = tmp_path / 'vm_images.json'
    entries.write_text(json.dumps({
        'security-lab@mvp-1': {'base_image_path': str(image), 'sha256': digest},
    }))
    assert vm_catalogue_main([
        'keygen', '--key-file', str(key_file), '--trusted-keys', str(trusted),
    ]) == 0
    key_id = list(json.loads(trusted.read_text()))[0]
    assert vm_catalogue_main([
        'sign', '--key-file', str(key_file), '--key-id', key_id,
        '--entries', str(entries), '--out', str(manifest),
    ]) == 0
    catalogue = VMImageCatalogue.load(manifest, trusted)
    assert catalogue.resolve({
        'key': 'security-lab', 'profile_version': 'mvp-1',
        'runtime': 'kvm-vm', 'requires_vm': True,
    }) == {'base_image_path': str(image), 'sha256': digest}


def test_vm_catalogue_rejects_unsigned_tampered_untrusted_and_bad_entries(tmp_path):
    path, trusted, manifest, _key, _key_id, entries = make_signed_vm_catalogue(tmp_path)
    assert VMImageCatalogue.load(path, trusted).entries == entries

    # Missing catalogue file fails closed.
    with pytest.raises(ConfigError):
        VMImageCatalogue.load(tmp_path / 'missing-vm-images.json', trusted)
    # Missing trusted keys fails closed.
    with pytest.raises(ConfigError):
        VMImageCatalogue.load(path, None)
    # Tampering after signing breaks the signature.
    tampered = dict(manifest)
    tampered['catalogue'] = {
        'security-lab@mvp-1': {
            **entries['security-lab@mvp-1'],
            'sha256': '0' * 64,
        },
    }
    path.write_text(json.dumps(tampered))
    with pytest.raises(ConfigError):
        VMImageCatalogue.load(path, trusted)
    # Unsigned / wrong format manifests are rejected.
    path.write_text(json.dumps({'security-lab@mvp-1': entries['security-lab@mvp-1']}))
    with pytest.raises(ConfigError):
        VMImageCatalogue.load(path, trusted)
    path.write_text(json.dumps({**manifest, 'format': 'wrong-format'}))
    with pytest.raises(ConfigError):
        VMImageCatalogue.load(path, trusted)
    # Manifest signed by an untrusted key is rejected.
    other = load_or_create_signing_key(tmp_path / 'other.pem')
    path.write_text(json.dumps(create_signed_vm_manifest(entries, key_id_for(other), other)))
    with pytest.raises(ConfigError):
        VMImageCatalogue.load(path, trusted)
    # Re-running the signed manifest works again.
    path.write_text(json.dumps(manifest))

    # Container profile entries are refused.
    with pytest.raises(ConfigError):
        create_signed_vm_manifest(
            {'starter@mvp-1': entries['security-lab@mvp-1']},
            _key_id, _key,
        )
    # Relative path, missing file, symlink, directory and uppercase sha are refused.
    image = make_base_image(tmp_path, 'second.qcow2')
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    for bad_value in (
        {'base_image_path': 'relative.qcow2', 'sha256': digest},
        {'base_image_path': str(tmp_path / 'missing.qcow2'), 'sha256': digest},
        {'base_image_path': str(image), 'sha256': digest.upper()},
        {'base_image_path': str(image), 'sha256': 'abc'},
        {'base_image_path': str(image), 'sha256': digest, 'extra': 'no'},
    ):
        with pytest.raises(ConfigError):
            create_signed_vm_manifest(
                {'security-lab@mvp-1': bad_value}, _key_id, _key,
            )
    link = tmp_path / 'link.qcow2'
    os.symlink(image, link)
    with pytest.raises(ConfigError):
        create_signed_vm_manifest(
            {'security-lab@mvp-1': {'base_image_path': str(link), 'sha256': digest}},
            _key_id, _key,
        )
    directory = tmp_path / 'dir.qcow2'
    directory.mkdir()
    with pytest.raises(ConfigError):
        create_signed_vm_manifest(
            {'security-lab@mvp-1': {'base_image_path': str(directory), 'sha256': digest}},
            _key_id, _key,
        )


def test_vm_catalogue_resolve_rejects_container_and_missing_profiles(tmp_path):
    path, trusted, _manifest, _key, _key_id, _entries = make_signed_vm_catalogue(tmp_path)
    catalogue = VMImageCatalogue.load(path, trusted)
    with pytest.raises(BoundaryError):
        catalogue.resolve({'key': 'starter', 'profile_version': 'mvp-1', 'requires_vm': True})
    with pytest.raises(BoundaryError):
        catalogue.resolve({
            'key': 'security-lab', 'profile_version': 'mvp-1',
            'runtime': 'rootless-podman', 'requires_vm': True,
        })
    with pytest.raises(BoundaryError):
        catalogue.resolve({
            'key': 'security-lab', 'profile_version': 'mvp-1',
            'runtime': 'kvm-vm', 'requires_vm': False,
        })
    with pytest.raises(RuntimeFailure):
        catalogue.resolve({'key': 'security-lab', 'profile_version': 'missing', 'requires_vm': True})
    empty = VMImageCatalogue.load(None)
    assert empty.entries == {}


def test_config_vm_fields_and_validation(tmp_path):
    image = make_base_image(tmp_path)
    trusted = tmp_path / 'vm_trusted.json'
    trusted.write_text('{}')
    vm_images = tmp_path / 'vm_images.json'
    vm_images.write_text('{}')
    config = make_config(
        tmp_path,
        vm_images_file=vm_images,
        vm_image_trusted_keys_file=trusted,
        qemu_path='/usr/bin/qemu-system-x86_64',
        qemu_img_path='/usr/bin/qemu-img',
        vm_display_port=5901,
    )
    assert config.vm_images_file == vm_images
    assert config.vm_display_port == 5901
    assert config.qemu_path == '/usr/bin/qemu-system-x86_64'

    # VM catalogue requires a trusted keys file.
    with pytest.raises(ConfigError):
        make_config(tmp_path, vm_images_file=vm_images)
    # Relative executables and invalid display ports are rejected.
    with pytest.raises(ConfigError):
        make_config(tmp_path, qemu_path='qemu-system-x86_64')
    with pytest.raises(ConfigError):
        make_config(tmp_path, qemu_img_path='relative/qemu-img')
    for bad_port in (0, 65536, True, 'abc'):
        with pytest.raises(ConfigError):
            make_config(tmp_path, vm_display_port=bad_port)

    # Environment variables populate the new fields.
    env = {
        'GUARDIAN_SUPERVISOR_VM_IMAGES_FILE': str(vm_images),
        'GUARDIAN_SUPERVISOR_VM_IMAGE_TRUSTED_KEYS': str(trusted),
        'GUARDIAN_SUPERVISOR_QEMU': '/opt/qemu-system',
        'GUARDIAN_SUPERVISOR_QEMU_IMG': '/opt/qemu-img',
        'GUARDIAN_SUPERVISOR_VM_DISPLAY_PORT': '5910',
        'GUARDIAN_SUPERVISOR_NET_ENFORCE_ENABLED': 'true',
        'GUARDIAN_SUPERVISOR_NET_GATEWAY_PORTS': '80,443,8080',
        'GUARDIAN_SUPERVISOR_NET_GATEWAY_HOST': '10.0.2.2',
        'GUARDIAN_SUPERVISOR_NET_DNS_SERVERS': '1.1.1.1, 9.9.9.9',
    }
    config = SupervisorConfig.from_values(
        server_url='http://127.0.0.1:5000',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=str(tmp_path / 'state'),
        workspaces_root=str(tmp_path / 'workspaces'),
        images_file=str(tmp_path / 'images.json'),
        env=env,
    )
    assert config.vm_images_file == vm_images
    assert config.vm_image_trusted_keys_file == trusted
    assert config.qemu_path == '/opt/qemu-system'
    assert config.qemu_img_path == '/opt/qemu-img'
    assert config.vm_display_port == 5910
    assert config.net_enforce_enabled is True
    assert config.net_gateway_ports == (80, 443, 8080)
    assert config.net_gateway_host == '10.0.2.2'
    assert config.net_dns_servers == ('1.1.1.1', '9.9.9.9')
    assert config.net_enforce_state_dir == config.state_dir / 'net_enforce'


def test_config_net_enforce_validation(tmp_path):
    # Disabled by default.
    config = make_config(tmp_path)
    assert config.net_enforce_enabled is False
    assert config.net_gateway_ports == ()
    assert config.net_dns_servers == ()
    # Enabled requires explicit ports and valid IPv4 values.
    with pytest.raises(ConfigError):
        make_config(tmp_path, net_enforce_enabled=True)
    with pytest.raises(ConfigError):
        make_config(tmp_path, net_enforce_enabled=True, net_gateway_ports=(0,))
    with pytest.raises(ConfigError):
        make_config(tmp_path, net_enforce_enabled=True, net_gateway_ports=(80,), net_gateway_host='gateway.local')
    with pytest.raises(ConfigError):
        make_config(
            tmp_path, net_enforce_enabled=True, net_gateway_ports=(80,),
            net_dns_servers=('not-an-ip',),
        )
    with pytest.raises(ConfigError):
        make_config(tmp_path, net_enforce_enabled='yes')
    good = make_config(
        tmp_path,
        net_enforce_enabled=True,
        net_gateway_ports=(443, 80, 443),
        net_dns_servers=('1.1.1.1', '1.1.1.1'),
    )
    assert good.net_gateway_ports == (443, 80)
    assert good.net_dns_servers == ('1.1.1.1',)
