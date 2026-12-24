import hashlib
import json

from guardian_supervisor import preflight as preflight_mod
from guardian_supervisor.preflight import run_preflight
from guardian_supervisor.security import key_id_for, load_or_create_signing_key, public_key_b64
from guardian_supervisor.vm_images import create_signed_vm_manifest

from test_preflight import _run, _setup


def _make_vm_catalogue(tmp_path):
    base = tmp_path / 'base.qcow2'
    base.write_bytes(b'QFI\xfb' + b'2' * 128)
    digest = hashlib.sha256(base.read_bytes()).hexdigest()
    key = load_or_create_signing_key(tmp_path / 'vm-signing.pem')
    key_id = key_id_for(key)
    trusted = tmp_path / 'vm_trusted_keys.json'
    trusted.write_text(json.dumps({key_id: public_key_b64(key)}))
    manifest = tmp_path / 'vm_images.json'
    manifest.write_text(json.dumps(create_signed_vm_manifest({
        'security-lab@mvp-1': {'base_image_path': str(base), 'sha256': digest},
    }, key_id, key)))
    return manifest, trusted


def test_preflight_reports_vm_catalogue_and_runtime(tmp_path):
    vm_images, vm_trusted = _make_vm_catalogue(tmp_path)
    config = _setup(
        tmp_path,
        vm_images_file=vm_images,
        vm_image_trusted_keys_file=vm_trusted,
    )
    report = _run(config, tmp_path)
    by_name = {check['name']: check for check in report['checks']}
    assert report['ready'] is True
    assert by_name['vm_image_catalogue']['status'] == 'pass'
    assert '1 VM base image reference' in by_name['vm_image_catalogue']['detail']
    assert by_name['vm_image_trusted_keys']['status'] == 'pass'
    assert by_name['qemu']['status'] == 'pass'
    assert by_name['qemu_img']['status'] == 'pass'
    assert by_name['kvm']['status'] == 'pass'
    assert by_name['network_enforcement']['status'] == 'warn'


def test_preflight_warns_when_vm_catalogue_not_configured(tmp_path):
    config = _setup(tmp_path)
    report = _run(config, tmp_path)
    by_name = {check['name']: check for check in report['checks']}
    assert report['ready'] is True
    assert by_name['vm_image_catalogue']['status'] == 'warn'
    assert by_name['vm_image_trusted_keys']['status'] == 'warn'


def test_preflight_fails_for_invalid_vm_catalogue(tmp_path):
    vm_images, vm_trusted = _make_vm_catalogue(tmp_path)
    raw = json.loads(vm_images.read_text())
    raw['catalogue']['security-lab@mvp-1']['sha256'] = 'f' * 64
    vm_images.write_text(json.dumps(raw))
    config = _setup(
        tmp_path,
        vm_images_file=vm_images,
        vm_image_trusted_keys_file=vm_trusted,
    )
    report = _run(config, tmp_path)
    by_name = {check['name']: check for check in report['checks']}
    assert by_name['vm_image_catalogue']['status'] == 'fail'
    assert report['ready'] is False


def test_preflight_checks_network_enforcement_tools_and_fails_when_missing(tmp_path, monkeypatch):
    config = _setup(
        tmp_path,
        net_enforce_enabled=True,
        net_gateway_ports=(80, 443, 8080),
    )
    good = _run(config, tmp_path)
    by_name = {check['name']: check for check in good['checks']}
    assert by_name['network_enforcement']['status'] == 'pass'
    assert by_name['net_enforce_nft']['status'] == 'pass'
    assert by_name['net_enforce_pasta']['status'] == 'pass'
    assert by_name['net_enforce_unshare']['status'] == 'pass'

    real_tool_path = preflight_mod._tool_path

    def missing_nft(name):
        if name == 'nft':
            return None
        return real_tool_path(name)

    monkeypatch.setattr(preflight_mod, '_tool_path', missing_nft)
    bad = _run(config, tmp_path)
    bad_by_name = {check['name']: check for check in bad['checks']}
    assert bad_by_name['net_enforce_nft']['status'] == 'fail'
    assert bad_by_name['network_enforcement']['status'] == 'fail'
    assert 'nft' in bad_by_name['network_enforcement']['detail']
    assert bad['ready'] is False
