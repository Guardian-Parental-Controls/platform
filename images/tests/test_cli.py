from __future__ import annotations

import hashlib
import json
import os

from conftest import IMAGE_ID, make_recipe, write_fake_podman
from guardian_images.cli import main
from guardian_images.signed import create_signed_manifest, load_signing_key, public_key_b64


def test_cli_keygen_sbom_verify_smoke(tmp_path, capsys):
    key_file = tmp_path / 'keys' / 'cat.pem'
    trusted = tmp_path / 'keys' / 'trusted.json'
    assert main(['keygen', '--key-file', str(key_file), '--trusted-keys', str(trusted), '--key-id', 'cli-key']) == 0
    out = json.loads(capsys.readouterr().out)
    assert out['ok'] is True and out['key_id'] == 'cli-key'
    assert key_file.stat().st_mode & 0o777 == 0o600
    assert trusted.stat().st_mode & 0o777 == 0o600

    recipe_path = tmp_path / 'recipe.json'
    recipe_path.write_text(json.dumps(make_recipe()))
    sbom_out = tmp_path / 'sbom-out.json'
    assert main(['sbom', '--recipe', str(recipe_path), '--output', str(sbom_out)]) == 0
    sbom = json.loads(capsys.readouterr().out)
    assert sbom['bomFormat'] == 'CycloneDX'
    assert sbom['metadata']['component']['name'] == 'starter@mvp-1'
    assert sbom_out.stat().st_mode & 0o777 == 0o600
    assert hashlib.sha256(sbom_out.read_bytes()).hexdigest() == hashlib.sha256(
        (json.dumps(sbom, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode()
    ).hexdigest()

    private_key = load_signing_key(key_file)
    keys = json.loads(trusted.read_text())
    assert keys['cli-key'] == public_key_b64(private_key)
    manifest_path = tmp_path / 'images.json'
    manifest_path.write_text(json.dumps(create_signed_manifest({'starter@mvp-1': IMAGE_ID}, 'cli-key', private_key)))
    manifest_path.chmod(0o600)
    assert main(['verify', '--catalogue', str(manifest_path), '--trusted-keys', str(trusted)]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified['ok'] is True and verified['valid'] is True
    assert verified['catalogue'] == {'starter@mvp-1': IMAGE_ID}

    # Tampering fails with a clean JSON error and exit code 2.
    raw = json.loads(manifest_path.read_text())
    raw['catalogue']['starter@mvp-1'] = 'sha256:' + 'f' * 64
    manifest_path.write_text(json.dumps(raw))
    manifest_path.chmod(0o600)
    assert main(['verify', '--catalogue', str(manifest_path), '--trusted-keys', str(trusted)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    error = json.loads(captured.err)
    assert error['ok'] is False and error['error']['code'] == 'SignatureError'


def test_cli_build_full_flow_with_fake_podman_and_catalogue(tmp_path, capsys):
    key_file = tmp_path / 'keys' / 'cat.pem'
    trusted = tmp_path / 'keys' / 'trusted.json'
    assert main(['keygen', '--key-file', str(key_file), '--trusted-keys', str(trusted), '--key-id', 'cli-key']) == 0
    capsys.readouterr()

    recipe_path = tmp_path / 'recipe.json'
    recipe_path.write_text(json.dumps(make_recipe()))
    podman = write_fake_podman(tmp_path / 'fake-podman')
    output_dir = tmp_path / 'out'
    catalogue = tmp_path / 'catalogue' / 'images.json'
    args = [
        'build',
        '--recipe', str(recipe_path),
        '--podman', str(podman),
        '--output-dir', str(output_dir),
        '--catalogue', str(catalogue),
        '--key-file', str(key_file),
        '--key-id', 'cli-key',
        '--trusted-keys', str(trusted),
        '--timeout', '10',
        '--max-output-bytes', '10000',
    ]
    assert main(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload['ok'] is True
    assert payload['result']['image_id'] == IMAGE_ID
    assert payload['catalogue']['path'] == str(catalogue)
    assert payload['catalogue']['entries'] == {'starter@mvp-1': IMAGE_ID}
    assert (output_dir / 'sbom.json').is_file()
    assert (output_dir / 'build-result.json').is_file()
    assert (output_dir / 'context' / 'Containerfile').is_file()
    assert catalogue.stat().st_mode & 0o777 == 0o600

    logged = json.loads((tmp_path / 'fake-podman.argv.json').read_text())
    assert logged[:2] == ['build', '--pull=never']
    assert '--network=none' in logged

    assert main(['verify', '--catalogue', str(catalogue), '--trusted-keys', str(trusted)]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified['catalogue'] == {'starter@mvp-1': IMAGE_ID}


def test_cli_build_rejects_partial_catalogue_args_and_invalid_recipe(tmp_path, capsys):
    recipe_path = tmp_path / 'recipe.json'
    recipe_path.write_text(json.dumps(make_recipe()))
    podman = write_fake_podman(tmp_path / 'fake-podman')
    assert main(['build', '--recipe', str(recipe_path), '--podman', str(podman), '--catalogue', str(tmp_path / 'images.json')]) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert json.loads(captured.err)['error']['code'] == 'ConfigError'

    bad_recipe = tmp_path / 'bad.json'
    bad_recipe.write_text(json.dumps(make_recipe(base_image='debian:latest')))
    assert main(['build', '--recipe', str(bad_recipe), '--podman', str(podman)]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.err)['error']['code'] == 'RecipeError'

    # VM-only recipe is refused by the container builder before invoking podman.
    vm_recipe = tmp_path / 'vm.json'
    vm_recipe.write_text(json.dumps(make_recipe(
        profile='security-lab', requires_vm=True, vm_only=True, runtime='kvm-vm'
    )))
    assert main(['build', '--recipe', str(vm_recipe), '--podman', str(podman)]) == 3
    captured = capsys.readouterr()
    assert json.loads(captured.err)['error']['code'] == 'BuildError'


def test_cli_build_root_guard_and_usage_errors_are_json(tmp_path, capsys, monkeypatch):
    recipe_path = tmp_path / 'recipe.json'
    recipe_path.write_text(json.dumps(make_recipe()))
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    assert main(['build', '--recipe', str(recipe_path), '--podman', 'podman']) == 3
    captured = capsys.readouterr()
    assert captured.out == ''
    error = json.loads(captured.err)
    assert error['error']['code'] == 'BuildError'
    assert 'root' in error['error']['message']

    assert main(['not-a-command']) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.err)['error']['code'] == 'ConfigError'

    assert main(['sbom']) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.err)['error']['code'] == 'ConfigError'


def test_cli_sbom_rejects_symlink_recipe_and_missing_base(tmp_path, capsys):
    real = tmp_path / 'recipe.json'
    real.write_text(json.dumps(make_recipe()))
    link = tmp_path / 'link.json'
    link.symlink_to(real)
    assert main(['sbom', '--recipe', str(link)]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.err)['error']['code'] == 'ConfigError'
