from __future__ import annotations

import json
import os

from conftest import (
    BASE_IMAGE,
    make_desktop_recipe_fixture,
    make_recipe,
    write_fake_pipeline_podman,
    write_oci_archive,
)
from guardian_images.bundle import verify_bundle
from guardian_images.catalogue import load_signed_catalogue
from guardian_images.cli import main
from guardian_images.recipe import parse_recipe
from guardian_images.sbom import generate_sbom_bytes
from guardian_images.signed import generate_keypair, load_trusted_keys


def keygen(tmp_path, key_id='cli-key'):
    key_file = tmp_path / 'keys' / 'key.pem'
    trusted = tmp_path / 'keys' / 'trusted.json'
    assert main(['keygen', '--key-file', str(key_file), '--trusted-keys', str(trusted), '--key-id', key_id]) == 0
    return key_file, trusted


def test_cli_package_verify_bundle_and_load_bundle_with_fake_podman(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    key_file, trusted = keygen(tmp_path, 'cli-key')
    capsys.readouterr()

    recipe_dict = make_recipe()
    recipe = parse_recipe(recipe_dict)
    recipe_path = tmp_path / 'recipe.json'
    recipe_path.write_text(json.dumps(recipe_dict), encoding='utf-8')
    _sbom, _bytes, sbom_digest = generate_sbom_bytes(recipe)
    archive_template = tmp_path / 'template.tar'
    config_digest = write_oci_archive(archive_template)
    artifact_dir = tmp_path / 'artifacts'
    artifact_dir.mkdir()
    image_ref = 'localhost/guardian-workspace-starter:mvp-1'
    (artifact_dir / 'build-result.json').write_text(json.dumps({
        'profile': 'starter',
        'version': 'mvp-1',
        'image_id': config_digest,
        'image_ref': image_ref,
        'sbom_digest': sbom_digest,
    }), encoding='utf-8')
    fake = write_fake_pipeline_podman(
        tmp_path / 'fake-podman',
        base_image=BASE_IMAGE,
        image_id=config_digest,
        archive_template=archive_template,
        image_ref=image_ref,
        log_path=tmp_path / 'podman.log',
    )
    bundle_dir = tmp_path / 'bundle'
    assert main([
        'package',
        '--recipe', str(recipe_path),
        '--artifact-dir', str(artifact_dir),
        '--output-dir', str(bundle_dir),
        '--podman', str(fake),
        '--key-file', str(key_file),
        '--key-id', 'cli-key',
        '--trusted-keys', str(trusted),
        '--created-at', '2026-01-01T00:00:00Z',
    ]) == 0
    packaged = json.loads(capsys.readouterr().out)
    assert packaged['ok'] is True and packaged['verified'] is True
    assert packaged['manifest']['image_id'] == config_digest
    assert verify_bundle(bundle_dir, load_trusted_keys(trusted))['valid'] is True

    assert main([
        'verify-bundle',
        '--bundle-dir', str(bundle_dir),
        '--trusted-keys', str(trusted),
    ]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified['ok'] is True and verified['valid'] is True
    assert verified['manifest']['profile'] == 'starter'

    assert main([
        'load-bundle',
        '--bundle-dir', str(bundle_dir),
        '--trusted-keys', str(trusted),
        '--podman', str(fake),
    ]) == 0
    loaded = json.loads(capsys.readouterr().out)
    assert loaded['loaded'] is True
    assert loaded['image_id'] == config_digest
    assert loaded['image_ref'] == image_ref

    # Tampered manifest fails cleanly with exit 2 and JSON stderr.
    manifest_path = bundle_dir / 'manifest.json'
    raw = json.loads(manifest_path.read_text())
    raw['version'] = 'mvp-2'
    manifest_path.write_text(json.dumps(raw))
    manifest_path.chmod(0o600)
    assert main(['verify-bundle', '--bundle-dir', str(bundle_dir), '--trusted-keys', str(trusted)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    error = json.loads(captured.err)
    assert error['ok'] is False
    assert error['error']['code'] == 'SignatureError'

    # Missing build-result artifact is a config error.
    bad_artifacts = tmp_path / 'bad-artifacts'
    bad_artifacts.mkdir()
    assert main([
        'package',
        '--recipe', str(recipe_path),
        '--artifact-dir', str(bad_artifacts),
        '--output-dir', str(tmp_path / 'never'),
        '--podman', str(fake),
        '--key-file', str(key_file),
        '--key-id', 'cli-key',
        '--trusted-keys', str(trusted),
    ]) == 2
    assert json.loads(capsys.readouterr().err)['error']['code'] == 'ConfigError'


def test_cli_load_bundle_root_guard_and_usage_errors(tmp_path, capsys, monkeypatch):
    key_file, trusted = keygen(tmp_path, 'cli-key')
    capsys.readouterr()
    recipe_dict = make_recipe(version='root-test-1')
    recipe = parse_recipe(recipe_dict)
    recipe_path = tmp_path / 'recipe.json'
    recipe_path.write_text(json.dumps(recipe_dict))
    _sbom, _bytes, sbom_digest = generate_sbom_bytes(recipe)
    template = tmp_path / 'template.tar'
    config_digest = write_oci_archive(template)
    artifact_dir = tmp_path / 'artifacts'
    artifact_dir.mkdir()
    image_ref = 'localhost/guardian-workspace-starter:root-test-1'
    (artifact_dir / 'build-result.json').write_text(json.dumps({
        'profile': 'starter',
        'version': 'root-test-1',
        'image_id': config_digest,
        'image_ref': image_ref,
        'sbom_digest': sbom_digest,
    }))
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    fake = write_fake_pipeline_podman(
        tmp_path / 'fake-podman',
        base_image=BASE_IMAGE,
        image_id=config_digest,
        archive_template=template,
        image_ref=image_ref,
    )
    bundle_dir = tmp_path / 'bundle'
    assert main([
        'package',
        '--recipe', str(recipe_path),
        '--artifact-dir', str(artifact_dir),
        '--output-dir', str(bundle_dir),
        '--podman', str(fake),
        '--key-file', str(key_file),
        '--key-id', 'cli-key',
        '--trusted-keys', str(trusted),
    ]) == 0
    capsys.readouterr()

    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    assert main([
        'load-bundle',
        '--bundle-dir', str(bundle_dir),
        '--trusted-keys', str(trusted),
        '--podman', str(fake),
    ]) == 3
    captured = capsys.readouterr()
    assert captured.out == ''
    assert json.loads(captured.err)['error']['code'] == 'BuildError'
    assert 'root' in json.loads(captured.err)['error']['message']

    assert main(['verify-bundle', '--bundle-dir', str(bundle_dir)]) == 2
    assert json.loads(capsys.readouterr().err)['error']['code'] == 'ConfigError'


def test_cli_build_desktop_dry_run_vm_refusal_and_success_with_signing(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    fixture = make_desktop_recipe_fixture(tmp_path)
    recipe_path = tmp_path / 'desktop-recipe.json'
    recipe_path.write_text(json.dumps(fixture['recipe']), encoding='utf-8')

    # VM curated recipe is refused before staging or Podman.
    assert main(['build-desktop', '--curated', 'security-lab-desktop', '--dry-run']) == 3
    captured = capsys.readouterr()
    assert captured.out == ''
    assert json.loads(captured.err)['error']['code'] == 'BuildError'

    # Desktop recipe without a store is refused with clear staging error.
    assert main(['build-desktop', '--recipe', str(recipe_path), '--dry-run']) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert json.loads(captured.err)['error']['code'] == 'StagingError'

    # Deterministic dry-run plan, no podman invocation or writes.
    output_dir = tmp_path / 'out'
    dry_args = [
        'build-desktop',
        '--recipe', str(recipe_path),
        '--artifact-store', str(fixture['store_manifest']),
        '--output-dir', str(output_dir),
        '--dry-run',
        '--podman', str(tmp_path / 'presumably-missing-podman'),
    ]
    assert main(dry_args) == 0
    plan_first = json.loads(capsys.readouterr().out)
    assert plan_first['dry_run'] is True and plan_first['ok'] is True
    assert plan_first['profile'] == 'starter'
    assert len(plan_first['packages']) == 2
    assert not output_dir.exists()
    assert main(dry_args) == 0
    plan_second = json.loads(capsys.readouterr().out)
    assert plan_first == plan_second

    # Missing signing options when bundle/catalogue requested.
    assert main([
        'build-desktop',
        '--recipe', str(recipe_path),
        '--artifact-store', str(fixture['store_manifest']),
        '--bundle-dir', str(tmp_path / 'bundle-missing-keys'),
    ]) == 2
    assert json.loads(capsys.readouterr().err)['error']['code'] == 'ConfigError'

    # Full success with fake Podman, signed bundle and signed catalogue.
    key_file, trusted = keygen(tmp_path, 'desktop-key')
    capsys.readouterr()
    archive_template = tmp_path / 'desktop-template.tar'
    config_digest = write_oci_archive(archive_template)
    image_ref = 'localhost/guardian-workspace-starter:desktop-test-1'
    fake = write_fake_pipeline_podman(
        tmp_path / 'desktop-fake-podman',
        base_image=BASE_IMAGE,
        image_id=config_digest,
        archive_template=archive_template,
        image_ref=image_ref,
        log_path=tmp_path / 'desktop-podman.log',
    )
    bundle_dir = tmp_path / 'desktop-bundle'
    catalogue = tmp_path / 'catalogue' / 'images.json'
    assert main([
        'build-desktop',
        '--recipe', str(recipe_path),
        '--artifact-store', str(fixture['store_manifest']),
        '--output-dir', str(output_dir),
        '--bundle-dir', str(bundle_dir),
        '--catalogue', str(catalogue),
        '--key-file', str(key_file),
        '--key-id', 'desktop-key',
        '--trusted-keys', str(trusted),
        '--podman', str(fake),
        '--created-at', '2026-01-01T00:00:00Z',
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload['ok'] is True and payload['dry_run'] is False
    assert payload['result']['image_id'] == config_digest
    assert payload['bundle']['verified'] is True
    assert payload['catalogue']['entries'] == {'starter@desktop-test-1': config_digest}
    assert (output_dir / 'context' / 'Containerfile').is_file()
    assert (bundle_dir / 'manifest.json').is_file()
    assert catalogue.stat().st_mode & 0o777 == 0o600
    assert verify_bundle(bundle_dir, load_trusted_keys(trusted))['valid'] is True
    _manifest, entries = load_signed_catalogue(catalogue, trusted)
    assert entries == {'starter@desktop-test-1': config_digest}

    calls = [json.loads(line) for line in (tmp_path / 'desktop-podman.log').read_text().splitlines()]
    assert calls[0] == ['image', 'inspect', '--format', '{{.Id}}', BASE_IMAGE]
    assert calls[1][:2] == ['build', '--pull=never']
    for flag in ('--pull=never', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges'):
        assert flag in calls[1]
    assert calls[2][:4] == ['save', '--format', 'oci-archive', '--output']
    assert '--no-download' in (output_dir / 'context' / 'Containerfile').read_text()
    assert all('push' not in call for call in calls)
