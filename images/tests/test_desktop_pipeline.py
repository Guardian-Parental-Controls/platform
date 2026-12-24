from __future__ import annotations

import json
import os
import shutil

import pytest

from conftest import (
    BASE_IMAGE,
    IMAGE_ID,
    FakePodmanRunner,
    make_desktop_recipe_fixture,
    make_recipe,
    write_oci_archive,
)
from guardian_images.builder import CommandResult, ImageBuilder
from guardian_images.bundle import verify_bundle
from guardian_images.catalogue import load_signed_catalogue, update_signed_catalogue
from guardian_images.curated import list_curated_recipes, load_curated_recipe
from guardian_images.errors import (
    BuildError,
    BundleError,
    ConfigError,
    RecipeError,
    SignatureError,
    StagingError,
)
from guardian_images.pipeline import run_build_pipeline
from guardian_images.recipe import (
    StagedPackage,
    StagedPackages,
    generate_build_context,
    parse_recipe,
    render_containerfile,
)
from guardian_images.signed import generate_keypair, load_signing_key, load_trusted_keys
from guardian_images.staging import stage_recipe_packages


class PipelineRunner:
    def __init__(
        self,
        *,
        base_image=BASE_IMAGE,
        image_id=IMAGE_ID,
        archive_template=None,
        build_exit=0,
        save_exit=0,
        root=False,
        base_missing=False,
    ):
        self.podman = 'podman'
        self.base_image = base_image
        self.image_id = image_id
        self.archive_template = archive_template
        self.build_exit = build_exit
        self.save_exit = save_exit
        self.root = root
        self.base_missing = base_missing
        self.calls = []
        self.root_checked = False

    def ensure_rootless(self):
        self.root_checked = True
        if self.root:
            raise BuildError('refusing root')

    def run(self, argv, *, timeout=None, max_output_bytes=None):
        argv = list(argv)
        self.calls.append(argv)
        if len(argv) >= 3 and argv[1:3] == ['image', 'inspect']:
            target = argv[-1]
            if self.base_missing and target == BASE_IMAGE:
                return CommandResult(tuple(argv), 1, '', 'no such image')
            if target == self.base_image:
                return CommandResult(tuple(argv), 0, self.base_image + '\n', '')
            return CommandResult(tuple(argv), 0, self.image_id + '\n', '')
        if len(argv) > 1 and argv[1] == 'build':
            if self.build_exit:
                return CommandResult(tuple(argv), self.build_exit, '', 'simulated build failure')
            if '--iidfile' in argv:
                iid_path = argv[argv.index('--iidfile') + 1]
                with open(iid_path, 'w', encoding='utf-8') as handle:
                    handle.write(self.image_id + '\n')
            return CommandResult(tuple(argv), 0, '', '')
        if len(argv) > 1 and argv[1] == 'save':
            if self.save_exit:
                return CommandResult(tuple(argv), self.save_exit, '', 'simulated save failure')
            out = argv[argv.index('--output') + 1]
            with open(out, 'wb') as handle:
                handle.write(self.archive_template.read_bytes())
            return CommandResult(tuple(argv), 0, '', '')
        return CommandResult(tuple(argv), 0, '', '')


class RefuseRunner:
    podman = 'podman'

    def ensure_rootless(self):
        raise AssertionError('dry-run must not touch Podman')

    def run(self, *args, **kwargs):
        raise AssertionError('dry-run must not invoke Podman')


def setup_keys(tmp_path, key_id='pipe-key'):
    key_file = tmp_path / 'keys' / 'pipe.pem'
    trusted = tmp_path / 'keys' / 'trusted.json'
    generate_keypair(key_file, trusted, key_id=key_id)
    return key_file, trusted, key_id, load_signing_key(key_file), load_trusted_keys(trusted)


def existing_catalogue(tmp_path, key_id, private_key, trusted_path):
    path = tmp_path / 'catalogue' / 'images.json'
    update_signed_catalogue(
        path,
        trusted_path,
        [{
            'profile': 'starter',
            'version': 'old-1',
            'image_id': 'sha256:' + 'f' * 64,
            'requires_vm': False,
            'vm_only': False,
        }],
        key_id,
        private_key,
    )
    return path


def test_curated_desktop_recipes_validate_and_render_metadata_labels():
    starter = load_curated_recipe('starter-desktop')
    assert starter.profile == 'starter'
    assert starter.version == 'desktop-1'
    assert starter.desktop == {
        'session': 'xfce',
        'display_server': 'x11',
        'rfb': True,
        'session_command': ['/usr/bin/startxfce4'],
        'rfb_package': 'tigervnc-standalone-server',
    }
    assert starter.entrypoint == ('/usr/bin/startxfce4',)
    assert {'starter-desktop', 'security-lab-desktop'} <= set(list_curated_recipes())

    containerfile = render_containerfile(starter)
    assert f'FROM {starter.base_image}\n' in containerfile
    assert 'LABEL "org.guardian.desktop.session"="xfce"' in containerfile
    assert 'LABEL "org.guardian.desktop.display-server"="x11"' in containerfile
    assert 'LABEL "org.guardian.desktop.rfb"="true"' in containerfile
    assert 'LABEL "org.guardian.desktop.rfb-package"="tigervnc-standalone-server"' in containerfile
    assert 'LABEL "org.guardian.desktop.session-command"="/usr/bin/startxfce4"' in containerfile
    assert 'ENTRYPOINT ["/usr/bin/startxfce4"]' in containerfile
    label_lines = [line for line in containerfile.splitlines() if line.startswith('LABEL ')]
    assert label_lines == sorted(label_lines)
    assert all(line.startswith('RUN [') for line in containerfile.splitlines() if line.startswith('RUN '))
    # Curated desktop example includes realistic package names pinned via build steps.
    assert 'apt-get' in containerfile and 'xfce4=4.18.1-1' in containerfile

    lab = load_curated_recipe('security-lab-desktop')
    assert lab.profile == 'security-lab'
    assert lab.requires_vm is True and lab.vm_only is True and lab.runtime == 'kvm-vm'
    assert lab.desktop['session'] == 'xfce'


def test_curated_loader_rejects_traversal_unchecked_symlinks_and_bad_names(tmp_path):
    curated = tmp_path / 'curated'
    curated.mkdir()
    fixture = make_desktop_recipe_fixture(tmp_path)
    (curated / 'valid-desktop.json').write_text(json.dumps(fixture['recipe']))
    loaded = load_curated_recipe('valid-desktop', curated_dir=curated)
    assert loaded.version == 'desktop-test-1'
    assert 'valid-desktop' in list_curated_recipes(curated_dir=curated)

    link = curated / 'link-desktop.json'
    link.symlink_to(curated / 'valid-desktop.json')
    with pytest.raises(ConfigError, match='symlink'):
        load_curated_recipe('link-desktop', curated_dir=curated)
    assert 'link-desktop' not in list_curated_recipes(curated_dir=curated)

    with pytest.raises(ConfigError):
        load_curated_recipe('../valid-desktop', curated_dir=curated)
    with pytest.raises(ConfigError, match='not checked in'):
        load_curated_recipe('missing-desktop', curated_dir=curated)
    with pytest.raises(ConfigError, match='lowercase'):
        load_curated_recipe('Bad Name', curated_dir=curated)


def test_desktop_recipe_validation_rejects_unsafe_or_inconsistent_metadata():
    valid = make_recipe(desktop={
        'session': 'xfce',
        'display_server': 'x11',
        'rfb': True,
        'rfb_package': 'curl',
    })
    recipe = parse_recipe(valid)
    assert recipe.desktop['session_command'] == ['/usr/bin/startxfce4']
    assert recipe.desktop_dict()['rfb_package'] == 'curl'
    # Example minimal metadata shape with rfb=true and no explicit rfb_package is valid.
    minimal = parse_recipe(make_recipe(desktop={
        'session': 'xfce',
        'display_server': 'x11',
        'rfb': True,
    }))
    assert minimal.desktop['rfb'] is True
    assert 'rfb_package' not in minimal.desktop

    bad_desktops = [
        'xfce',
        {'session': 'xfce', 'display_server': 'x11', 'rfb': True, 'rfb_package': 'curl', 'shell': 'sh'},
        {'session': 'gnome', 'display_server': 'x11', 'rfb': False},
        {'session': 'xfce', 'display_server': 'mir', 'rfb': False},
        {'session': 'sway', 'display_server': 'x11', 'rfb': False},
        {'session': 'xfce', 'display_server': 'wayland', 'rfb': False},
        {'session': 'xfce', 'display_server': 'x11', 'rfb': 'yes'},
        {'session': 'xfce', 'display_server': 'x11', 'rfb': True, 'rfb_package': 'not-declared'},
        {'session': 'xfce', 'display_server': 'x11', 'rfb': False, 'rfb_package': 'curl'},
        {
            'session': 'xfce',
            'display_server': 'x11',
            'rfb': False,
            'session_command': ['/bin/sh', '-c', 'id'],
        },
        {
            'session': 'xfce',
            'display_server': 'x11',
            'rfb': False,
            'session_command': ['startxfce4'],
        },
    ]
    for desktop in bad_desktops:
        with pytest.raises(RecipeError):
            parse_recipe(make_recipe(desktop=desktop))

    # Host capability fields remain refused even when desktop metadata is present.
    with pytest.raises(RecipeError, match='forbidden host capability'):
        parse_recipe(make_recipe(desktop=valid['desktop'], host_mounts=['/:/host']))
    # Recipe-provided labels cannot spoof generated desktop metadata labels.
    with pytest.raises(RecipeError, match='reserved'):
        parse_recipe(make_recipe(desktop=valid['desktop'], labels={'org.guardian.desktop.session': 'gnome'}))


def test_staging_produces_deterministic_offline_containerfile_and_context(tmp_path):
    fixture = make_desktop_recipe_fixture(tmp_path)
    recipe = parse_recipe(fixture['recipe'])
    staged = stage_recipe_packages(recipe, fixture['store_manifest'])
    assert [entry.name for entry in staged.entries] == ['tigervnc-standalone-server', 'xfce4']
    assert all(entry.manager == 'apt' for entry in staged.entries)
    assert all(entry.context_path.startswith('files/packages/apt/') for entry in staged.entries)
    assert all(entry.container_path.startswith('/run/guardian/packages/apt/') for entry in staged.entries)
    assert all(entry.size == len(fixture['payloads'][entry.name]) for entry in staged.entries)

    context = generate_build_context(recipe, staged_packages=staged)
    second = generate_build_context(
        parse_recipe(json.loads(json.dumps(fixture['recipe']))),
        staged_packages=stage_recipe_packages(recipe, fixture['store_manifest']),
    )
    assert context == second
    manifest = json.loads(context['files/manifest.json'])
    assert manifest['profile'] == 'starter'
    assert len(manifest['packages']) == 2
    assert all(item['sha256'] for item in manifest['packages'])
    for entry in staged.entries:
        assert context[entry.context_path] == entry.data
        assert entry.context_path in manifest['packages'][0]['context_path'] or entry.context_path in [
            item['context_path'] for item in manifest['packages']
        ]

    containerfile = context['Containerfile'].decode('utf-8')
    for entry in staged.entries:
        assert f'COPY {entry.context_path} {entry.container_path}\n' in containerfile
        assert entry.container_path in containerfile
    run_lines = [line for line in containerfile.splitlines() if line.startswith('RUN ')]
    assert len(run_lines) == 1
    assert run_lines[0].startswith('RUN [')
    argv = json.loads(run_lines[0][4:])
    assert argv[:5] == ['apt-get', 'install', '--yes', '--no-install-recommends', '--no-download']
    assert sorted(argv[5:]) == sorted(entry.container_path for entry in staged.entries)
    assert 'curl=8.5.0-1' not in containerfile
    assert 'shell' not in containerfile.lower()
    assert 'LABEL "org.guardian.desktop.session"="xfce"' in containerfile
    assert 'ENTRYPOINT ["/usr/bin/startxfce4"]' in containerfile

    # Legacy render path (no staged inputs) stays compatible for ordinary recipes.
    legacy = render_containerfile(parse_recipe(make_recipe()))
    assert 'RUN ["apt-get","install","--yes","--no-install-recommends","curl=8.5.0-1","python3=3.12.4-1"]' in legacy


def test_desktop_builder_requires_staged_inputs_and_builds_offline_context(tmp_path):
    fixture = make_desktop_recipe_fixture(tmp_path)
    recipe = parse_recipe(fixture['recipe'])
    refused_runner = FakePodmanRunner()
    with pytest.raises(BuildError, match='staged package inputs'):
        ImageBuilder(runner=refused_runner, temp_root=tmp_path / 'tmp0').build(recipe)
    assert refused_runner.calls == []
    assert refused_runner.root_checked is False

    staged = stage_recipe_packages(recipe, fixture['store_manifest'])
    output_dir = tmp_path / 'out'
    runner = FakePodmanRunner(image_id='sha256:' + 'a' * 64)
    result = ImageBuilder(runner=runner, timeout=20, temp_root=tmp_path / 'tmp').build(
        recipe,
        output_dir=output_dir,
        staged_packages=staged,
    )
    assert result.image_id == 'sha256:' + 'a' * 64
    assert result.profile == 'starter'
    assert len(runner.calls) == 1
    call_argv = runner.calls[0]['argv']
    assert '--pull=never' in call_argv and '--network=none' in call_argv
    assert '--cap-drop=ALL' in call_argv and '--security-opt=no-new-privileges' in call_argv
    containerfile = (output_dir / 'context' / 'Containerfile').read_text(encoding='utf-8')
    assert '--no-download' in containerfile
    assert 'COPY files/packages/apt/' in containerfile
    for entry in staged.entries:
        assert (output_dir / 'context' / entry.context_path).read_bytes() == entry.data
    assert (output_dir / 'sbom.json').stat().st_mode & 0o777 == 0o600


def test_staging_rejects_untrusted_missing_malformed_or_unsafe_store_entries(tmp_path):
    fixture = make_desktop_recipe_fixture(tmp_path)
    recipe = parse_recipe(fixture['recipe'])
    store_manifest = fixture['store_manifest']
    original = json.loads(store_manifest.read_text())

    # Missing store file.
    with pytest.raises(ConfigError):
        stage_recipe_packages(recipe, tmp_path / 'missing-store.json')

    # Missing package entry.
    raw = json.loads(json.dumps(original))
    raw['packages'] = [pkg for pkg in raw['packages'] if pkg['name'] != 'xfce4']
    path = fixture['store_dir'] / 'store-missing.json'
    path.write_text(json.dumps(raw))
    with pytest.raises(StagingError, match='not present'):
        stage_recipe_packages(recipe, path)

    # Version / sha mismatch between store and recipe metadata.
    raw = json.loads(json.dumps(original))
    raw['packages'][0]['version'] = '9.9.9-1'
    path = fixture['store_dir'] / 'store-version.json'
    path.write_text(json.dumps(raw))
    with pytest.raises(StagingError, match='does not match'):
        stage_recipe_packages(recipe, path)

    raw = json.loads(json.dumps(original))
    raw['packages'][0]['sha256'] = '1' * 64
    path = fixture['store_dir'] / 'store-sha.json'
    path.write_text(json.dumps(raw))
    with pytest.raises(StagingError, match='does not match'):
        stage_recipe_packages(recipe, path)

    # On-disk payload tamper.
    payload_path = fixture['store_dir'] / original['packages'][0]['file']
    original_payload = payload_path.read_bytes()
    tampered_payload = bytearray(original_payload)
    tampered_payload[0] ^= 0xFF
    payload_path.write_bytes(bytes(tampered_payload))
    with pytest.raises(StagingError, match='sha256'):
        stage_recipe_packages(recipe, store_manifest)
    payload_path.write_bytes(original_payload)

    # Malformed/unsafe listing entries.
    cases = []
    raw = json.loads(json.dumps(original))
    raw['packages'][0]['file'] = '../escape.deb'
    cases.append((raw, 'traversal'))
    raw = json.loads(json.dumps(original))
    raw['packages'][0]['file'] = 'apt/payload.bin'
    cases.append((raw, 'extension'))
    raw = json.loads(json.dumps(original))
    raw['packages'][0]['size'] = 1
    cases.append((raw, 'size'))
    raw = json.loads(json.dumps(original))
    raw['format'] = 'other-format'
    cases.append((raw, 'format'))
    raw = json.loads(json.dumps(original))
    raw['unknown'] = True
    cases.append((raw, 'unknown'))
    for index, (payload, message) in enumerate(cases):
        case_path = fixture['store_dir'] / f'store-case-{index}.json'
        case_path.write_text(json.dumps(payload))
        with pytest.raises(StagingError, match=message):
            stage_recipe_packages(recipe, case_path)

    # Symlinked package payload is rejected.
    real_file = fixture['store_dir'] / original['packages'][0]['file']
    outside = tmp_path / 'outside.deb'
    outside.write_bytes(real_file.read_bytes())
    real_file.unlink()
    real_file.symlink_to(outside)
    with pytest.raises(StagingError, match='symlink'):
        stage_recipe_packages(recipe, store_manifest)
    real_file.unlink()
    real_file.write_bytes(original_payload)

    # Symlinked store manifest is rejected.
    store_link = tmp_path / 'store-link.json'
    store_link.symlink_to(store_manifest)
    with pytest.raises(ConfigError, match='symlink'):
        stage_recipe_packages(recipe, store_link)


def test_pipeline_dry_run_is_deterministic_and_does_not_touch_podman_or_disk(tmp_path):
    fixture = make_desktop_recipe_fixture(tmp_path)
    recipe = parse_recipe(fixture['recipe'])
    output_dir = tmp_path / 'out'
    bundle_dir = tmp_path / 'bundle'
    kwargs = dict(
        recipe=recipe,
        runner=RefuseRunner(),
        artifact_store=fixture['store_manifest'],
        output_dir=output_dir,
        bundle_dir=None,
        catalogue_path=None,
        dry_run=True,
    )
    first = run_build_pipeline(**kwargs)
    second = run_build_pipeline(**kwargs)
    assert first == second
    assert first['ok'] is True and first['dry_run'] is True
    assert first['profile'] == 'starter'
    assert first['version'] == 'desktop-test-1'
    assert first['image_ref'] == 'localhost/guardian-workspace-starter:desktop-test-1'
    assert first['desktop']['session'] == 'xfce'
    assert len(first['packages']) == 2
    assert first['build_steps'][:2] == ['validate-recipe', 'stage-verified-packages']
    assert first['planned_outputs']['output_dir'] == str(output_dir)
    assert not output_dir.exists() and not bundle_dir.exists()

    with pytest.raises(StagingError, match='artifact store'):
        run_build_pipeline(
            recipe,
            runner=RefuseRunner(),
            artifact_store=None,
            dry_run=True,
        )


def test_pipeline_success_builds_offline_image_bundle_and_signed_catalogue(tmp_path):
    fixture = make_desktop_recipe_fixture(tmp_path)
    recipe = parse_recipe(fixture['recipe'])
    archive_template = tmp_path / 'template.tar'
    config_digest = write_oci_archive(archive_template)
    runner = PipelineRunner(archive_template=archive_template, image_id=config_digest)
    key_file, trusted_file, key_id, private_key, trusted_keys = setup_keys(tmp_path)
    catalogue = existing_catalogue(tmp_path, key_id, private_key, trusted_file)
    output_dir = tmp_path / 'out'
    bundle_dir = tmp_path / 'bundle'

    payload = run_build_pipeline(
        recipe,
        runner=runner,
        artifact_store=fixture['store_manifest'],
        output_dir=output_dir,
        bundle_dir=bundle_dir,
        catalogue_path=catalogue,
        key_id=key_id,
        private_key=private_key,
        trusted_keys_path=trusted_file,
        created_at='2026-01-01T00:00:00Z',
    )
    assert payload['ok'] is True and payload['dry_run'] is False
    assert payload['result']['image_id'] == config_digest
    assert payload['result']['profile'] == 'starter'
    assert payload['result']['version'] == 'desktop-test-1'
    assert payload['desktop']['session'] == 'xfce'
    assert payload['bundle']['verified'] is True
    assert payload['catalogue']['entries'] == {
        'starter@desktop-test-1': config_digest,
        'starter@old-1': 'sha256:' + 'f' * 64,
    }
    # Build outputs and offline staged context.
    assert (output_dir / 'context' / 'Containerfile').is_file()
    assert (output_dir / 'sbom.json').stat().st_mode & 0o777 == 0o600
    assert (output_dir / 'build-result.json').is_file()
    for entry in payload['packages']:
        assert (output_dir / 'context' / entry['context_path']).is_file()
    assert '--no-download' in (output_dir / 'context' / 'Containerfile').read_text()

    # Podman argv: base preflight, fixed offline build, fixed OCI save; no push.
    assert runner.calls[0] == ['podman', 'image', 'inspect', '--format', '{{.Id}}', BASE_IMAGE]
    build_argv = runner.calls[1]
    assert build_argv[:2] == ['podman', 'build']
    for flag in ('--pull=never', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges'):
        assert flag in build_argv
    save_argv = runner.calls[2]
    assert save_argv[:5] == ['podman', 'save', '--format', 'oci-archive', '--output']
    assert save_argv[-1] == 'localhost/guardian-workspace-starter:desktop-test-1'
    assert all('push' not in call for call in runner.calls)

    verified_bundle = verify_bundle(bundle_dir, trusted_file)
    assert verified_bundle['manifest']['profile'] == 'starter'
    assert verified_bundle['manifest']['created_at'] == '2026-01-01T00:00:00Z'
    loaded_manifest, entries = load_signed_catalogue(catalogue, trusted_file)
    assert loaded_manifest['key_id'] == key_id
    assert entries == payload['catalogue']['entries']


def test_pipeline_failures_leave_existing_catalogue_untouched(tmp_path, monkeypatch):
    fixture = make_desktop_recipe_fixture(tmp_path)
    recipe = parse_recipe(fixture['recipe'])
    archive_template = tmp_path / 'template.tar'
    config_digest = write_oci_archive(archive_template)
    key_file, trusted_file, key_id, private_key, trusted_keys = setup_keys(tmp_path)
    catalogue = existing_catalogue(tmp_path, key_id, private_key, trusted_file)
    original_catalogue = catalogue.read_bytes()

    def run_with(**runner_kwargs):
        runner = PipelineRunner(archive_template=archive_template, image_id=config_digest, **runner_kwargs)
        bundle_dir = tmp_path / f'bundle-{len(list(tmp_path.glob("bundle-*")))}'
        kwargs = dict(
            recipe=recipe,
            runner=runner,
            artifact_store=fixture['store_manifest'],
            output_dir=tmp_path / 'out',
            bundle_dir=bundle_dir,
            catalogue_path=catalogue,
            key_id=key_id,
            private_key=private_key,
            trusted_keys_path=trusted_file,
            created_at='2026-01-01T00:00:00Z',
        )
        return runner, bundle_dir, kwargs

    # Build failure.
    runner, bundle_dir, kwargs = run_with(build_exit=1)
    with pytest.raises(BuildError, match='simulated build failure'):
        run_build_pipeline(**kwargs)
    assert catalogue.read_bytes() == original_catalogue
    assert not bundle_dir.exists()
    assert len(runner.calls) == 2  # preflight + failed build

    # Save/bundle failure after a successful build.
    runner, bundle_dir, kwargs = run_with(save_exit=1)
    with pytest.raises(BuildError, match='simulated save failure'):
        run_build_pipeline(**kwargs)
    assert catalogue.read_bytes() == original_catalogue
    assert not bundle_dir.exists()

    # Base image preflight failure before build/save.
    runner, bundle_dir, kwargs = run_with(base_missing=True)
    with pytest.raises(BuildError, match='not preloaded'):
        run_build_pipeline(**kwargs)
    assert catalogue.read_bytes() == original_catalogue
    assert len(runner.calls) == 1

    # Missing artifact store fails before Podman.
    runner, bundle_dir, kwargs = run_with()
    kwargs['artifact_store'] = None
    with pytest.raises(StagingError, match='artifact store'):
        run_build_pipeline(**kwargs)
    assert runner.calls == []

    # Tampered payload fails staging before Podman; catalogue untouched.
    payload_file = fixture['store_dir'] / fixture['listing_packages'][0]['file']
    tampered_bytes_payload = bytearray(payload_file.read_bytes())
    tampered_bytes_payload[0] ^= 0xFF
    payload_file.write_bytes(bytes(tampered_bytes_payload))
    runner, bundle_dir, kwargs = run_with()
    with pytest.raises(StagingError, match='sha256'):
        run_build_pipeline(**kwargs)
    assert runner.calls == []
    assert catalogue.read_bytes() == original_catalogue
    payload_file.write_bytes(fixture['payloads']['xfce4'])

    # Unsigned/mismatched key fails before Podman.
    other_key_file = tmp_path / 'other-key.pem'
    generate_keypair(other_key_file, tmp_path / 'other-trusted.json', key_id='other')
    runner, bundle_dir, kwargs = run_with()
    kwargs['private_key'] = load_signing_key(other_key_file)
    with pytest.raises(SignatureError, match='does not match'):
        run_build_pipeline(**kwargs)
    assert runner.calls == []

    # Existing bundle dir is refused before build.
    existing_bundle = tmp_path / 'existing-bundle'
    existing_bundle.mkdir()
    runner, bundle_dir, kwargs = run_with()
    kwargs['bundle_dir'] = existing_bundle
    with pytest.raises(BundleError, match='already exists'):
        run_build_pipeline(**kwargs)
    assert runner.calls == []

    # Post-build catalogue update failure (simulated) leaves existing catalogue untouched.
    import guardian_images.pipeline as pipeline_module

    def boom(*args, **kwargs):
        raise BuildError('simulated catalogue write failure')

    monkeypatch.setattr(pipeline_module, 'update_signed_catalogue', boom)
    runner, bundle_dir, kwargs = run_with()
    with pytest.raises(BuildError, match='simulated catalogue write failure'):
        run_build_pipeline(**kwargs)
    assert catalogue.read_bytes() == original_catalogue
    monkeypatch.undo()

    # Tampered pre-existing catalogue is rejected before any build.
    tampered = json.loads(catalogue.read_text())
    tampered['catalogue']['starter@old-1'] = 'sha256:' + 'e' * 64
    catalogue.write_text(json.dumps(tampered))
    os.chmod(catalogue, 0o600)
    tampered_bytes = catalogue.read_bytes()
    runner, bundle_dir, kwargs = run_with()
    with pytest.raises(SignatureError, match='signature is invalid'):
        run_build_pipeline(**kwargs)
    assert runner.calls == []
    assert catalogue.read_bytes() == tampered_bytes


def test_pipeline_refuses_vm_curated_recipe_before_staging_or_podman(tmp_path):
    fixture = make_desktop_recipe_fixture(
        tmp_path,
        profile='security-lab',
        requires_vm=True,
        vm_only=True,
        runtime='kvm-vm',
    )
    recipe = parse_recipe(fixture['recipe'])
    runner = PipelineRunner()
    with pytest.raises(BuildError, match='VM-only'):
        run_build_pipeline(
            recipe,
            runner=runner,
            artifact_store=fixture['store_manifest'],
            dry_run=False,
        )
    assert runner.calls == []
    assert runner.root_checked is False
