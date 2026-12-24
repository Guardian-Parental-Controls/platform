from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sys

import pytest

from conftest import (
    BASE_IMAGE,
    IMAGE_ID,
    make_recipe,
    write_fake_pipeline_podman,
    write_oci_archive,
)
from guardian_images.builder import CommandResult, PodmanRunner
from guardian_images.bundle import (
    BUNDLE_ARCHIVE_NAME,
    BUNDLE_FILE_NAMES,
    BUNDLE_FORMAT,
    BUNDLE_RECIPE_NAME,
    BUNDLE_SBOM_NAME,
    BUNDLE_SIGNATURE_FORMAT,
    bundle_signature_payload,
    inspect_oci_archive,
    load_bundle,
    package_image,
    save_command,
    verify_bundle,
)
from guardian_images.errors import BuildError, BundleError, ConfigError, SignatureError
from guardian_images.recipe import parse_recipe
from guardian_images.sbom import generate_sbom_bytes
from guardian_images.signed import (
    generate_keypair,
    load_signing_key,
    load_trusted_keys,
    sign_payload,
)


class SaveRunner:
    def __init__(self, archive_template, *, fail=False, podman='podman'):
        self.podman = podman
        self.archive_template = archive_template
        self.fail = fail
        self.calls = []
        self.root_checked = False

    def ensure_rootless(self):
        self.root_checked = True

    def run(self, argv, *, timeout=None, max_output_bytes=None):
        argv = list(argv)
        self.calls.append(argv)
        if self.fail:
            return CommandResult(tuple(argv), 1, '', 'simulated save failure')
        if len(argv) > 1 and argv[1] == 'save':
            out = argv[argv.index('--output') + 1]
            with open(out, 'wb') as handle:
                handle.write(self.archive_template.read_bytes())
            return CommandResult(tuple(argv), 0, '', '')
        return CommandResult(tuple(argv), 0, '', '')


def setup_bundle(tmp_path, *, recipe_dict=None, key_id='bundle-key', created_at='2026-01-01T00:00:00Z', fail_save=False):
    recipe_dict = recipe_dict or make_recipe()
    recipe = parse_recipe(recipe_dict)
    _sbom, _sbom_bytes, sbom_digest = generate_sbom_bytes(recipe)
    archive_template = tmp_path / 'template.tar'
    config_digest = write_oci_archive(archive_template)
    key_file = tmp_path / 'keys' / 'bundle.pem'
    trusted = tmp_path / 'keys' / 'trusted.json'
    generate_keypair(key_file, trusted, key_id=key_id)
    private_key = load_signing_key(key_file)
    trusted_keys = load_trusted_keys(trusted)
    image_ref = f'localhost/guardian-workspace-{recipe.profile}:{recipe.version}'
    result = {
        'profile': recipe.profile,
        'version': recipe.version,
        'image_id': config_digest,
        'image_ref': image_ref,
        'sbom_digest': sbom_digest,
    }
    runner = SaveRunner(archive_template, fail=fail_save)
    bundle_dir = tmp_path / 'bundle'
    info = package_image(
        recipe,
        result,
        output_dir=bundle_dir,
        runner=runner,
        key_id=key_id,
        private_key=private_key,
        trusted_keys=trusted_keys,
        created_at=created_at,
    )
    return {
        'info': info,
        'bundle_dir': bundle_dir,
        'runner': runner,
        'keys': (key_file, trusted, key_id),
        'private_key': private_key,
        'trusted_keys': trusted_keys,
        'archive_template': archive_template,
        'config_digest': config_digest,
        'recipe': recipe,
        'result': result,
    }


def copy_bundle(context, tmp_path, name):
    target = tmp_path / name
    shutil.copytree(context['bundle_dir'], target)
    return target


def test_package_image_writes_signed_bundle_with_private_modes_and_deterministic_files(tmp_path):
    context = setup_bundle(tmp_path)
    bundle_dir = context['bundle_dir']
    info = context['info']
    assert info['ok'] is True and info['verified'] is True
    assert bundle_dir.stat().st_mode & 0o777 == 0o700
    assert sorted(path.name for path in bundle_dir.iterdir()) == sorted(BUNDLE_FILE_NAMES)
    for name in BUNDLE_FILE_NAMES:
        assert (bundle_dir / name).stat().st_mode & 0o777 == 0o600

    manifest = json.loads((bundle_dir / 'manifest.json').read_text(encoding='utf-8'))
    assert manifest['format'] == BUNDLE_FORMAT
    assert manifest['profile'] == 'starter'
    assert manifest['version'] == 'mvp-1'
    assert manifest['image_ref'] == 'localhost/guardian-workspace-starter:mvp-1'
    assert manifest['image_id'] == context['config_digest']
    assert manifest['config_digest'] == context['config_digest']
    assert manifest['base_image_digest'] == BASE_IMAGE
    assert manifest['builder_version']
    assert manifest['created_at'] == '2026-01-01T00:00:00Z'
    assert manifest['archive'] == {
        'path': BUNDLE_ARCHIVE_NAME,
        'sha256': 'sha256:' + hashlib.sha256((bundle_dir / BUNDLE_ARCHIVE_NAME).read_bytes()).hexdigest(),
        'size': (bundle_dir / BUNDLE_ARCHIVE_NAME).stat().st_size,
    }
    assert manifest['recipe_sha256'].startswith('sha256:')
    assert manifest['sbom_sha256'] == context['result']['sbom_digest']
    assert manifest['packages'] == [
        {'manager': 'apt', 'name': 'curl', 'version': '8.5.0-1', 'sha256': 'b' * 64},
        {'manager': 'apt', 'name': 'python3', 'version': '3.12.4-1', 'sha256': 'c' * 64},
    ]
    # Stable sorted manifest serialization.
    assert (bundle_dir / 'manifest.json').read_text(encoding='utf-8') == json.dumps(
        manifest, sort_keys=True, indent=2, ensure_ascii=False
    ) + '\n'

    # Fixed save argv: OCI archive, explicit output, local image ref, no push/network.
    save_argv = context['runner'].calls[0]
    assert save_argv == save_command('podman', save_argv[save_argv.index('--output') + 1], manifest['image_ref'])
    assert save_argv[:5] == ['podman', 'save', '--format', 'oci-archive', '--output']
    assert save_argv[-1] == manifest['image_ref']
    assert 'push' not in save_argv and '--network' not in save_argv

    # Same inputs/timestamp produce byte-identical signed output.
    second_dir = tmp_path / 'bundle-two'
    package_image(
        context['recipe'],
        context['result'],
        output_dir=second_dir,
        runner=SaveRunner(context['archive_template']),
        key_id=context['keys'][2],
        private_key=context['private_key'],
        trusted_keys=context['trusted_keys'],
        created_at='2026-01-01T00:00:00Z',
    )
    for name in ('manifest.json', 'signature.json', 'sbom.json', 'recipe.json'):
        assert (bundle_dir / name).read_bytes() == (second_dir / name).read_bytes()
    assert json.loads((bundle_dir / 'sbom.json').read_text()) == generate_sbom_bytes(context['recipe'])[0]


def test_verify_bundle_checks_signature_provenance_and_rejects_tampering(tmp_path):
    context = setup_bundle(tmp_path)
    bundle_dir = context['bundle_dir']
    verified = verify_bundle(bundle_dir, context['trusted_keys'])
    assert verified['ok'] is True and verified['valid'] is True
    assert verified['key_id'] == 'bundle-key'
    assert verified['manifest']['profile'] == 'starter'
    assert verified['archive']['config_digest'] == context['config_digest']
    assert verified['archive']['sha256'] == verified['manifest']['archive']['sha256']

    # Manifest field tampering with a valid key is a signature failure.
    tampered = copy_bundle(context, tmp_path, 'tampered-manifest')
    raw = json.loads((tampered / 'manifest.json').read_text())
    raw['version'] = 'mvp-2'
    (tampered / 'manifest.json').write_text(json.dumps(raw))
    with pytest.raises(SignatureError, match='signature is invalid'):
        verify_bundle(tampered, context['trusted_keys'])

    # Signature value tampering.
    tampered_sig = copy_bundle(context, tmp_path, 'tampered-sig')
    sig = json.loads((tampered_sig / 'signature.json').read_text())
    sig['signature'] = base64.b64encode(b'x' * 64).decode()
    (tampered_sig / 'signature.json').write_text(json.dumps(sig))
    with pytest.raises(SignatureError, match='signature is invalid'):
        verify_bundle(tampered_sig, context['trusted_keys'])

    # Untrusted key.
    other_key = tmp_path / 'other.pem'
    other_trusted = tmp_path / 'other-trusted.json'
    generate_keypair(other_key, other_trusted, key_id='other-key')
    with pytest.raises(SignatureError, match='not locally trusted'):
        verify_bundle(bundle_dir, load_trusted_keys(other_trusted))

    # Archive byte flip: signed hash/size check fails.
    flipped = copy_bundle(context, tmp_path, 'flipped-archive')
    archive_path = flipped / BUNDLE_ARCHIVE_NAME
    data = bytearray(archive_path.read_bytes())
    data[-1] ^= 0xFF
    archive_path.write_bytes(bytes(data))
    with pytest.raises(BundleError, match='archive sha256'):
        verify_bundle(flipped, context['trusted_keys'])

    # SBOM tamper.
    bad_sbom = copy_bundle(context, tmp_path, 'bad-sbom')
    sbom_path = bad_sbom / BUNDLE_SBOM_NAME
    sbom_path.write_bytes(sbom_path.read_bytes() + b' ')
    with pytest.raises(BundleError, match='SBOM sha256'):
        verify_bundle(bad_sbom, context['trusted_keys'])

    # Recipe snapshot tamper.
    bad_recipe = copy_bundle(context, tmp_path, 'bad-recipe')
    recipe_path = bad_recipe / BUNDLE_RECIPE_NAME
    recipe_path.write_bytes(recipe_path.read_bytes() + b'\n')
    with pytest.raises(BundleError, match='recipe snapshot sha256'):
        verify_bundle(bad_recipe, context['trusted_keys'])

    # Unexpected extra file.
    extra = copy_bundle(context, tmp_path, 'extra-file')
    (extra / 'unexpected.txt').write_text('nope')
    with pytest.raises(BundleError, match='unexpected'):
        verify_bundle(extra, context['trusted_keys'])

    # Missing required file.
    missing = copy_bundle(context, tmp_path, 'missing-file')
    (missing / BUNDLE_RECIPE_NAME).unlink()
    with pytest.raises(BundleError, match='missing required files'):
        verify_bundle(missing, context['trusted_keys'])

    # Symlinked bundle file is rejected before reading.
    symlinked = copy_bundle(context, tmp_path, 'symlink-file')
    outside = tmp_path / 'outside-sbom.json'
    shutil.move(str(symlinked / BUNDLE_SBOM_NAME), outside)
    (symlinked / BUNDLE_SBOM_NAME).symlink_to(outside)
    with pytest.raises(ConfigError, match='symlink'):
        verify_bundle(symlinked, context['trusted_keys'])

    # Symlinked bundle directory is rejected.
    link_dir = tmp_path / 'bundle-link'
    link_dir.symlink_to(bundle_dir)
    with pytest.raises(ConfigError, match='symlink'):
        verify_bundle(link_dir, context['trusted_keys'])

    # Archive size cap is enforced.
    with pytest.raises(BundleError, match='exceeds'):
        verify_bundle(bundle_dir, context['trusted_keys'], max_archive_bytes=100)


def test_archive_member_safety_rejects_traversal_symlinks_and_special_members(tmp_path):
    traversal = tmp_path / 'traversal.tar'
    write_oci_archive(traversal, traversal_members={'../escape': b'evil'})
    with pytest.raises(BundleError, match='traversal'):
        inspect_oci_archive(traversal)

    absolute = tmp_path / 'absolute.tar'
    write_oci_archive(absolute, traversal_members={'/etc/evil': b'evil'})
    with pytest.raises(BundleError, match='absolute'):
        inspect_oci_archive(absolute)

    symlink = tmp_path / 'symlink.tar'
    write_oci_archive(symlink, symlink_members={'blobs/sha256/escape': '/etc/passwd'})
    with pytest.raises(BundleError, match='symlinks or hardlinks'):
        inspect_oci_archive(symlink)

    # Package refuses a malicious archive and leaves no output dir or temp dirs.
    malicious_template = tmp_path / 'malicious.tar'
    write_oci_archive(malicious_template, traversal_members={'../escape': b'evil'})
    recipe = parse_recipe(make_recipe())
    _sbom, _bytes, digest = generate_sbom_bytes(recipe)
    key_file = tmp_path / 'keys2' / 'k.pem'
    trusted = tmp_path / 'keys2' / 't.json'
    generate_keypair(key_file, trusted, key_id='k')
    result = {
        'profile': 'starter',
        'version': 'mvp-1',
        'image_id': 'sha256:' + 'd' * 64,
        'image_ref': 'localhost/guardian-workspace-starter:mvp-1',
        'sbom_digest': digest,
    }
    out = tmp_path / 'out' / 'bad-bundle'
    out.parent.mkdir()
    with pytest.raises(BundleError, match='traversal'):
        package_image(
            recipe,
            result,
            output_dir=out,
            runner=SaveRunner(malicious_template),
            key_id='k',
            private_key=load_signing_key(key_file),
            trusted_keys=load_trusted_keys(trusted),
        )
    assert not out.exists()
    assert [p.name for p in out.parent.iterdir()] == []


def test_package_refuses_mismatched_image_vm_profiles_limits_and_existing_output(tmp_path):
    context = setup_bundle(tmp_path)
    recipe = context['recipe']
    private_key = context['private_key']
    trusted = context['trusted_keys']
    key_id = context['keys'][2]

    # Archive config digest does not match the built image id.
    mismatched = dict(context['result'])
    mismatched['image_id'] = 'sha256:' + 'f' * 64
    with pytest.raises(BundleError, match='config digest'):
        package_image(
            recipe,
            mismatched,
            output_dir=tmp_path / 'mismatch-bundle',
            runner=SaveRunner(context['archive_template']),
            key_id=key_id,
            private_key=private_key,
            trusted_keys=trusted,
        )

    # VM-only profile refused before any podman call.
    vm_recipe = parse_recipe(make_recipe(profile='security-lab', requires_vm=True, vm_only=True, runtime='kvm-vm'))
    vm_runner = SaveRunner(context['archive_template'])
    with pytest.raises(BundleError, match='VM-only'):
        package_image(
            vm_recipe,
            context['result'],
            output_dir=tmp_path / 'vm-bundle',
            runner=vm_runner,
            key_id=key_id,
            private_key=private_key,
            trusted_keys=trusted,
        )
    assert vm_runner.calls == [] and vm_runner.root_checked is False

    # Archive size cap.
    with pytest.raises(BuildError, match='size cap'):
        package_image(
            recipe,
            context['result'],
            output_dir=tmp_path / 'small-cap',
            runner=SaveRunner(context['archive_template']),
            key_id=key_id,
            private_key=private_key,
            trusted_keys=trusted,
            max_archive_bytes=16,
        )

    # Existing target dir is refused.
    with pytest.raises(BundleError, match='already exists'):
        package_image(
            recipe,
            context['result'],
            output_dir=context['bundle_dir'],
            runner=SaveRunner(context['archive_template']),
            key_id=key_id,
            private_key=private_key,
            trusted_keys=trusted,
        )

    # Symlinked output dir is refused.
    link = tmp_path / 'bundle-symlink'
    link.symlink_to(context['bundle_dir'])
    with pytest.raises(BundleError, match='symlink'):
        package_image(
            recipe,
            context['result'],
            output_dir=link,
            runner=SaveRunner(context['archive_template']),
            key_id=key_id,
            private_key=private_key,
            trusted_keys=trusted,
        )

    # Signing key mismatch/untrusted fails before save.
    other_key_file = tmp_path / 'other-key.pem'
    generate_keypair(other_key_file, tmp_path / 'other-trusted.json', key_id='other')
    runner = SaveRunner(context['archive_template'])
    with pytest.raises(SignatureError):
        package_image(
            recipe,
            context['result'],
            output_dir=tmp_path / 'bad-key',
            runner=runner,
            key_id=key_id,
            private_key=load_signing_key(other_key_file),
            trusted_keys=trusted,
        )
    assert runner.calls == []

    # Save failure leaves no partial bundle.
    failing_out = tmp_path / 'save-fail-bundle'
    with pytest.raises(BuildError, match='simulated save failure'):
        package_image(
            recipe,
            context['result'],
            output_dir=failing_out,
            runner=SaveRunner(context['archive_template'], fail=True),
            key_id=key_id,
            private_key=private_key,
            trusted_keys=trusted,
        )
    assert not failing_out.exists()
    assert not list(tmp_path.glob('.guardian-bundle-*'))


def test_verify_bundle_refuses_vm_profile_even_with_valid_signature(tmp_path):
    key_file = tmp_path / 'keys' / 'k.pem'
    trusted_file = tmp_path / 'keys' / 't.json'
    generate_keypair(key_file, trusted_file, key_id='vm-key')
    private_key = load_signing_key(key_file)
    trusted = load_trusted_keys(trusted_file)
    manifest = {
        'format': BUNDLE_FORMAT,
        'profile': 'security-lab',
        'version': 'mvp-1',
        'image_ref': 'localhost/guardian-workspace-security-lab:mvp-1',
        'image_id': 'sha256:' + 'd' * 64,
        'archive': {'path': BUNDLE_ARCHIVE_NAME, 'sha256': 'sha256:' + '1' * 64, 'size': 1},
        'config_digest': 'sha256:' + 'd' * 64,
        'base_image_digest': BASE_IMAGE,
        'recipe_sha256': 'sha256:' + '2' * 64,
        'sbom_sha256': 'sha256:' + '3' * 64,
        'builder_version': '0.2.0',
        'created_at': '2026-01-01T00:00:00Z',
        'packages': [],
    }
    bundle = tmp_path / 'vm-bundle'
    bundle.mkdir()
    (bundle / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True))
    signature = {
        'format': BUNDLE_SIGNATURE_FORMAT,
        'key_id': 'vm-key',
        'signature': sign_payload(private_key, bundle_signature_payload('vm-key', manifest)),
    }
    (bundle / 'signature.json').write_text(json.dumps(signature, sort_keys=True))
    for name in (BUNDLE_SBOM_NAME, BUNDLE_RECIPE_NAME, BUNDLE_ARCHIVE_NAME):
        (bundle / name).write_bytes(b'placeholder')
    with pytest.raises(BundleError, match='VM'):
        verify_bundle(bundle, trusted)


def test_package_and_load_bundle_with_fake_podman_executable(tmp_path):
    recipe = parse_recipe(make_recipe())
    _sbom, _bytes, sbom_digest = generate_sbom_bytes(recipe)
    template = tmp_path / 'template.tar'
    config_digest = write_oci_archive(template)
    key_file = tmp_path / 'keys' / 'k.pem'
    trusted_file = tmp_path / 'keys' / 't.json'
    generate_keypair(key_file, trusted_file, key_id='cli-key')
    private_key = load_signing_key(key_file)
    trusted = load_trusted_keys(trusted_file)
    image_ref = 'localhost/guardian-workspace-starter:mvp-1'
    fake = write_fake_pipeline_podman(
        tmp_path / 'fake-podman',
        base_image=BASE_IMAGE,
        image_id=config_digest,
        archive_template=template,
        image_ref=image_ref,
        log_path=tmp_path / 'podman.log',
    )
    runner = PodmanRunner(podman=str(fake), timeout=10, max_output_bytes=10000, geteuid=lambda: 1000)
    result = {
        'profile': 'starter',
        'version': 'mvp-1',
        'image_id': config_digest,
        'image_ref': image_ref,
        'sbom_digest': sbom_digest,
    }
    bundle_dir = tmp_path / 'bundle'
    info = package_image(
        recipe,
        result,
        output_dir=bundle_dir,
        runner=runner,
        key_id='cli-key',
        private_key=private_key,
        trusted_keys=trusted,
        created_at='2026-01-01T00:00:00Z',
    )
    assert info['verified'] is True
    save_log = json.loads((tmp_path / 'podman.log').read_text().splitlines()[0])
    assert save_log[:4] == ['save', '--format', 'oci-archive', '--output']
    assert save_log[save_log.index('--output') + 1].endswith(BUNDLE_ARCHIVE_NAME)
    assert save_log[-1] == image_ref
    assert 'push' not in save_log

    loaded = load_bundle(bundle_dir, runner=runner, trusted_keys=trusted, timeout=10, max_output_bytes=10000)
    assert loaded['ok'] is True and loaded['loaded'] is True
    assert loaded['image_id'] == config_digest
    assert loaded['image_ref'] == image_ref
    assert loaded['loaded_refs'] == [image_ref]
    lines = [json.loads(line) for line in (tmp_path / 'podman.log').read_text().splitlines()]
    assert lines[1] == ['load', '--input', str(bundle_dir / BUNDLE_ARCHIVE_NAME)]
    assert lines[2] == ['image', 'inspect', '--format', '{{.Id}}', config_digest]

    # Root is refused before load; bundle is still verified first.
    root_runner = PodmanRunner(podman=str(fake), timeout=10, max_output_bytes=10000, geteuid=lambda: 0)
    before = (tmp_path / 'podman.log').read_text()
    with pytest.raises(BuildError, match='root'):
        load_bundle(bundle_dir, runner=root_runner, trusted_keys=trusted)
    assert (tmp_path / 'podman.log').read_text() == before

    # Podman load reporting an unexpected ref is rejected.
    wrong_ref_fake = write_fake_pipeline_podman(
        tmp_path / 'wrong-ref-podman',
        base_image=BASE_IMAGE,
        image_id=config_digest,
        archive_template=template,
        image_ref=image_ref,
        log_path=tmp_path / 'wrong-ref.log',
        load_ref='localhost/evil:latest',
    )
    wrong_ref_runner = PodmanRunner(
        podman=str(wrong_ref_fake), timeout=10, max_output_bytes=10000, geteuid=lambda: 1000
    )
    with pytest.raises(BuildError, match='reported'):
        load_bundle(bundle_dir, runner=wrong_ref_runner, trusted_keys=trusted)

    # Podman inspect returning a different id is rejected.
    wrong_inspect_fake = tmp_path / 'wrong-inspect-podman'
    wrong_inspect_fake.write_text(
        write_wrong_inspect_script('sha256:' + 'e' * 64),
        encoding='utf-8',
    )
    wrong_inspect_fake.chmod(wrong_inspect_fake.stat().st_mode | 0o100)
    wrong_inspect_runner = PodmanRunner(
        podman=str(wrong_inspect_fake), timeout=10, max_output_bytes=10000, geteuid=lambda: 1000
    )
    with pytest.raises(BuildError, match='does not match'):
        load_bundle(bundle_dir, runner=wrong_inspect_runner, trusted_keys=trusted)


def write_wrong_inspect_script(image_id):
    return f'''#!{sys.executable}
import sys
argv = sys.argv[1:]
if argv and argv[0] == 'load':
    sys.stdout.write('Loaded image: localhost/guardian-workspace-starter:mvp-1\\n')
    raise SystemExit(0)
if argv[:2] == ['image', 'inspect']:
    sys.stdout.write({image_id!r} + '\\n')
    raise SystemExit(0)
raise SystemExit(2)
'''
