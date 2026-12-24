from __future__ import annotations

import json
import os
import sys

import pytest

from conftest import FakePodmanRunner, IMAGE_ID, IMAGE_ID_2, make_recipe, write_fake_podman
from guardian_images.builder import (
    FIXED_BUILD_FLAGS,
    ImageBuilder,
    PodmanRunner,
    build_command,
    parse_image_id,
)
from guardian_images.errors import BuildError
from guardian_images.recipe import load_recipe_file


def test_build_command_has_fixed_flags_and_local_only_output(tmp_path):
    context = tmp_path / 'context'
    iid = tmp_path / 'image.iid'
    argv = build_command('/usr/bin/podman', context, iid, 'localhost/guardian-workspace-starter:mvp-1')
    assert argv[:2] == ['/usr/bin/podman', 'build']
    for flag in FIXED_BUILD_FLAGS:
        assert flag in argv
    assert argv[argv.index('--pull=never')] == '--pull=never'
    assert f'{context}:/run/guardian/context:ro' in argv
    assert '--tag' in argv
    tag = argv[argv.index('--tag') + 1]
    assert tag == 'localhost/guardian-workspace-starter:mvp-1'
    assert '--iidfile' in argv
    assert '--file' in argv
    assert argv[-1] == str(context)
    assert '--privileged' not in argv
    assert '--network=host' not in argv
    assert '--network=none' in argv
    # Buildah rejects container-run's keep-id namespace on Podman 6.2+; rootless
    # builds already run in the caller's user namespace.
    assert '--userns=keep-id' not in argv
    assert 'push' not in argv and 'export' not in argv


def test_builder_with_fake_runner_flags_iidfile_artifacts_and_cleanup(tmp_path):
    runner = FakePodmanRunner()
    temp_root = tmp_path / 'tmp'
    output_dir = tmp_path / 'out'
    recipe = load_recipe_file_from(make_recipe(), tmp_path)
    builder = ImageBuilder(runner=runner, timeout=30, max_output_bytes=5000, temp_root=temp_root)
    result = builder.build(recipe, output_dir=output_dir)

    assert runner.root_checked is True
    assert result.image_id == IMAGE_ID
    assert result.profile == 'starter'
    assert result.version == 'mvp-1'
    assert result.image_ref == 'localhost/guardian-workspace-starter:mvp-1'
    assert result.context_digest.startswith('sha256:')
    assert result.sbom_digest.startswith('sha256:')
    assert result.requires_vm is False and result.vm_only is False
    assert len(runner.calls) == 1
    call = runner.calls[0]
    assert call['argv'][:2] == ['podman', 'build']
    for flag in FIXED_BUILD_FLAGS:
        assert flag in call['argv']
    assert '--iidfile' in call['argv']
    assert call['timeout'] is not None and 0 < call['timeout'] <= 30
    assert call['max_output_bytes'] == 5000
    volume_arg = call['argv'][call['argv'].index('--volume') + 1]
    assert volume_arg.startswith(str(temp_root) + '/')
    # Temporary context/iid directory is cleaned up.
    assert list(temp_root.iterdir()) == []
    # Artifacts include deterministic context snapshot, SBOM and result.
    assert (output_dir / 'context' / 'Containerfile').is_file()
    assert (output_dir / 'context' / 'files' / 'manifest.json').is_file()
    assert (output_dir / 'context' / 'files' / 'recipe.json').is_file()
    assert (output_dir / 'sbom.json').stat().st_mode & 0o777 == 0o600
    assert (output_dir / 'build-result.json').stat().st_mode & 0o777 == 0o600
    saved_result = json.loads((output_dir / 'build-result.json').read_text())
    assert saved_result == result.to_dict()
    assert saved_result['image_id'] == IMAGE_ID


def load_recipe_file_from(recipe_dict, tmp_path):
    path = tmp_path / 'recipe.json'
    path.write_text(json.dumps(recipe_dict))
    return load_recipe_file(path)


def test_build_failure_cleans_temp_only(tmp_path):
    runner = FakePodmanRunner(returncode=1, stderr='simulated build failure')
    temp_root = tmp_path / 'tmp'
    output_dir = tmp_path / 'out'
    builder = ImageBuilder(runner=runner, temp_root=temp_root)
    with pytest.raises(BuildError, match='simulated build failure'):
        builder.build(make_recipe(), output_dir=output_dir)
    assert list(temp_root.iterdir()) == []
    assert not output_dir.exists()


def test_build_timeout_budget_is_passed_to_runner(tmp_path):
    seen = {}

    def behavior(argv, timeout, max_output_bytes):
        seen['timeout'] = timeout
        seen['max'] = max_output_bytes
        return None

    runner = FakePodmanRunner(behavior=behavior)
    ImageBuilder(runner=runner, timeout=12.5, max_output_bytes=1234, temp_root=tmp_path).build(make_recipe())
    assert 0 < seen['timeout'] <= 12.5
    assert seen['max'] == 1234


def test_inspect_fallback_when_iidfile_missing(tmp_path):
    runner = FakePodmanRunner(write_iid=False, image_id='', backend_image_id=IMAGE_ID_2)
    builder = ImageBuilder(runner=runner, temp_root=tmp_path / 'tmp')
    result = builder.build(make_recipe())
    assert result.image_id == IMAGE_ID_2
    assert len(runner.calls) == 2
    inspect_argv = runner.calls[1]['argv']
    assert inspect_argv[:2] == ['podman', 'image']
    assert '--format' in inspect_argv and '{{.Id}}' in inspect_argv
    assert list((tmp_path / 'tmp').iterdir()) == []


def test_invalid_image_ids_are_rejected():
    assert parse_image_id('sha256:' + 'a' * 64 + '\n') == 'sha256:' + 'a' * 64
    assert parse_image_id('a' * 64) == 'sha256:' + 'a' * 64
    with pytest.raises(BuildError):
        parse_image_id('localhost/foo:latest\n')
    with pytest.raises(BuildError):
        parse_image_id('sha256:short')
    with pytest.raises(BuildError):
        parse_image_id('')
    runner = FakePodmanRunner(image_id='sha256:nothex')
    with pytest.raises(BuildError, match='invalid image id'):
        ImageBuilder(runner=runner, temp_root=None).build(make_recipe())


def test_root_guard_refuses_root_before_any_podman_call(tmp_path, monkeypatch):
    runner = PodmanRunner(podman='podman', geteuid=lambda: 0)
    temp_root = tmp_path / 'tmp'
    with pytest.raises(BuildError, match='root'):
        ImageBuilder(runner=runner, temp_root=temp_root).build(make_recipe())
    assert not temp_root.exists() or list(temp_root.iterdir()) == []

    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    builder = ImageBuilder(temp_root=temp_root)
    with pytest.raises(BuildError, match='root'):
        builder.build(make_recipe())


def test_vm_only_recipe_is_refused_by_container_builder(tmp_path):
    runner = FakePodmanRunner()
    recipe = make_recipe(profile='security-lab', requires_vm=True, vm_only=True, runtime='kvm-vm')
    with pytest.raises(BuildError, match='VM-only'):
        ImageBuilder(runner=runner, temp_root=tmp_path).build(recipe)
    assert runner.calls == []


def test_real_runner_uses_argv_fake_podman_writes_iidfile(tmp_path):
    podman = write_fake_podman(tmp_path / 'fake-podman')
    runner = PodmanRunner(podman=str(podman), timeout=10, max_output_bytes=10000, geteuid=lambda: 1000)
    temp_root = tmp_path / 'tmp'
    result = ImageBuilder(runner=runner, timeout=10, temp_root=temp_root).build(make_recipe())

    assert result.image_id == IMAGE_ID
    logged = json.loads((tmp_path / 'fake-podman.argv.json').read_text())
    assert logged[:2] == ['build', '--pull=never']
    for flag in FIXED_BUILD_FLAGS:
        assert flag in logged
    assert '--network=none' in logged
    assert '--volume' in logged
    assert logged[logged.index('--volume') + 1].endswith(':/run/guardian/context:ro')
    assert '--iidfile' in logged
    assert all(isinstance(arg, str) for arg in logged)
    # Fake podman never saw a shell: arguments with spaces or metacharacters stay literal.
    assert list(temp_root.iterdir()) == []


def test_real_runner_unavailable_podman_fails_clearly(tmp_path):
    runner = PodmanRunner(podman=str(tmp_path / 'does-not-exist'), geteuid=lambda: 1000)
    with pytest.raises(BuildError, match='not available'):
        ImageBuilder(runner=runner, temp_root=tmp_path / 'tmp').build(make_recipe())


def test_real_runner_fake_podman_nonzero_output_cap_and_timeout(tmp_path):
    failing = write_fake_podman(tmp_path / 'failing-podman', exit_code=7)
    runner = PodmanRunner(podman=str(failing), timeout=5, geteuid=lambda: 1000)
    with pytest.raises(BuildError, match='exit code 7'):
        ImageBuilder(runner=runner, temp_root=tmp_path / 'tmp1').build(make_recipe())
    assert list((tmp_path / 'tmp1').iterdir()) == []

    noisy = write_fake_podman(tmp_path / 'noisy-podman', output_bytes=4096)
    runner = PodmanRunner(podman=str(noisy), timeout=5, max_output_bytes=128, geteuid=lambda: 1000)
    with pytest.raises(BuildError, match='output exceeded'):
        ImageBuilder(runner=runner, max_output_bytes=128, temp_root=tmp_path / 'tmp2').build(make_recipe())
    assert list((tmp_path / 'tmp2').iterdir()) == []

    slow = write_fake_podman(tmp_path / 'slow-podman', sleep_seconds=2.0)
    runner = PodmanRunner(podman=str(slow), timeout=0.2, geteuid=lambda: 1000)
    with pytest.raises(BuildError, match='time budget'):
        ImageBuilder(runner=runner, timeout=0.2, temp_root=tmp_path / 'tmp3').build(make_recipe())
    assert list((tmp_path / 'tmp3').iterdir()) == []
