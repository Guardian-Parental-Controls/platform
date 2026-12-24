from __future__ import annotations

from dataclasses import dataclass

import pytest

from guardian_windows_supervisor.errors import BoundaryError, RuntimeFailure
from guardian_windows_supervisor.runtime import (
    PIDS_LIMIT,
    WorkspaceSpec,
    Wsl2Runtime,
    build_wsl_podman_run_args,
    build_wsl_run_argv,
    refuse_forbidden_flags,
    refuse_forbidden_runtime_options,
    sanitize_environment,
    validate_hardened_wsl_run_args,
    workspace_name,
)
from support import IMAGE


@dataclass
class Result:
    returncode: int = 0
    stdout: str = ''
    stderr: str = ''


class RecordingRunner:
    def __init__(self, responder=None):
        self.calls = []
        self.responder = responder or (lambda argv: Result())

    def __call__(self, argv, *, env, timeout):
        assert isinstance(argv, list)
        self.calls.append({'argv': argv, 'env': env, 'timeout': timeout})
        return self.responder(argv)


def make_spec(tmp_path, **overrides):
    project = tmp_path / 'workspaces' / 'ws_abcdefghijklmnop' / 'project'
    env_dir = tmp_path / 'workspaces' / 'ws_abcdefghijklmnop' / 'env'
    project.mkdir(parents=True, exist_ok=True)
    env_dir.mkdir(parents=True, exist_ok=True)
    values = {
        'public_id': 'ws_abcdefghijklmnop',
        'project_dir': str(project),
        'env_dir': str(env_dir),
        'cpu_cores': 2,
        'memory_mb': 2048,
        'image_id': IMAGE,
    }
    values.update(overrides)
    return WorkspaceSpec(**values)


def test_wsl2_launch_argv_is_fixed_hardened_and_injection_safe(tmp_path):
    spec = make_spec(tmp_path)
    runner = RecordingRunner(lambda argv: Result(0, 'container-id\n' if 'run' in argv else '', ''))
    runtime = Wsl2Runtime('GuardianUbuntu', runner=runner, env={
        'PATH': 'C:\\Windows\\System32',
        'SystemRoot': 'C:\\Windows',
        'GUARDIAN_WORKSPACE_TOKEN': 'gws_sup_secretsecretsecret',
        'GUARDIAN_WINDOWS_SUPERVISOR_TOKEN': 'another-secret',
        'AWS_SECRET_ACCESS_KEY': 'do-not-leak',
        'WSLENV': 'GUARDIAN_WORKSPACE_TOKEN',
    })
    argv = runtime.build_run_args(spec)
    assert argv[:4] == ['wsl.exe', '-d', 'GuardianUbuntu', '--']
    assert argv[4] == '/usr/bin/podman'
    assert argv[5] == 'run'
    for required in (
        '--detach', '--pull=never', '--restart=no', '--userns=keep-id',
        '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
        '--security-opt=seccomp=default', '--network=none',
    ):
        assert required in argv
    assert '--privileged' not in argv
    assert '--device' not in argv
    assert '--gpus' not in argv
    assert '--mount' not in argv
    assert '--publish' not in argv
    assert argv.count('--network=none') == 1
    assert '--name' in argv and argv[argv.index('--name') + 1] == workspace_name(spec.public_id)
    assert argv[argv.index('--pids-limit') + 1] == str(PIDS_LIMIT)
    assert argv[argv.index('--memory') + 1] == '2048m'
    assert argv[argv.index('--memory-swap') + 1] == '2048m'
    assert argv[argv.index('--cpus') + 1] == '2'
    volumes = [argv[i + 1] for i, token in enumerate(argv) if token == '--volume']
    assert len(volumes) == 2
    assert volumes[0].endswith(':/workspace/project:rw')
    assert volumes[1].endswith(':/workspace/env:rw')
    assert volumes[0].split(':')[0] == str(tmp_path / 'workspaces' / 'ws_abcdefghijklmnop' / 'project')
    assert argv[-1] == IMAGE
    assert validate_hardened_wsl_run_args(argv) is True
    assert runner.calls == []

    runtime.launch(spec)
    assert len(runner.calls) == 2
    assert runner.calls[0]['argv'] == [
        'wsl.exe', '-d', 'GuardianUbuntu', '--', '/usr/bin/podman',
        'rm', '--force', 'guardian-ws-ws_abcdefghijklmnop',
    ]
    assert runner.calls[1]['argv'] == argv
    for call in runner.calls:
        assert isinstance(call['argv'], list)
        assert 'GUARDIAN_WORKSPACE_TOKEN' not in call['env']
        assert 'GUARDIAN_WINDOWS_SUPERVISOR_TOKEN' not in call['env']
        assert 'AWS_SECRET_ACCESS_KEY' not in call['env']
        assert 'WSLENV' not in call['env']
        assert call['env']['WSL_UTF8'] == '1'
        assert call['env']['PATH'] == 'C:\\Windows\\System32'
        assert not any(value == 'gws_sup_secretsecretsecret' for value in call['env'].values())


def test_wsl2_windows_host_paths_are_translated_only_for_project_and_env():
    spec = WorkspaceSpec(
        public_id='ws_abcdefghijklmnop',
        project_dir=r'C:\Guardian\Workspaces\ws_abcdefghijklmnop\project',
        env_dir=r'D:\Guardian\Workspaces\ws_abcdefghijklmnop\env',
        cpu_cores=1,
        memory_mb=512,
        image_id=IMAGE,
    )
    argv = build_wsl_run_argv(spec, wsl_distro='GuardianUbuntu')
    volumes = [argv[i + 1] for i, token in enumerate(argv) if token == '--volume']
    assert volumes == [
        '/mnt/c/Guardian/Workspaces/ws_abcdefghijklmnop/project:/workspace/project:rw',
        '/mnt/d/Guardian/Workspaces/ws_abcdefghijklmnop/env:/workspace/env:rw',
    ]
    assert validate_hardened_wsl_run_args(argv) is True


def test_runtime_flag_and_option_contracts_refuse_escape_hatches(tmp_path):
    for kwargs in (
        {'privileged': True},
        {'host_mounts': ['/etc:/host']},
        {'host_mounts': '/etc:/host'},
        {'network_switch': 'Default Switch'},
        {'gpu': True},
        {'usb': True},
    ):
        with pytest.raises(BoundaryError):
            refuse_forbidden_runtime_options(**kwargs)
    refuse_forbidden_runtime_options(privileged=False, host_mounts=None, network_switch='', gpu=False, usb=False)

    for flags in (
        ['--privileged'],
        ['--privileged=true'],
        ['--network=host'],
        ['--network', 'bridge'],
        ['--device', '/dev/kvm'],
        ['--gpus', 'all'],
        ['--mount', 'type=bind,source=/etc,target=/host'],
        ['--volume', '/:/workspace/project:rw'],
        ['--volume', '/tmp/x:/host:rw'],
        ['--publish', '8080:8080'],
        ['-p', '8080:8080'],
        ['--cap-add=ALL'],
        ['--security-opt', 'seccomp=unconfined'],
        ['--env', 'TOKEN=x'],
        ['--user=root'],
    ):
        with pytest.raises(BoundaryError):
            refuse_forbidden_flags(flags)
    refuse_forbidden_flags([
        '--network=none',
        '--volume', f'{tmp_path}/project:/workspace/project:rw',
        '--volume', f'{tmp_path}/env:/workspace/env:rw',
    ])


def test_hardened_argv_validation_detects_tampering(tmp_path):
    spec = make_spec(tmp_path)
    argv = build_wsl_run_argv(spec, wsl_distro='GuardianUbuntu')
    assert validate_hardened_wsl_run_args(argv) is True

    missing_network = [token for token in argv if token != '--network=none']
    with pytest.raises(BoundaryError):
        validate_hardened_wsl_run_args(missing_network)

    privileged = argv + ['--privileged']
    with pytest.raises(BoundaryError):
        validate_hardened_wsl_run_args(privileged)

    host_network = [token.replace('--network=none', '--network=host') if token == '--network=none' else token for token in argv]
    with pytest.raises(BoundaryError):
        validate_hardened_wsl_run_args(host_network)

    unpinned = list(argv)
    unpinned[-1] = 'python:latest'
    with pytest.raises(BoundaryError):
        validate_hardened_wsl_run_args(unpinned)

    extra_volume = []
    for index, token in enumerate(argv):
        extra_volume.append(token)
        if token == '--volume' and index + 1 < len(argv) and '/workspace/env' in argv[index + 1]:
            extra_volume.extend(['--volume', '/etc:/workspace/host:rw'])
    with pytest.raises(BoundaryError):
        validate_hardened_wsl_run_args(extra_volume)


def test_workspace_spec_and_runtime_input_validation(tmp_path):
    project = tmp_path / 'project'
    env_dir = tmp_path / 'env'
    project.mkdir()
    env_dir.mkdir()
    for kwargs in (
        {'project_dir': 'relative'},
        {'project_dir': '/', 'env_dir': str(env_dir)},
        {'project_dir': str(project), 'env_dir': str(project)},
        {'project_dir': str(project) + ',bad', 'env_dir': str(env_dir)},
        {'cpu_cores': 5},
        {'cpu_cores': True},
        {'memory_mb': 128},
        {'memory_mb': 9000},
        {'image_id': 'docker.io/library/python:latest'},
        {'public_id': 'ws_short'},
        {'public_id': 'ws_abcdefghijklmnop;calc'},
    ):
        values = {
            'public_id': 'ws_abcdefghijklmnop',
            'project_dir': str(project),
            'env_dir': str(env_dir),
            'cpu_cores': 2,
            'memory_mb': 1024,
            'image_id': IMAGE,
        }
        values.update(kwargs)
        with pytest.raises(BoundaryError):
            WorkspaceSpec(**values)
    spec = make_spec(tmp_path)
    spec_without_image = WorkspaceSpec(
        public_id=spec.public_id,
        project_dir=spec.project_dir,
        env_dir=spec.env_dir,
        cpu_cores=2,
        memory_mb=1024,
        image_id=None,
    )
    with pytest.raises(BoundaryError):
        build_wsl_podman_run_args(spec_without_image)
    with pytest.raises(BoundaryError):
        Wsl2Runtime('bad distro')
    with pytest.raises(BoundaryError):
        workspace_name('../escape')


def test_wsl2_lifecycle_and_status_mapping(tmp_path):
    class StatefulRunner:
        def __init__(self):
            self.calls = []
            self.exists = True
            self.state = 'running'
            self.remove_ok = True

        def __call__(self, argv, *, env, timeout):
            self.calls.append(argv)
            if 'container' in argv and 'exists' in argv:
                return Result(0 if self.exists else 1)
            if 'inspect' in argv:
                return Result(0, self.state + '\n')
            if 'rm' in argv:
                return Result(0 if self.remove_ok else 1, '', '' if self.remove_ok else 'no such container')
            if 'run' in argv:
                return Result(0, 'abc123\n')
            return Result(0)

    runner = StatefulRunner()
    runtime = Wsl2Runtime('GuardianUbuntu', runner=runner)
    public_id = 'ws_abcdefghijklmnop'
    assert runtime.status(public_id) == 'running'
    runner.state = 'paused'
    assert runtime.status(public_id) == 'paused'
    runner.state = 'exited'
    assert runtime.status(public_id) == 'stopped'
    runner.exists = False
    assert runtime.status(public_id) is None
    runner.exists = True
    runner.state = 'paused'
    runtime.pause(public_id)
    assert runner.calls[-1][-2:] == ['pause', 'guardian-ws-ws_abcdefghijklmnop']
    runtime.unpause(public_id)
    assert 'unpause' in runner.calls[-1]
    runner.calls.clear()
    runtime.stop(public_id)
    assert any('unpause' in call for call in runner.calls)
    assert any('stop' in call and '--time' in call for call in runner.calls)
    runner.calls.clear()
    runtime.stop(public_id)
    assert any('stop' in call for call in runner.calls)
    runner.exists = False
    runner.calls.clear()
    runtime.stop(public_id)
    assert len(runner.calls) == 1
    assert 'container' in runner.calls[0]

    assert runtime.remove(public_id, missing_ok=True) is True
    runner.remove_ok = False
    assert runtime.remove(public_id, missing_ok=True) is False
    with pytest.raises(RuntimeFailure):
        runtime.remove(public_id, missing_ok=False)


def test_wsl2_sanitized_environment_drops_everything_unknown():
    env = sanitize_environment({
        'PATH': '/usr/bin',
        'SystemRoot': 'C:\\Windows',
        'GUARDIAN_WORKSPACE_TOKEN': 'secret',
        'GUARDIAN_ANYTHING': 'secret',
        'SSH_AUTH_SOCK': '/tmp/agent.sock',
    })
    assert env == {'PATH': '/usr/bin', 'SystemRoot': 'C:\\Windows'}
