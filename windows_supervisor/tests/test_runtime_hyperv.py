from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from guardian_windows_supervisor import runtime as runtime_module
from guardian_windows_supervisor.errors import BoundaryError, RuntimeFailure
from guardian_windows_supervisor.runtime import (
    HyperVRuntime,
    WorkspaceSpec,
    build_hyperv_command,
    refuse_forbidden_runtime_options,
)
from support import WS_ID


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


def make_hyperv(tmp_path, runner, **kwargs):
    base = tmp_path / 'base.vhdx'
    if not base.exists():
        base.write_bytes(b'fake-hyperv-base')
    root = tmp_path / 'workspaces'
    runtime = HyperVRuntime(base, root, runner=runner, **kwargs)
    return runtime, base, root


def make_spec(tmp_path, **overrides):
    ws = tmp_path / 'workspaces' / WS_ID
    project = ws / 'project'
    env_dir = ws / 'env'
    project.mkdir(parents=True, exist_ok=True)
    env_dir.mkdir(parents=True, exist_ok=True)
    values = {
        'public_id': WS_ID,
        'project_dir': str(project),
        'env_dir': str(env_dir),
        'cpu_cores': 2,
        'memory_mb': 2048,
        'image_id': None,
    }
    values.update(overrides)
    return WorkspaceSpec(**values)


def test_hyperv_script_is_fixed_and_has_no_network_or_passthrough_cmdlets():
    script = Path(runtime_module.__file__).resolve().parent / 'scripts' / 'hyperv_control.ps1'
    assert script.is_file()
    text = script.read_text(encoding='utf-8')
    for forbidden in (
        'Invoke-Expression',
        'New-VMSwitch',
        'Add-VMNetworkAdapter',
        'Connect-VMNetworkAdapter',
        'Set-VMNetworkAdapter',
        'Add-VMGpuPartitionAdapter',
        'Add-VMHostAssignableDevice',
        'Start-Process',
        '-SwitchName',
    ):
        assert forbidden not in text
    lowered = text.lower()
    assert 'iex ' not in lowered
    assert 'invoke-expression' not in lowered
    for required in (
        'ValidateSet',
        'Suspend-VM',
        'Resume-VM',
        'Stop-VM',
        'Remove-VM',
        'New-VHD',
        '-Differencing',
        'Remove-VMNetworkAdapter',
        'Assert-NoNetworkAdapter',
        'Get-VMNetworkAdapter',
        'Start-VM',
        'New-VM',
    ):
        assert required in text
    assert 'New-VM' in text
    # New-VM is never passed a switch argument.
    for line in text.splitlines():
        if 'New-VM ' in line:
            assert '-SwitchName' not in line


def test_hyperv_commands_are_fixed_argv_lists_without_command_strings(tmp_path):
    base = tmp_path / 'base.vhdx'
    base.write_bytes(b'vhdx')
    diff = tmp_path / 'workspaces' / WS_ID / 'hyperv' / f'guardian-ws-{WS_ID}.vhdx'
    script = Path(runtime_module.__file__).resolve().parent / 'scripts' / 'hyperv_control.ps1'
    status = build_hyperv_command('Status', vm_name=f'guardian-ws-{WS_ID}', script_path=script)
    assert status[:8] == [
        'powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive',
        '-ExecutionPolicy', 'Bypass', '-File', str(script),
    ]
    assert '-Command' not in status
    assert status[status.index('-Action') + 1] == 'Status'
    assert status[status.index('-VmName') + 1] == f'guardian-ws-{WS_ID}'
    assert set(status) >= {'-NoProfile', '-NonInteractive', '-File'}

    launch = build_hyperv_command(
        'Launch',
        vm_name=f'guardian-ws-{WS_ID}',
        script_path=script,
        base_image_path=base,
        diff_disk_path=diff,
        cpu_cores=2,
        memory_mb=4096,
    )
    assert launch[launch.index('-Action') + 1] == 'Launch'
    assert launch[launch.index('-BaseImagePath') + 1] == str(base)
    assert launch[launch.index('-DiffDiskPath') + 1] == str(diff)
    assert launch[launch.index('-CpuCores') + 1] == '2'
    assert launch[launch.index('-MemoryMb') + 1] == '4096'
    assert all(isinstance(token, str) for token in launch)

    remove = build_hyperv_command(
        'Remove',
        vm_name=f'guardian-ws-{WS_ID}',
        script_path=script,
        base_image_path=base,
        diff_disk_path=diff,
    )
    assert remove[remove.index('-Action') + 1] == 'Remove'
    assert '-CpuCores' not in remove

    pause = build_hyperv_command('Pause', vm_name=f'guardian-ws-{WS_ID}', script_path=script)
    assert '-BaseImagePath' not in pause
    assert pause[-4:] == ['-Action', 'Pause', '-VmName', f'guardian-ws-{WS_ID}']

    with pytest.raises(BoundaryError):
        build_hyperv_command('RunCommand', vm_name=f'guardian-ws-{WS_ID}', script_path=script)
    with pytest.raises(BoundaryError):
        build_hyperv_command('Pause', vm_name='guardian-ws-ws_bad;Remove-VM', script_path=script)
    with pytest.raises(BoundaryError):
        build_hyperv_command(
            'Launch', vm_name=f'guardian-ws-{WS_ID}', script_path=script,
            base_image_path=base, diff_disk_path=base, cpu_cores=2, memory_mb=2048,
        )
    with pytest.raises(BoundaryError):
        build_hyperv_command(
            'Launch', vm_name=f'guardian-ws-{WS_ID}', script_path=script,
            base_image_path=base, diff_disk_path=diff.with_suffix('.vhd'),
            cpu_cores=2, memory_mb=2048,
        )
    with pytest.raises(BoundaryError):
        build_hyperv_command(
            'Launch', vm_name=f'guardian-ws-{WS_ID}', script_path=script,
            base_image_path=base, diff_disk_path=diff, cpu_cores=9, memory_mb=2048,
        )
    with pytest.raises(BoundaryError):
        build_hyperv_command(
            'Launch', vm_name=f'guardian-ws-{WS_ID}', script_path=script,
            base_image_path=base, diff_disk_path=diff, cpu_cores=2, memory_mb=64,
        )


def test_hyperv_constructor_refuses_network_switch_gpu_usb_and_bad_base(tmp_path):
    base = tmp_path / 'base.vhdx'
    base.write_bytes(b'vhdx')
    root = tmp_path / 'workspaces'
    for kwargs in (
        {'hyperv_switch': 'Default Switch'},
        {'gpu': True},
        {'usb': True},
        {'privileged': True},
        {'host_mounts': ['/etc:/etc']},
    ):
        with pytest.raises(BoundaryError):
            HyperVRuntime(base, root, **kwargs)
    with pytest.raises(RuntimeFailure):
        HyperVRuntime(tmp_path / 'missing.vhdx', root)
    with pytest.raises(BoundaryError):
        HyperVRuntime(tmp_path / 'base.vhd', root)
    with pytest.raises(RuntimeFailure):
        HyperVRuntime(base, root, script_path=tmp_path / 'missing.ps1')


def test_hyperv_status_mapping_and_lifecycle_argv(tmp_path):
    responses = {'state': 'missing'}

    def responder(argv):
        action = argv[argv.index('-Action') + 1]
        if action == 'Status':
            return Result(0, responses['state'] + '\n')
        if action == 'Launch':
            return Result(0, 'running\n')
        if action in {'Pause'}:
            return Result(0, 'paused\n')
        if action in {'Unpause'}:
            return Result(0, 'running\n')
        if action == 'Stop':
            return Result(0, 'stopped\n')
        if action == 'Remove':
            return Result(0, 'removed\n')
        return Result(1, '', 'unexpected')

    runner = RecordingRunner(responder)
    runtime, base, root = make_hyperv(tmp_path, runner, env={
        'PATH': 'C:\\Windows\\System32',
        'SystemRoot': 'C:\\Windows',
        'GUARDIAN_WORKSPACE_TOKEN': 'secret-token',
        'GUARDIAN_WINDOWS_SUPERVISOR_TOKEN': 'another-secret',
    })
    public_id = WS_ID
    runtime_script = runtime.script_path
    assert runtime.status(public_id) is None
    responses['state'] = 'running'
    assert runtime.status(public_id) == 'running'
    responses['state'] = 'paused'
    assert runtime.status(public_id) == 'paused'
    responses['state'] = 'off'
    assert runtime.status(public_id) == 'stopped'
    responses['state'] = 'weird-state'
    with pytest.raises(RuntimeFailure):
        runtime.status(public_id)

    spec = make_spec(tmp_path)
    diff = root / public_id / 'hyperv' / f'guardian-ws-{public_id}.vhdx'
    responses['state'] = 'off'
    runner.calls.clear()
    runtime.launch(spec)
    assert len(runner.calls) == 1
    launch_call = runner.calls[0]
    argv = launch_call['argv']
    assert argv[argv.index('-Action') + 1] == 'Launch'
    assert argv[argv.index('-VmName') + 1] == f'guardian-ws-{public_id}'
    assert argv[argv.index('-BaseImagePath') + 1] == str(base)
    assert argv[argv.index('-DiffDiskPath') + 1] == str(diff)
    assert argv[argv.index('-CpuCores') + 1] == '2'
    assert argv[argv.index('-MemoryMb') + 1] == '2048'
    assert argv[7] == str(runtime_script)
    assert 'GUARDIAN_WORKSPACE_TOKEN' not in launch_call['env']
    assert 'GUARDIAN_WINDOWS_SUPERVISOR_TOKEN' not in launch_call['env']
    assert not any('secret' in value for value in launch_call['env'].values())
    assert diff.parent.is_dir()
    assert diff not in (base,)
    assert all(isinstance(token, str) for token in argv)
    assert 'Invoke-Expression' not in ' '.join(argv)

    runner.calls.clear()
    runtime.pause(public_id)
    assert runner.calls[-1]['argv'][runner.calls[-1]['argv'].index('-Action') + 1] == 'Pause'
    runtime.unpause(public_id)
    assert runner.calls[-1]['argv'][runner.calls[-1]['argv'].index('-Action') + 1] == 'Unpause'

    responses['state'] = 'running'
    runner.calls.clear()
    runtime.stop(public_id)
    assert runner.calls[-1]['argv'][runner.calls[-1]['argv'].index('-Action') + 1] == 'Stop'
    responses['state'] = 'off'
    runner.calls.clear()
    runtime.stop(public_id)
    assert len(runner.calls) == 1
    assert runner.calls[0]['argv'][runner.calls[0]['argv'].index('-Action') + 1] == 'Status'

    # Remove cleans the differencing disk and empty hyperv directory via the
    # fixed Remove action and the post-success local cleanup.
    diff.parent.mkdir(parents=True, exist_ok=True)
    diff.write_bytes(b'diff')
    responses['state'] = 'running'
    runner.calls.clear()
    assert runtime.remove(public_id) is True
    assert runner.calls[-1]['argv'][runner.calls[-1]['argv'].index('-Action') + 1] == 'Remove'
    assert not diff.exists()
    assert not diff.parent.exists()

    responses['state'] = 'missing'
    runner.calls.clear()
    assert runtime.remove(public_id, missing_ok=True) is False
    assert len(runner.calls) == 2  # Status + Remove cleanup command


def test_hyperv_remove_failure_and_unpause_states(tmp_path):
    def responder(argv):
        action = argv[argv.index('-Action') + 1]
        if action == 'Status':
            return Result(0, 'running\n')
        if action == 'Remove':
            return Result(1, '', 'remove failed')
        return Result(0, 'ok\n')

    runner = RecordingRunner(responder)
    runtime, _base, root = make_hyperv(tmp_path, runner)
    with pytest.raises(RuntimeFailure):
        runtime.remove(WS_ID)
    assert runtime.remove(WS_ID, missing_ok=True) is False
    assert runner.calls[-1]['argv'][runner.calls[-1]['argv'].index('-Action') + 1] == 'Remove'


def test_hyperv_runtime_refuses_second_network_switch_option_path():
    with pytest.raises(BoundaryError):
        refuse_forbidden_runtime_options(network_switch='Default Switch')
    with pytest.raises(BoundaryError):
        refuse_forbidden_runtime_options(gpu=True)
    with pytest.raises(BoundaryError):
        refuse_forbidden_runtime_options(usb=True)
    with pytest.raises(BoundaryError):
        refuse_forbidden_runtime_options(privileged=True)
