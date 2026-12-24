from __future__ import annotations

import os

import pytest

from guardian_windows_supervisor.config import WindowsSupervisorConfig
from guardian_windows_supervisor.errors import ConfigError
from support import VALID_TOKEN, WS_ID, make_config


def test_valid_wsl2_configuration_and_env_aliases(tmp_path):
    token_file = tmp_path / 'token'
    token_file.write_text(VALID_TOKEN + '\n', encoding='utf-8')
    token_file.chmod(0o600)
    env = {
        'GUARDIAN_WINDOWS_SUPERVISOR_SERVER_URL': 'https://guardian.example',
        'GUARDIAN_WINDOWS_SUPERVISOR_WORKSPACE': WS_ID,
        'GUARDIAN_WINDOWS_SUPERVISOR_STATE_DIR': str(tmp_path / 'state'),
        'GUARDIAN_WINDOWS_SUPERVISOR_WORKSPACES_ROOT': str(tmp_path / 'workspaces'),
        'GUARDIAN_WINDOWS_SUPERVISOR_BACKEND': 'wsl2',
        'GUARDIAN_WINDOWS_SUPERVISOR_WSL_DISTRO': 'Guardian-Ubuntu',
        'GUARDIAN_WINDOWS_SUPERVISOR_POLL_INTERVAL': '1.5',
        'GUARDIAN_WINDOWS_SUPERVISOR_LOG_LEVEL': 'debug',
    }
    config = WindowsSupervisorConfig.from_values(token_file=str(token_file), env=env)
    assert config.server_url == 'https://guardian.example'
    assert config.workspace_public_id == WS_ID
    assert config.token == VALID_TOKEN
    assert config.backend == 'wsl2'
    assert config.wsl_distro == 'Guardian-Ubuntu'
    assert config.poll_interval == 1.5
    assert config.log_level == 'DEBUG'
    assert config.state_dir == tmp_path / 'state'
    assert config.workspaces_root == tmp_path / 'workspaces'
    assert config.images_file == tmp_path / 'state' / 'images.json'

    alias_env = {
        'GUARDIAN_SUPERVISOR_SERVER_URL': 'http://127.0.0.1:5000',
        'GUARDIAN_WORKSPACE_ID': WS_ID,
        'GUARDIAN_SUPERVISOR_STATE_DIR': str(tmp_path / 'state2'),
        'GUARDIAN_SUPERVISOR_WORKSPACES_ROOT': str(tmp_path / 'workspaces2'),
        'GUARDIAN_SUPERVISOR_BACKEND': 'wsl2',
        'GUARDIAN_SUPERVISOR_WSL_DISTRO': 'Ubuntu',
        'GUARDIAN_SUPERVISOR_TOKEN': VALID_TOKEN,
    }
    alias_config = WindowsSupervisorConfig.from_values(env=alias_env)
    assert alias_config.workspace_public_id == WS_ID
    assert alias_config.token == VALID_TOKEN
    assert alias_config.backend == 'wsl2'


def test_hyperv_configuration_accepts_windows_paths_on_linux(tmp_path):
    config = WindowsSupervisorConfig(
        server_url='https://guardian.example',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=r'C:\ProgramData\Guardian\State',
        workspaces_root=r'D:\Guardian\Workspaces',
        backend='hyperv',
        vm_image_path=r'C:\ProgramData\Guardian\Images\base.vhdx',
    )
    assert str(config.state_dir) == r'C:\ProgramData\Guardian\State'
    assert str(config.workspaces_root) == r'D:\Guardian\Workspaces'
    assert str(config.vm_image_path) == r'C:\ProgramData\Guardian\Images\base.vhdx'
    assert config.hyperv_switch == ''
    assert config.wsl_distro == ''


def test_hyperv_requires_existing_vhdx_image(tmp_path):
    base = tmp_path / 'base.vhdx'
    base.write_bytes(b'vhdx')
    config = make_config(tmp_path, backend='hyperv', vm_image_path=base)
    assert config.backend == 'hyperv'
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='hyperv', vm_image_path=tmp_path / 'missing.vhdx')
    not_vhdx = tmp_path / 'base.vhd'
    not_vhdx.write_bytes(b'vhd')
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='hyperv', vm_image_path=not_vhdx)
    link = tmp_path / 'link.vhdx'
    os.symlink(base, link)
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='hyperv', vm_image_path=link)
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='hyperv', vm_image_path=None)
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='hyperv', vm_image_path=base, wsl_distro='Ubuntu')


def test_backend_and_switch_validation(tmp_path):
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='docker')
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='wsl2', wsl_distro='')
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='wsl2', wsl_distro='bad distro')
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='wsl2', hyperv_switch='Default Switch')
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='wsl2', vm_image_path=tmp_path / 'base.vhdx')
    with pytest.raises(ConfigError):
        make_config(tmp_path, backend='wsl2', wsl_podman_path='podman')


def test_path_validation_and_overlap(tmp_path):
    with pytest.raises(ConfigError):
        make_config(tmp_path, state_dir='relative/state')
    with pytest.raises(ConfigError):
        make_config(tmp_path, workspaces_root=r'\\server\share\workspaces')
    with pytest.raises(ConfigError):
        make_config(tmp_path, state_dir=tmp_path / 'same', workspaces_root=tmp_path / 'same')
    with pytest.raises(ConfigError):
        make_config(tmp_path, state_dir=tmp_path / 'root', workspaces_root=tmp_path / 'root' / 'nested')
    with pytest.raises(ConfigError):
        make_config(tmp_path, state_dir=tmp_path / 'nested' / 'state', workspaces_root=tmp_path / 'nested')
    separate = WindowsSupervisorConfig(
        server_url='https://guardian.example',
        workspace_public_id=WS_ID,
        token=VALID_TOKEN,
        state_dir=r'C:\ProgramData\Guardian\State',
        workspaces_root='D:\\Guardian',
        backend='wsl2',
        wsl_distro='Ubuntu',
    )
    assert str(separate.workspaces_root) == r'D:\Guardian'
    with pytest.raises(ConfigError):
        WindowsSupervisorConfig(
            server_url='https://guardian.example',
            workspace_public_id=WS_ID,
            token=VALID_TOKEN,
            state_dir=r'C:\ProgramData\Guardian',
            workspaces_root=r'c:\programdata\guardian\Workspaces',
            backend='wsl2',
            wsl_distro='Ubuntu',
        )


def test_token_and_token_file_checks(tmp_path):
    for bad in ('not-a-token', 'gws_sup_short', 'x' * 300):
        with pytest.raises(ConfigError):
            make_config(tmp_path, token=bad)
    token_file = tmp_path / 'token'
    token_file.write_text(VALID_TOKEN, encoding='utf-8')
    token_file.chmod(0o644)
    common = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'state_dir': tmp_path / 'state',
        'workspaces_root': tmp_path / 'workspaces',
        'backend': 'wsl2',
        'wsl_distro': 'Ubuntu',
        'env': {},
    }
    with pytest.raises(ConfigError):
        WindowsSupervisorConfig.from_values(token_file=str(token_file), **common)
    token_file.chmod(0o600)
    assert WindowsSupervisorConfig.from_values(
        token_file=str(token_file), **common,
    ).token == VALID_TOKEN
    link = tmp_path / 'token-link'
    os.symlink(token_file, link)
    with pytest.raises(ConfigError):
        WindowsSupervisorConfig.from_values(token_file=str(link), **common)


def test_server_url_private_directories_and_poll_interval(tmp_path):
    with pytest.raises(ConfigError):
        make_config(tmp_path, server_url='http://192.0.2.10:5000')
    assert make_config(tmp_path, server_url='https://guardian.example').server_url == 'https://guardian.example'
    with pytest.raises(ConfigError):
        make_config(tmp_path, workspace_public_id='bad id')
    with pytest.raises(ConfigError):
        make_config(tmp_path, poll_interval=0.01)
    with pytest.raises(ConfigError):
        make_config(tmp_path, log_level='TRACE')

    state_dir = tmp_path / 'state'
    state_dir.mkdir(mode=0o755)
    state_dir.chmod(0o755)
    with pytest.raises(ConfigError):
        make_config(tmp_path, state_dir=state_dir)
    state_dir.chmod(0o700)

    root = tmp_path / 'workspaces'
    root.mkdir(mode=0o755)
    root.chmod(0o775)
    with pytest.raises(ConfigError):
        make_config(tmp_path, workspaces_root=root)
    root.chmod(0o750)
    assert make_config(tmp_path, workspaces_root=root).workspaces_root == root
