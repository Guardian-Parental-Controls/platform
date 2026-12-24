from __future__ import annotations

import json

import pytest

from guardian_windows_supervisor.cli import ProcessLock, build_parser, main
from guardian_windows_supervisor.errors import ConfigError
from support import VALID_TOKEN, WS_ID, make_bootstrap


def test_process_lock_allows_only_one_instance(tmp_path):
    with ProcessLock(tmp_path):
        with pytest.raises(ConfigError):
            with ProcessLock(tmp_path):
                pass
    with ProcessLock(tmp_path):
        pass


def test_cli_help_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['--help'])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert 'Guardian child workspace' in output
    for flag in (
        '--server-url', '--workspace', '--token-file', '--state-dir',
        '--workspaces-root', '--backend', '--wsl-distro', '--vm-image',
        '--control-trusted-keys', '--poll-interval', '--once',
    ):
        assert flag in output


def test_cli_requires_valid_configuration(monkeypatch, capsys):
    for key in list(__import__('os').environ):
        if key.startswith('GUARDIAN_'):
            monkeypatch.delenv(key, raising=False)
    assert main(['--once']) == 2
    assert 'Configuration error' in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        main(['--backend', 'docker', '--once'])
    assert exc.value.code == 2


def test_cli_parser_parses_backend_flags():
    parser = build_parser()
    args = parser.parse_args([
        '--server-url', 'https://guardian.example',
        '--workspace', WS_ID,
        '--token-file', '/tmp/token',
        '--state-dir', '/tmp/state',
        '--workspaces-root', '/tmp/workspaces',
        '--backend', 'hyperv',
        '--vm-image', '/tmp/base.vhdx',
        '--control-trusted-keys', '/tmp/control.json',
        '--poll-interval', '3.5',
        '--once',
    ])
    assert args.backend == 'hyperv'
    assert args.vm_image == '/tmp/base.vhdx'
    assert args.control_trusted_keys == '/tmp/control.json'
    assert args.poll_interval == '3.5'
    assert args.once is True
    wsl_args = parser.parse_args(['--backend', 'wsl2', '--wsl-distro', 'Ubuntu'])
    assert wsl_args.backend == 'wsl2'
    assert wsl_args.wsl_distro == 'Ubuntu'


def test_cli_once_prints_json_and_uses_wsl_configuration(tmp_path, monkeypatch, capsys):
    token_file = tmp_path / 'token'
    token_file.write_text(VALID_TOKEN + '\n', encoding='utf-8')
    token_file.chmod(0o600)
    captured = {}

    class FakeSupervisor:
        def __init__(self, config):
            captured['config'] = config

        def tick(self):
            return {'state': 'running', 'detail': 'Workspace started.', 'reported': True, 'flushed_events': 2}

        def run_forever(self, **kwargs):
            raise AssertionError('run_forever should not be called with --once')

    monkeypatch.setattr('guardian_windows_supervisor.cli.WorkspaceSupervisor', FakeSupervisor)
    code = main([
        '--server-url', 'http://127.0.0.1:5000',
        '--workspace', WS_ID,
        '--token-file', str(token_file),
        '--state-dir', str(tmp_path / 'state'),
        '--workspaces-root', str(tmp_path / 'workspaces'),
        '--backend', 'wsl2',
        '--wsl-distro', 'GuardianUbuntu',
        '--poll-interval', '1.0',
        '--once',
    ])
    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed['state'] == 'running'
    config = captured['config']
    assert config.backend == 'wsl2'
    assert config.wsl_distro == 'GuardianUbuntu'
    assert config.workspace_public_id == WS_ID
    assert config.poll_interval == 1.0


def test_cli_once_hyperv_configuration_and_rejects_network_switch(tmp_path, monkeypatch, capsys):
    token_file = tmp_path / 'token'
    token_file.write_text(VALID_TOKEN, encoding='utf-8')
    token_file.chmod(0o600)
    base = tmp_path / 'base.vhdx'
    base.write_bytes(b'vhdx')
    captured = {}

    class FakeSupervisor:
        def __init__(self, config):
            captured['config'] = config

        def tick(self):
            return {'state': 'running', 'detail': 'ok', 'reported': True, 'flushed_events': 0}

    monkeypatch.setattr('guardian_windows_supervisor.cli.WorkspaceSupervisor', FakeSupervisor)
    code = main([
        '--server-url', 'http://127.0.0.1:5000',
        '--workspace', WS_ID,
        '--token-file', str(token_file),
        '--state-dir', str(tmp_path / 'state'),
        '--workspaces-root', str(tmp_path / 'workspaces'),
        '--backend', 'hyperv',
        '--vm-image', str(base),
        '--once',
    ])
    assert code == 0
    assert captured['config'].backend == 'hyperv'
    assert str(captured['config'].vm_image_path) == str(base)
    capsys.readouterr()

    code = main([
        '--server-url', 'http://127.0.0.1:5000',
        '--workspace', WS_ID,
        '--token-file', str(token_file),
        '--state-dir', str(tmp_path / 'state2'),
        '--workspaces-root', str(tmp_path / 'workspaces2'),
        '--backend', 'hyperv',
        '--vm-image', str(base),
        '--hyperv-switch', 'Default Switch',
        '--once',
    ])
    assert code == 2
    assert 'hyperv_switch' in capsys.readouterr().err
