import pytest

from guardian_supervisor.cli import ProcessLock, main
from guardian_supervisor.errors import ConfigError


def test_process_lock_allows_only_one_instance(tmp_path):
    with ProcessLock(tmp_path):
        with pytest.raises(ConfigError):
            with ProcessLock(tmp_path):
                pass
    with ProcessLock(tmp_path):
        pass


def test_cli_requires_valid_configuration(monkeypatch, capsys):
    for key in (
        'GUARDIAN_SUPERVISOR_SERVER_URL', 'GUARDIAN_WORKSPACE_ID', 'GUARDIAN_WORKSPACE_TOKEN',
        'GUARDIAN_WORKSPACE_TOKEN_FILE', 'GUARDIAN_SUPERVISOR_STATE_DIR',
        'GUARDIAN_SUPERVISOR_WORKSPACES_ROOT', 'GUARDIAN_SUPERVISOR_IMAGES_FILE',
    ):
        monkeypatch.delenv(key, raising=False)
    assert main(['--once']) == 2
    assert 'Configuration error' in capsys.readouterr().err


def test_cli_help_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['--help'])
    assert exc.value.code == 0
    assert 'Guardian child workspace' in capsys.readouterr().out
