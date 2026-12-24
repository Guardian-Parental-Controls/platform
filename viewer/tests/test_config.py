import os
import urllib.request

import pytest

from guardian_viewer.config import ViewerConfig, load_supervisor_token
from guardian_viewer.errors import ViewerConfigError


def test_config_loads_private_token_file(token_file):
    config = ViewerConfig.from_values(
        supervisor_url='http://127.0.0.1:5000/',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
    )
    assert config.supervisor_url == 'http://127.0.0.1:5000'
    assert config.supervisor_token == 'gws_sup_testtoken'
    assert config.bind == '127.0.0.1'


@pytest.mark.parametrize('bind', ['0.0.0.0', '::', '192.168.1.5', 'example.com'])
def test_config_rejects_non_loopback_bind(token_file, bind):
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='http://127.0.0.1:5000',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
            bind=bind,
        )


def test_config_accepts_ipv6_loopback(token_file):
    config = ViewerConfig.from_values(
        supervisor_url='http://127.0.0.1:5000',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
        bind='::1',
    )
    assert config.bind == '::1'


def test_http_only_allowed_for_loopback_supervisor(token_file):
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='http://guardian.example',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
        )
    config = ViewerConfig.from_values(
        supervisor_url='https://guardian.example',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
    )
    assert config.supervisor_url == 'https://guardian.example'


def test_token_file_must_be_private(token_file):
    os.chmod(token_file, 0o644)
    with pytest.raises(ViewerConfigError) as captured:
        load_supervisor_token(token_file)
    assert 'readable by group or others' in str(captured.value)


def test_token_file_rejects_symlink(tmp_path, token_file):
    link = tmp_path / 'token-link'
    link.symlink_to(token_file)
    with pytest.raises(ViewerConfigError) as captured:
        load_supervisor_token(link)
    assert 'regular file' in str(captured.value)


@pytest.mark.parametrize('content', ['', 'not-a-token', 'gws_sup_', 'gws_sup_has space'])
def test_token_file_rejects_invalid_content(tmp_path, content):
    path = tmp_path / 'bad-token'
    path.write_text(content, encoding='utf-8')
    os.chmod(path, 0o600)
    with pytest.raises(ViewerConfigError):
        load_supervisor_token(path)


def test_token_file_missing(tmp_path):
    with pytest.raises(ViewerConfigError):
        load_supervisor_token(tmp_path / 'missing')


@pytest.mark.parametrize('workspace', ['', 'ws_', 'ws_abc', 'other_abcdefgh', 'ws_bad space'])
def test_config_rejects_invalid_workspace(token_file, workspace):
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='http://127.0.0.1:5000',
            workspace=workspace,
            token_file=token_file,
        )


@pytest.mark.parametrize('port', [-1, 65536, True])
def test_config_rejects_invalid_port(token_file, port):
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='http://127.0.0.1:5000',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
            port=port,
        )


def test_config_rejects_credentials_and_query(token_file):
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='https://user:pass@guardian.example',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
        )
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='https://guardian.example?x=1',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
        )


def test_display_port_defaults_validation_and_env(token_file, monkeypatch):
    monkeypatch.delenv('GUARDIAN_VIEWER_DISPLAY_PORT', raising=False)
    monkeypatch.delenv('GUARDIAN_VIEWER_DISPLAY_IDLE_TIMEOUT_SECONDS', raising=False)
    config = ViewerConfig.from_values(
        supervisor_url='http://127.0.0.1:5000',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
    )
    assert config.display_port is None
    assert config.display_idle_timeout_seconds == 300.0

    monkeypatch.setenv('GUARDIAN_VIEWER_DISPLAY_PORT', '5901')
    config = ViewerConfig.from_values(
        supervisor_url='http://127.0.0.1:5000',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
    )
    assert config.display_port == 5901

    monkeypatch.setenv('GUARDIAN_VIEWER_DISPLAY_IDLE_TIMEOUT_SECONDS', '12.5')
    config = ViewerConfig.from_values(
        supervisor_url='http://127.0.0.1:5000',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
    )
    assert config.display_idle_timeout_seconds == 12.5

    # An explicit CLI value wins over an invalid environment value.
    monkeypatch.setenv('GUARDIAN_VIEWER_DISPLAY_PORT', 'not-a-port')
    config = ViewerConfig.from_values(
        supervisor_url='http://127.0.0.1:5000',
        workspace='ws_abcdefghijklmnop',
        token_file=token_file,
        display_port=5902,
    )
    assert config.display_port == 5902
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='http://127.0.0.1:5000',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
        )


@pytest.mark.parametrize('display_port', [-1, 0, 65536, True, '5900'])
def test_config_rejects_invalid_display_port(token_file, monkeypatch, display_port):
    monkeypatch.delenv('GUARDIAN_VIEWER_DISPLAY_PORT', raising=False)
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='http://127.0.0.1:5000',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
            display_port=display_port,
        )


@pytest.mark.parametrize('idle', [0, -1, 86401, True, '300'])
def test_config_rejects_invalid_display_idle_timeout(token_file, idle):
    with pytest.raises(ViewerConfigError):
        ViewerConfig.from_values(
            supervisor_url='http://127.0.0.1:5000',
            workspace='ws_abcdefghijklmnop',
            token_file=token_file,
            display_idle_timeout_seconds=idle,
        )


def test_cli_parser_has_display_flags():
    from guardian_viewer.cli import build_parser

    args = build_parser().parse_args([
        '--supervisor-url', 'http://127.0.0.1:5000',
        '--workspace', 'ws_abcdefghijklmnop',
        '--token-file', '/tmp/token',
        '--display-port', '5900',
        '--display-idle-timeout', '45',
    ])
    assert args.display_port == 5900
    assert args.display_idle_timeout == 45


def test_default_opener_disables_proxies_and_redirects(token_file):
    from guardian_viewer.client import SupervisorClient, _NoRedirect

    client = SupervisorClient('http://127.0.0.1:5000', 'ws_abcdefghijklmnop', 'gws_sup_testtoken')
    handlers = client._opener.handlers
    proxies = [h for h in handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert all(h.proxies == {} for h in proxies)
    redirect = [h for h in handlers if isinstance(h, _NoRedirect)]
    assert redirect and redirect[0].redirect_request(None, None, 302, 'Found', {}, 'http://evil.example') is None
