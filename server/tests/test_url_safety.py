"""Tests for outbound URL SSRF protections."""

from unittest.mock import MagicMock, patch

import pytest

from src.common.url_safety import is_safe_outbound_url, validate_safe_outbound_url


def test_validate_safe_outbound_url_accepts_public_host():
    with patch('src.common.url_safety.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 0))]):
        assert validate_safe_outbound_url('https://example.com/list.txt') == 'https://example.com/list.txt'


@pytest.mark.parametrize('url', [
    'http://127.0.0.1/blocklist.txt',
    'http://localhost/admin',
    'http://169.254.169.254/latest/meta-data',
    'http://10.0.0.5/internal',
    'ftp://example.com/file',
    'not-a-url',
])
def test_validate_safe_outbound_url_rejects_unsafe_targets(url):
    with pytest.raises(ValueError):
        validate_safe_outbound_url(url)


def test_is_safe_outbound_url_rejects_private_dns_resolution():
    with patch('src.common.url_safety.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('10.0.0.12', 0))]):
        assert not is_safe_outbound_url('https://public.example.com/list.txt')


def test_safe_requests_post_rejects_redirect_response():
    from src.common.url_safety import safe_requests_post

    redirect_response = MagicMock()
    redirect_response.status_code = 302
    redirect_response.headers = {'Location': 'https://other.example/hook'}

    with patch('src.common.url_safety.validate_safe_outbound_url', return_value='https://hooks.example/alert'):
        with patch(
            'src.common.url_safety.socket.getaddrinfo',
            return_value=[(2, 1, 6, '', ('93.184.216.34', 0))],
        ):
            with patch('requests.sessions.Session.request', return_value=redirect_response):
                with pytest.raises(ValueError, match='redirects are not allowed'):
                    safe_requests_post('https://hooks.example/alert', data='{}')
    redirect_response.close.assert_called_once()


@pytest.mark.parametrize('url', [
    'http://100.64.0.1/internal',
    'https://user:password@example.com/file',
    'https://example.com\\@127.0.0.1/file',
    'https://example.com/\r\nInjected: value',
    'http://[fe80::1%25eth0]/',
    'https://ｅxample.example/file',
])
def test_rejects_non_public_or_ambiguous_urls(url):
    with pytest.raises(ValueError):
        validate_safe_outbound_url(url)


@pytest.mark.parametrize('addresses', [
    [],
    [(2, 1, 6, '', ('93.184.216.34', 443)), (2, 1, 6, '', ('10.0.0.1', 443))],
])
def test_dns_must_return_at_least_one_address_and_only_public_addresses(addresses):
    with patch('src.common.url_safety.socket.getaddrinfo', return_value=addresses):
        assert not is_safe_outbound_url('https://example.com/')
        with pytest.raises(ValueError):
            validate_safe_outbound_url('https://example.com/')


@pytest.mark.parametrize('url', [
    'https://example.com/file',
    'https://EXAMPLE.com/file',
    'https://example.com./file',
    'https://éxample.example/file',
    'https://[2606:4700:4700::1111]/file',
])
@pytest.mark.parametrize('method', ['GET', 'POST'])
def test_transport_connects_only_to_validated_ip(monkeypatch, url, method):
    """Exercise Requests/urllib3 up to the socket boundary, without any network."""
    from src.common import url_safety

    public_ip = '93.184.216.34'
    monkeypatch.setattr(
        url_safety.socket, 'getaddrinfo',
        lambda *args, **kwargs: [(2, 1, 6, '', (public_ip, 443))],
    )
    url_safety._install_connection_pin()
    connections = []

    def capture_connection(address, *args, **kwargs):
        connections.append(address)
        raise RuntimeError('Stopped before opening a socket')

    monkeypatch.setattr(url_safety, '_original_create_connection', capture_connection)
    caller = url_safety.safe_requests_get if method == 'GET' else url_safety.safe_requests_post
    with pytest.raises(RuntimeError, match='Stopped before opening a socket'):
        caller(url)
    assert connections == [(public_ip, 443)]
    assert url_safety._pin.ip is None


def test_transport_rejects_unexpected_connection_host(monkeypatch):
    from src.common import url_safety
    from urllib3.util import connection

    url_safety._install_connection_pin()
    monkeypatch.setattr(url_safety._pin, 'host', 'example.com')
    monkeypatch.setattr(url_safety._pin, 'ip', '93.184.216.34')
    with pytest.raises(ValueError, match='did not match'):
        connection.create_connection(('unexpected.example', 443))


def test_outbound_requests_ignore_proxies_and_keep_custom_ca(monkeypatch):
    from src.common.url_safety import safe_requests_get
    import requests

    monkeypatch.setenv('HTTPS_PROXY', 'http://127.0.0.1:8080')
    monkeypatch.setenv('ALL_PROXY', 'http://127.0.0.1:8080')
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', '/custom/ca.pem')
    monkeypatch.setattr(
        'src.common.url_safety.socket.getaddrinfo',
        lambda *args, **kwargs: [(2, 1, 6, '', ('93.184.216.34', 443))],
    )
    calls = []

    def send(client, prepared, **kwargs):
        calls.append(kwargs)
        assert client.trust_env is False
        response = requests.Response()
        response.status_code = 200
        return response

    monkeypatch.setattr(requests.Session, 'send', send)
    assert safe_requests_get('https://example.com/').status_code == 200
    assert calls[0]['proxies'] == {}
    assert calls[0]['verify'] == '/custom/ca.pem'
    with pytest.raises(ValueError, match='Proxies'):
        safe_requests_get('https://example.com/', proxies={'https': 'http://proxy.example'})
    for verify in (False, 0, ''):
        with pytest.raises(ValueError, match='certificate verification'):
            safe_requests_get('https://example.com/', verify=verify)


def test_redirect_limit_closes_every_response():
    from src.common.url_safety import safe_requests_get

    response = MagicMock(status_code=302, headers={'Location': '/again'})
    with patch('src.common.url_safety.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 443))]), \
         patch('requests.sessions.Session.request', return_value=response) as request:
        with pytest.raises(ValueError, match='Too many redirects'):
            safe_requests_get('https://example.com/start', max_hops=2)
    assert request.call_count == 2
    assert response.close.call_count == 2

