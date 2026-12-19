"""Validate outbound HTTP(S) URLs to mitigate SSRF."""

import ipaddress
import os
import socket
import threading
from urllib.parse import urlparse

_pin = threading.local()
_original_create_connection = None
_connection_pin_lock = threading.Lock()


def _install_connection_pin():
    global _original_create_connection
    from urllib3.util import connection as urllib3_connection

    def _pinned_create_connection(address, *args, **kwargs):
        host, port = address
        if getattr(_pin, 'ip', None):
            if host.lower().strip('[]').rstrip('.') != _pin.host:
                raise ValueError('Outbound connection did not match the validated host')
            address = (_pin.ip, port)
        return _original_create_connection(address, *args, **kwargs)

    with _connection_pin_lock:
        if _original_create_connection is None:
            _original_create_connection = urllib3_connection.create_connection
            urllib3_connection.create_connection = _pinned_create_connection


def _validated_ip(url: str) -> str:
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError('URL did not resolve to a public address')
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    addresses = []
    try:
        results = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError('URL did not resolve to a public address') from exc
    for *_, sockaddr in results:
        ip = sockaddr[0]
        if _ip_is_blocked(ip):
            raise ValueError('URL resolves to a private or internal address')
        addresses.append(ip)
    if not addresses:
        raise ValueError('URL did not resolve to a public address')
    return addresses[0]


def _pinned_call(method: str, url: str, **kwargs):
    import requests

    if kwargs.pop('proxies', None):
        raise ValueError('Proxies are not supported for validated outbound requests')
    if kwargs.get('verify') is not None and not kwargs['verify']:
        raise ValueError('Outbound HTTPS requests require certificate verification')
    if kwargs.get('verify') is None:
        kwargs['verify'] = (
            os.environ.get('REQUESTS_CA_BUNDLE')
            or os.environ.get('CURL_CA_BUNDLE')
            or True
        )
    _install_connection_pin()
    parsed = urlparse(url)
    ip = _validated_ip(url)
    previous = (getattr(_pin, 'host', None), getattr(_pin, 'ip', None))
    _pin.host = parsed.hostname.lower().rstrip('.')
    _pin.ip = ip
    try:
        # A proxy would resolve the original hostname independently and bypass
        # the validated IP. Do not inherit proxies or netrc credentials.
        with requests.Session() as client:
            client.trust_env = False
            return client.request(method, url, **kwargs)
    finally:
        _pin.host, _pin.ip = previous


_BLOCKED_HOSTNAMES = frozenset({
    'localhost',
    'localhost.localdomain',
    'metadata.google.internal',
})


def _ip_is_blocked(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _normalize_url(url: str) -> str:
    import requests

    if not isinstance(url, str) or not url.strip():
        raise ValueError('URL is required')
    url = url.strip()
    if '\\' in url or any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError('URL contains invalid characters')
    parsed = urlparse(url)
    if parsed.scheme not in {'http', 'https'}:
        raise ValueError('URL must use HTTP or HTTPS')
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError('URL must have a hostname and no credentials')
    try:
        # Validate the exact ASCII/IDNA host that Requests will connect to,
        # rather than the Unicode spelling supplied by the caller.
        normalized = requests.Request('GET', url).prepare().url
        hostname = urlparse(normalized).hostname.lower().rstrip('.')
        if hostname in _BLOCKED_HOSTNAMES or '%' in hostname:
            raise ValueError('Internal hostnames are not allowed')
        return normalized
    except requests.RequestException as exc:
        raise ValueError('URL is not valid') from exc


def is_safe_outbound_url(url: str) -> bool:
    """Return True when *url* resolves only to routable public addresses."""
    try:
        _validated_ip(_normalize_url(url))
    except (ValueError, OSError):
        return False
    return True


def validate_safe_outbound_url(url: str) -> str:
    """Normalize and validate an outbound URL, raising ValueError when unsafe."""
    normalized = _normalize_url(url)
    try:
        _validated_ip(normalized)
    except ValueError as exc:
        raise ValueError(
            'URL must resolve to a public address; private or internal hosts are not allowed'
        ) from exc
    return normalized


def safe_requests_get(
    url: str,
    *,
    max_hops: int = 5,
    timeout: int = 10,
    headers=None,
    stream: bool = False,
    **kwargs,
):
    """Perform GET with manual redirect handling and per-hop SSRF validation."""
    from urllib.parse import urljoin

    kwargs.pop('allow_redirects', None)
    current_url = validate_safe_outbound_url(url)
    response = None
    hops = 0

    while hops < max_hops:
        response = _pinned_call(
            'GET',
            current_url,
            headers=headers,
            timeout=timeout,
            stream=stream,
            allow_redirects=False,
            **kwargs,
        )
        if response.status_code in (301, 302, 303, 307, 308):
            redirect_url = response.headers.get('Location')
            response.close()
            if not redirect_url:
                raise ValueError('Outbound redirect is missing its target')
            current_url = validate_safe_outbound_url(urljoin(current_url, redirect_url))
            hops += 1
            continue
        return response

    raise ValueError('Too many redirects during outbound request')


def safe_requests_post(
    url: str,
    *,
    max_hops: int = 5,
    timeout: int = 5,
    headers=None,
    data=None,
    **kwargs,
):
    """Perform POST without following redirects (webhooks should not redirect)."""
    kwargs.pop('allow_redirects', None)
    validated_url = validate_safe_outbound_url(url)
    response = _pinned_call(
        'POST',
        validated_url,
        headers=headers,
        data=data,
        timeout=timeout,
        allow_redirects=False,
        **kwargs,
    )
    if response.status_code in (301, 302, 303, 307, 308):
        response.close()
        raise ValueError('Outbound POST redirects are not allowed')
    return response
