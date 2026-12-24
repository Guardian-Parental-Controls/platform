"""Destination resolution and public-address validation tests."""

from __future__ import annotations

import socket

import pytest

from guardian_gateway.netguard import (
    DestinationBlocked,
    resolve_destination,
    validate_ip_address,
)


@pytest.mark.parametrize(
    "address,allowed_reasons",
    [
        ("127.0.0.1", {"destination_loopback"}),
        ("127.42.0.9", {"destination_loopback"}),
        ("::1", {"destination_loopback"}),
        ("10.0.0.1", {"destination_private"}),
        ("172.16.0.1", {"destination_private"}),
        ("192.168.1.1", {"destination_private"}),
        ("fc00::1", {"destination_private"}),
        ("169.254.1.1", {"destination_link_local"}),
        ("fe80::1", {"destination_link_local"}),
        ("169.254.169.254", {"destination_metadata"}),
        ("169.254.170.2", {"destination_metadata"}),
        ("100.100.100.200", {"destination_metadata", "destination_non_global"}),
        ("fd00:ec2::254", {"destination_metadata"}),
        ("224.0.0.1", {"destination_multicast"}),
        ("ff02::1", {"destination_multicast"}),
        ("0.0.0.0", {"destination_unspecified"}),
        ("::", {"destination_unspecified"}),
        ("255.255.255.255", {"destination_broadcast"}),
        ("::ffff:127.0.0.1", {"destination_ipv4_mapped"}),
        ("::ffff:10.0.0.1", {"destination_ipv4_mapped"}),
        ("::ffff:93.184.216.34", {"destination_ipv4_mapped"}),
        ("100.64.0.1", {"destination_non_global"}),
        ("192.0.2.1", {"destination_private", "destination_non_global"}),
        ("2002::1", {"destination_private", "destination_non_global"}),
        ("fe80::1%eth0", {"destination_non_global"}),
        ("not-an-ip", {"destination_invalid"}),
        ("", {"destination_invalid"}),
    ],
)
def test_non_public_addresses_are_rejected(address: str, allowed_reasons: set[str]) -> None:
    with pytest.raises(DestinationBlocked) as excinfo:
        validate_ip_address(address)
    assert excinfo.value.reason in allowed_reasons
    assert excinfo.value.status in (403, 502)


def test_public_address_is_allowed() -> None:
    assert str(validate_ip_address("93.184.216.34")) == "93.184.216.34"


def test_public_ipv6_is_not_proxied() -> None:
    with pytest.raises(DestinationBlocked) as excinfo:
        validate_ip_address("2606:2800:220:1:248:1893:25c8:1946")
    assert excinfo.value.reason == "destination_ipv6_unsupported"


def test_loopback_test_override_only_allows_loopback() -> None:
    assert str(validate_ip_address("127.0.0.1", allow_loopback_for_tests=True)) == "127.0.0.1"
    assert str(validate_ip_address("::1", allow_loopback_for_tests=True)) == "::1"
    for address in (
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "224.0.0.1",
        "0.0.0.0",
    ):
        with pytest.raises(DestinationBlocked):
            validate_ip_address(address, allow_loopback_for_tests=True)


def test_resolver_called_once_and_returns_validated_ip() -> None:
    calls: list[tuple[str, int]] = []

    def resolver(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return ["93.184.216.34"]

    resolved = resolve_destination("Example.COM.", 443, resolver)
    assert resolved.ip == "93.184.216.34"
    assert resolved.family == socket.AF_INET
    assert resolved.addresses == ("93.184.216.34",)
    assert resolved.requested_host == "example.com"
    assert calls == [("example.com", 443)]


def test_mixed_public_and_private_resolver_answers_rejected() -> None:
    def resolver(host: str, port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.5"]

    with pytest.raises(DestinationBlocked) as excinfo:
        resolve_destination("mixed.example", 80, resolver)
    assert excinfo.value.reason == "destination_private"


def test_rebinding_shape_resolved_only_once() -> None:
    calls = 0

    def rebinding_resolver(host: str, port: int) -> list[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    resolved = resolve_destination("rebind.example", 80, rebinding_resolver)
    assert resolved.ip == "93.184.216.34"
    assert calls == 1


def test_ip_literal_bypasses_resolver_and_is_still_validated() -> None:
    def resolver_should_not_run(host: str, port: int) -> list[str]:
        raise AssertionError("resolver should not be called for IP literals")

    assert resolve_destination("93.184.216.34", 80, resolver_should_not_run).ip == "93.184.216.34"
    with pytest.raises(DestinationBlocked) as excinfo:
        resolve_destination("127.0.0.1", 80, resolver_should_not_run)
    assert excinfo.value.reason == "destination_loopback"
    with pytest.raises(DestinationBlocked) as excinfo:
        resolve_destination("::ffff:127.0.0.1", 80, resolver_should_not_run)
    assert excinfo.value.reason == "destination_ipv4_mapped"


def test_local_and_metadata_hostnames_blocked_without_dns() -> None:
    calls = 0

    def resolver(host: str, port: int) -> list[str]:
        nonlocal calls
        calls += 1
        return ["93.184.216.34"]

    for host, reason in (
        ("localhost", "destination_loopback"),
        ("foo.localhost", "destination_loopback"),
        ("printer.local", "destination_local"),
        ("metadata.google.internal", "destination_metadata"),
        ("metadata", "destination_metadata"),
    ):
        with pytest.raises(DestinationBlocked) as excinfo:
            resolve_destination(host, 80, resolver)
        assert excinfo.value.reason == reason
    assert calls == 0


def test_resolver_failure_is_502_block() -> None:
    def empty_resolver(host: str, port: int) -> list[str]:
        return []

    with pytest.raises(DestinationBlocked) as excinfo:
        resolve_destination("empty.example", 80, empty_resolver)
    assert excinfo.value.reason == "dns_failure"
    assert excinfo.value.status == 502

    def failing_resolver(host: str, port: int) -> list[str]:
        raise socket.gaierror("no such host")

    with pytest.raises(DestinationBlocked) as excinfo:
        resolve_destination("missing.example", 80, failing_resolver)
    assert excinfo.value.reason == "dns_failure"
    assert excinfo.value.status == 502
