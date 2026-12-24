from __future__ import annotations

from pathlib import Path

import pytest

from guardian_net_enforce import NetworkEnforceError, network_rules, validate_nft_syntax
from conftest import FakeTools, read_events


def test_default_ruleset_is_default_deny_gateway_only():
    rules = network_rules("10.0.2.2")
    assert "add table inet guardian_net" in rules
    assert "delete table inet guardian_net" in rules
    assert "table inet guardian_net" in rules
    assert rules.count("policy drop;") == 3
    assert 'iifname "lo" accept' in rules
    assert 'oifname "lo" accept' in rules
    assert "ct state established,related accept" in rules
    assert "ip daddr 10.0.2.2 tcp dport { 80, 443, 8080 } accept" in rules
    assert "ip daddr 10.0.2.2 udp dport 53 accept" in rules
    assert "ip daddr 10.0.2.2 tcp dport 53 accept" in rules
    assert "icmp" not in rules
    assert "reject" not in rules
    assert rules.endswith("\n")


def test_single_port_and_multiple_dns_targets():
    rules = network_rules("10.0.2.2", (18080,), ("1.1.1.1", "8.8.8.8"))
    assert "ip daddr 10.0.2.2 tcp dport 18080 accept" in rules
    assert "ip daddr { 10.0.2.2, 1.1.1.1, 8.8.8.8 } udp dport 53 accept" in rules
    assert "ip daddr { 10.0.2.2, 1.1.1.1, 8.8.8.8 } tcp dport 53 accept" in rules
    assert "dns.google" not in rules


def test_gateway_is_always_a_dns_target_and_deduplicated():
    rules = network_rules("10.0.2.2", (443,), ("1.1.1.1", "10.0.2.2"))
    assert rules.count("udp dport 53") == 1
    assert "ip daddr { 10.0.2.2, 1.1.1.1 } udp dport 53 accept" in rules


def test_allow_icmp_is_limited_to_gateway():
    rules = network_rules("10.0.2.2", (80,), allow_icmp=True)
    assert "ip daddr 10.0.2.2 ip protocol icmp accept" in rules
    assert "ip protocol icmp accept" in rules
    assert rules.count("ip protocol icmp") == 1


def test_rules_generator_is_pure_and_validates_inputs():
    first = network_rules("10.0.2.2", (80, 443))
    second = network_rules("10.0.2.2", (80, 443))
    assert first == second
    with pytest.raises(NetworkEnforceError):
        network_rules("localhost")
    with pytest.raises(NetworkEnforceError):
        network_rules("10.0.2.2", ())
    with pytest.raises(NetworkEnforceError):
        network_rules("10.0.2.2", (0,))
    with pytest.raises(NetworkEnforceError):
        network_rules("10.0.2.2", (80,), ("dns.google",))
    with pytest.raises(NetworkEnforceError):
        network_rules("10.0.2.2", (80,), allow_icmp="yes")


def test_validate_nft_syntax_uses_check_stdin_and_no_shell(fake_tools: FakeTools):
    rules = network_rules("10.0.2.2", (18080,))
    validate_nft_syntax(rules, fake_tools.nft)
    events = read_events(fake_tools.log)
    assert len(events) == 1
    event = events[0]
    assert event["prog"] == "nft"
    assert event["argv"] == [str(fake_tools.nft), "-c", "-f", "-"]
    assert event["stdin"] == rules


def test_validate_nft_syntax_failure_and_namespace_mode(fake_tools: FakeTools):
    rules = network_rules("10.0.2.2", (18080,))
    (fake_tools.control / "check_fail").write_text("1")
    with pytest.raises(NetworkEnforceError, match="fake nft check failure"):
        validate_nft_syntax(rules, fake_tools.nft)
    (fake_tools.control / "check_fail").unlink()

    validate_nft_syntax(
        rules,
        fake_tools.nft,
        nsenter_path=fake_tools.nsenter,
        holder_pid=4242,
    )
    events = read_events(fake_tools.log)
    nsenter_events = [e for e in events if e["prog"] == "nsenter"]
    assert len(nsenter_events) == 1
    assert nsenter_events[0]["argv"][1:] == [
        "--target",
        "4242",
        "--user",
        "--net",
        "--preserve-credentials",
        str(fake_tools.nft),
        "-c",
        "-f",
        "-",
    ]
    nft_events = [e for e in events if e["prog"] == "nft"]
    assert nft_events[-1]["stdin"] == rules


def test_validate_nft_syntax_rejects_bad_arguments(fake_tools: FakeTools):
    with pytest.raises(NetworkEnforceError):
        validate_nft_syntax("", fake_tools.nft)
    with pytest.raises(NetworkEnforceError):
        validate_nft_syntax("table inet x {}\n", Path("relative/nft"))
    with pytest.raises(NetworkEnforceError):
        validate_nft_syntax("table inet x {}\n", fake_tools.nft, holder_pid=0, nsenter_path=fake_tools.nsenter)
    with pytest.raises(NetworkEnforceError):
        validate_nft_syntax("table inet x {}\n", fake_tools.nft, holder_pid=123)
