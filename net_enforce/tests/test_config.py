from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from guardian_net_enforce import NetEnforceConfig, NetworkEnforceError


def _config(tmp_path: Path, **overrides) -> NetEnforceConfig:
    kwargs = {"state_dir": tmp_path / "state"}
    kwargs.update(overrides)
    return NetEnforceConfig(**kwargs)


def test_valid_config_creates_private_state_dir(tmp_path: Path):
    state = tmp_path / "state"
    config = _config(tmp_path)
    assert config.state_dir == state.resolve()
    assert config.gateway_ports == (80, 443, 8080)
    assert config.gateway_host == "10.0.2.2"
    assert config.dns_servers == ()
    assert config.allow_icmp is False
    assert config.command_timeout == 15.0
    info = state.lstat()
    assert stat.S_ISDIR(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o700
    assert info.st_uid == os.geteuid()


def test_rejects_insecure_or_invalid_state_dir(tmp_path: Path):
    insecure = tmp_path / "insecure"
    insecure.mkdir(mode=0o755)
    insecure.chmod(0o755)
    with pytest.raises(NetworkEnforceError, match="private"):
        _config(tmp_path, state_dir=insecure)

    target = tmp_path / "real_state"
    target.mkdir(mode=0o700)
    link = tmp_path / "link_state"
    link.symlink_to(target)
    with pytest.raises(NetworkEnforceError, match="symlink"):
        _config(tmp_path, state_dir=link)

    regular_file = tmp_path / "state_file"
    regular_file.write_text("x")
    with pytest.raises(NetworkEnforceError, match="directory"):
        _config(tmp_path, state_dir=regular_file)


@pytest.mark.parametrize(
    "ports",
    [(), (0,), (65536,), (-1,), (True,), ("80",), (80, 0), "80", None],
)
def test_rejects_invalid_gateway_ports(tmp_path: Path, ports):
    with pytest.raises(NetworkEnforceError):
        _config(tmp_path, gateway_ports=ports)


def test_gateway_ports_deduplicated_preserving_order(tmp_path: Path):
    config = _config(tmp_path, gateway_ports=(8080, 80, 8080, 443))
    assert config.gateway_ports == (8080, 80, 443)


@pytest.mark.parametrize(
    "host",
    ["localhost", "example.com", "::1", "10.0.2.2/24", "10.0.2.256", "", " 10.0.2.2", "0.0.0.0", "224.0.0.1", "255.255.255.255", 1234],
)
def test_rejects_invalid_gateway_host(tmp_path: Path, host):
    with pytest.raises(NetworkEnforceError):
        _config(tmp_path, gateway_host=host)


def test_accepts_explicit_ipv4_gateway_and_dns(tmp_path: Path):
    config = _config(
        tmp_path,
        gateway_host="192.168.50.1",
        dns_servers=("1.1.1.1", "1.1.1.1", "8.8.8.8"),
    )
    assert config.gateway_host == "192.168.50.1"
    assert config.dns_servers == ("1.1.1.1", "8.8.8.8")


def test_rejects_hostname_dns(tmp_path: Path):
    with pytest.raises(NetworkEnforceError):
        _config(tmp_path, dns_servers=("dns.google",))
    with pytest.raises(NetworkEnforceError):
        _config(tmp_path, dns_servers="1.1.1.1")


def test_executable_paths_must_be_absolute_existing_executable(tmp_path: Path):
    for field in ("unshare_path", "pasta_path", "nft_path", "nsenter_path"):
        with pytest.raises(NetworkEnforceError, match="absolute"):
            _config(tmp_path, **{field: "unshare"})
        with pytest.raises(NetworkEnforceError, match="existing executable"):
            _config(tmp_path, **{field: tmp_path / "missing"})
        nonexec = tmp_path / f"{field}_nonexec"
        nonexec.write_text("#!/bin/sh\n")
        nonexec.chmod(0o644)
        with pytest.raises(NetworkEnforceError, match="not executable"):
            _config(tmp_path, **{field: nonexec})


def test_allow_icmp_and_timeout_validation(tmp_path: Path):
    with pytest.raises(NetworkEnforceError):
        _config(tmp_path, allow_icmp=1)
    for timeout in (0, -1, float("nan"), float("inf"), True, "15"):
        with pytest.raises(NetworkEnforceError):
            _config(tmp_path, command_timeout=timeout)
    assert _config(tmp_path, allow_icmp=True, command_timeout=2).command_timeout == 2.0
