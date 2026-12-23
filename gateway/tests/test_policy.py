"""Policy model and strict validation tests."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from guardian_gateway.policy import (
    GrantDestination,
    PolicyValidationError,
    host_matches_registry,
    normalize_mirror_prefix,
    parse_grant,
    parse_policy,
    path_matches_prefix,
)


def _valid_grant(**overrides):
    grant = {
        "id": "grant-1",
        "project": "weather-app",
        "destinations": [{"host": "api.example.com", "include_subdomains": True}],
        "protocols": ["http", "https"],
        "rpm": 30,
        "expires_at": "2026-12-31T00:00:00Z",
    }
    grant.update(overrides)
    return grant


def test_parse_grant_defaults_and_host_matching() -> None:
    raw = _valid_grant()
    del raw["rpm"]
    grant = parse_grant(raw)
    assert grant.rpm == 30
    assert grant.expires_at == datetime(2026, 12, 31, tzinfo=timezone.utc).timestamp()
    assert grant.matches_host("api.example.com")
    assert grant.matches_host("API.Example.COM.")
    assert grant.matches_host("sub.api.example.com")
    assert grant.matches_host("deep.sub.api.example.com")
    assert not grant.matches_host("badapi.example.com")
    assert not grant.matches_host("example.com")
    assert grant.allows_protocol("http")
    assert grant.allows_protocol("https")
    assert not grant.allows_protocol("udp")


def test_exact_grant_does_not_match_subdomain() -> None:
    grant = parse_grant(
        _valid_grant(
            destinations=[{"host": "exact.example.com", "include_subdomains": False}]
        )
    )
    assert grant.matches_host("exact.example.com")
    assert not grant.matches_host("sub.exact.example.com")


def test_grant_accepts_epoch_expiry() -> None:
    grant = parse_grant(_valid_grant(expires_at=1_900_000_000))
    assert grant.expires_at == 1_900_000_000.0


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": ""},
        {"id": "bad id"},
        {"id": "x" * 65},
        {"project": ""},
        {"project": "bad\nproject"},
        {"destinations": []},
        {"destinations": [{"host": "127.0.0.1"}]},
        {"destinations": [{"host": "10.0.0.1"}]},
        {"destinations": [{"host": "::1"}]},
        {"destinations": [{"host": "10.0.0.0/8"}]},
        {"destinations": [{"host": "*.example.com"}]},
        {"destinations": [{"host": "local.example.com*"}]},
        {"destinations": [{"host": "localhost"}]},
        {"destinations": [{"host": "printer.local"}]},
        {"destinations": [{"host": "singlelabel"}]},
        {"destinations": [{"host": "api.example.com", "extra": True}]},
        {"destinations": [{"host": "api.example.com", "include_subdomains": "yes"}]},
        {"destinations": [{"host": "api.example.com", "include_subdomains": 1}]},
        {
            "destinations": [
                {"host": "api.example.com"},
                {"host": "api.example.com"},
            ]
        },
        {"protocols": []},
        {"protocols": ["udp"]},
        {"protocols": ["tcp"]},
        {"protocols": ["http", "http"]},
        {"protocols": ["HTTP"]},
        {"rpm": True},
        {"rpm": 0},
        {"rpm": -1},
        {"rpm": 6001},
        {"rpm": "30"},
        {"expires_at": None},
        {"expires_at": 0},
        {"expires_at": -5},
        {"expires_at": True},
        {"expires_at": float("nan")},
        {"expires_at": "2026-12-31T00:00:00"},  # naive timestamp
        {"expires_at": "not-a-date"},
        {"unknown": "field"},
    ],
)
def test_invalid_grant_rejected(overrides) -> None:
    with pytest.raises(PolicyValidationError):
        parse_grant(_valid_grant(**overrides))


def test_missing_required_grant_fields_rejected() -> None:
    for key in ("id", "project", "destinations", "protocols", "expires_at"):
        raw = _valid_grant()
        del raw[key]
        with pytest.raises(PolicyValidationError):
            parse_grant(raw)


def test_package_mirror_validation() -> None:
    snapshot = parse_policy(
        {
            "web_enabled": True,
            "package_mirrors": [
                {"host": "mirror.workspace.test", "path_prefix": "/simple/", "upstream": "gate"},
                {"host": "mirror.workspace.test", "path_prefix": "/", "upstream": "gate"},
            ],
            "grants": [_valid_grant()],
        },
        {"gate"},
    )
    assert snapshot.package_mirrors[0].path_prefix == "/simple"
    assert snapshot.package_mirrors[1].path_prefix == "/"
    assert snapshot.grants[0].id == "grant-1"

    invalid_payloads = [
        {"web_enabled": True, "package_mirrors": [{"host": "mirror.test", "path_prefix": "/a", "upstream": "unknown"}]},
        {"web_enabled": True, "package_mirrors": [{"host": "127.0.0.1", "path_prefix": "/a", "upstream": "gate"}]},
        {"web_enabled": True, "package_mirrors": [{"host": "10.0.0.0/8", "path_prefix": "/a", "upstream": "gate"}]},
        {"web_enabled": True, "package_mirrors": [{"host": "*.example.com", "path_prefix": "/a", "upstream": "gate"}]},
        {"web_enabled": True, "package_mirrors": [{"host": "mirror.test", "path_prefix": "a", "upstream": "gate"}]},
        {"web_enabled": True, "package_mirrors": [{"host": "mirror.test", "path_prefix": "/a?x=1", "upstream": "gate"}]},
        {"web_enabled": True, "package_mirrors": [{"host": "mirror.test", "path_prefix": "/a/../b", "upstream": "gate"}]},
        {"web_enabled": True, "package_mirrors": [{"host": "mirror.test", "path_prefix": "/a", "upstream": "gate", "url": "http://evil"}]},
        {
            "web_enabled": True,
            "package_mirrors": [
                {"host": "mirror.test", "path_prefix": "/a", "upstream": "gate"},
                {"host": "mirror.test", "path_prefix": "/a/", "upstream": "gate"},
            ],
        },
    ]
    for payload in invalid_payloads:
        with pytest.raises(PolicyValidationError):
            parse_policy(payload, {"gate"})


def test_policy_top_level_validation() -> None:
    with pytest.raises(PolicyValidationError):
        parse_policy({}, set())
    with pytest.raises(PolicyValidationError):
        parse_policy({"web_enabled": "yes"}, set())
    with pytest.raises(PolicyValidationError):
        parse_policy({"web_enabled": 1}, set())
    with pytest.raises(PolicyValidationError):
        parse_policy({"web_enabled": True, "extra": 1}, set())
    with pytest.raises(PolicyValidationError):
        parse_policy({"web_enabled": True, "grants": [_valid_grant(), _valid_grant()]}, set())
    with pytest.raises(PolicyValidationError):
        parse_policy({"web_enabled": True, "package_mirrors": "not-a-list"}, set())


def test_path_prefix_boundary_and_normalization() -> None:
    assert normalize_mirror_prefix("/simple/") == "/simple"
    assert normalize_mirror_prefix("/") == "/"
    assert path_matches_prefix("/simple", "/simple")
    assert path_matches_prefix("/simple/requests/", "/simple")
    assert not path_matches_prefix("/simplex/requests/", "/simple")
    assert path_matches_prefix("/anything", "/")


def test_registry_host_matching() -> None:
    blocked = {"pypi.org", "files.pythonhosted.org", "registry.npmjs.org"}
    assert host_matches_registry("pypi.org", blocked)
    assert host_matches_registry("files.pypi.org", blocked)
    assert host_matches_registry("FILES.PYTHONHOSTED.ORG.", blocked)
    assert not host_matches_registry("example.com", blocked)
    assert not host_matches_registry("notpypi.org", blocked)


def test_grant_destination_direct_match() -> None:
    dest = GrantDestination("api.example.com", include_subdomains=False)
    assert dest.matches("api.example.com")
    assert not dest.matches("sub.api.example.com")
