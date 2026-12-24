from __future__ import annotations

import base64
import copy
import json
import os
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fakes import (
    base_config,
    generate_keypair,
    public_key_b64,
    public_key_pem,
    trusted_key_entry,
    write_keys_file,
)
from guardian_registry_mirror.config import (
    MirrorConfig,
    Upstream,
    WorkspaceToken,
    config_from_dict,
    hash_client_token,
    load_config,
    make_workspace_token,
    normalize_registry_url,
)
from guardian_registry_mirror.errors import ConfigError, ProvenanceError, ValidationError
from guardian_registry_mirror.provenance import (
    PROVENANCE_ARTIFACT_TYPE,
    PROVENANCE_FORMAT,
    TrustedKey,
    build_provenance_referrer_manifest,
    coerce_trusted_keys,
    create_signed_provenance,
    load_trusted_keys,
    provenance_digest,
    provenance_payload_bytes,
    verify_provenance,
)
from guardian_registry_mirror.storage import Storage
from guardian_registry_mirror.util import (
    atomic_write_private,
    canonical_json_bytes,
    digest_bytes,
    ensure_private_dir,
    repo_matches,
    strict_json_loads,
    validate_digest,
    validate_reference,
    validate_repo_pattern,
    validate_repository,
    validate_safe_request_path,
    validate_tag,
)


def _sample_document(private_key, **overrides):
    kwargs = {
        "key_id": "builder-1",
        "repository": "library/demo",
        "reference": "v1",
        "manifest_digest": digest_bytes(b"manifest"),
        "config_digest": digest_bytes(b"config"),
        "layers": [
            {"digest": digest_bytes(b"layer-1"), "size": 7},
            {"digest": digest_bytes(b"layer-2"), "size": 7},
        ],
        "sbom_digest": digest_bytes(b"sbom"),
        "base_image_digest": digest_bytes(b"base"),
        "builder": "test-builder",
        "source_identity": "https://example.invalid/source",
        "recipe_digest": digest_bytes(b"recipe"),
        "created_at": "2026-01-01T00:00:00Z",
    }
    kwargs.update(overrides)
    return create_signed_provenance(private_key, **kwargs)


# ------------------------------------------------------------------ config


def test_config_minimal_and_loopback_only(tmp_path):
    private, public = generate_keypair()
    cfg = base_config(tmp_path, "http://127.0.0.1:5000", public)
    assert cfg.host == "127.0.0.1"
    assert cfg.provenance_required is True
    assert cfg.allowed_repositories == ("library/*",)
    with pytest.raises(ConfigError):
        base_config(tmp_path, "http://127.0.0.1:5000", public, host="0.0.0.0")
    with pytest.raises(ConfigError):
        base_config(tmp_path, "http://127.0.0.1:5000", public, host="example.com")


def test_config_private_upstream_requires_explicit_flag(tmp_path):
    _, public = generate_keypair()
    with pytest.raises(ConfigError):
        MirrorConfig(
            data_dir=tmp_path / "d",
            upstreams=(Upstream("http://127.0.0.1:5000"),),
            trusted_keys=(TrustedKey("builder-1", public),),
            workspace_tokens=(make_workspace_token("ws-a", "tok"),),
            allowed_repositories=("library/*",),
        )
    with pytest.raises(ConfigError):
        MirrorConfig(
            data_dir=tmp_path / "d",
            upstreams=(Upstream("http://registry.example.com"),),
            allow_private_upstreams=True,
            trusted_keys=(TrustedKey("builder-1", public),),
            workspace_tokens=(make_workspace_token("ws-a", "tok"),),
        )
    cfg = MirrorConfig(
        data_dir=tmp_path / "d",
        upstreams=(Upstream("https://registry.example.com"),),
        trusted_keys=(TrustedKey("builder-1", public),),
        workspace_tokens=(make_workspace_token("ws-a", "tok"),),
        allowed_repositories=("library/*",),
    )
    assert cfg.upstreams[0].url == "https://registry.example.com"


def test_config_rejects_unsafe_upstream_urls():
    for bad in (
        "http://user:pass@registry.example.com",
        "ftp://registry.example.com",
        "https://registry.example.com/path?query=1",
        "https://registry.example.com/path#frag",
        "https://registry.example.com/../escape",
        "https://registry.example.com\\evil",
        "https://registry.example.com:99999",
    ):
        with pytest.raises(ConfigError):
            normalize_registry_url(bad)
    assert normalize_registry_url("https://Registry.Example.com:443/base/") == "https://registry.example.com/base"


def test_config_requires_trusted_keys_for_provenance(tmp_path):
    _, public = generate_keypair()
    with pytest.raises(ConfigError):
        base_config(tmp_path, "http://127.0.0.1:5000", public, trusted_keys=(), trusted_keys_file=None)
    cfg = base_config(
        tmp_path,
        "http://127.0.0.1:5000",
        public,
        trusted_keys=(),
        trusted_keys_file=None,
        provenance_required=False,
    )
    assert cfg.provenance_required is False


def test_config_validates_tokens_and_admin(tmp_path):
    _, public = generate_keypair()
    with pytest.raises(ConfigError):
        base_config(tmp_path, "http://127.0.0.1:5000", public, admin_token="short")
    with pytest.raises(ConfigError):
        base_config(tmp_path, "http://127.0.0.1:5000", public, admin_token="has space here")
    with pytest.raises(ConfigError):
        base_config(tmp_path, "http://127.0.0.1:5000", public, workspace_tokens=())
    with pytest.raises(ConfigError):
        WorkspaceToken(workspace="bad name", token_hash="a" * 64)
    with pytest.raises(ConfigError):
        WorkspaceToken(workspace="ws-a", token_hash="not-a-hash")
    assert hash_client_token("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    cfg = base_config(
        tmp_path, "http://127.0.0.1:5000", public, require_client_auth=False, workspace_tokens=()
    )
    assert cfg.require_client_auth is False


def test_config_validates_numeric_limits_and_patterns(tmp_path):
    _, public = generate_keypair()
    for field, value in (
        ("timeout_seconds", 0),
        ("timeout_seconds", float("nan")),
        ("max_redirects", -1),
        ("max_redirects", 100),
        ("max_manifest_bytes", 1),
        ("max_blob_bytes", 0),
        ("max_json_depth", 1),
        ("port", 70000),
        ("allowed_repositories", ("Library/*",)),
        ("allowed_repositories", ("lib*rary/x",)),
        ("allowed_repositories", ("../x",)),
    ):
        with pytest.raises(ConfigError, match=".*"):
            base_config(tmp_path, "http://127.0.0.1:5000", public, **{field: value})


def test_load_config_json_and_relative_paths(tmp_path):
    private, public = generate_keypair()
    config_dir = tmp_path / "conf"
    config_dir.mkdir()
    keys_path = write_keys_file(config_dir / "keys.json", [trusted_key_entry("builder-1", public)])
    raw = {
        "data_dir": "../data",
        "upstreams": [{"url": "http://127.0.0.1:9999"}],
        "allowed_repositories": ["library/**"],
        "allow_private_upstreams": True,
        "trusted_keys_file": "keys.json",
        "workspace_tokens": {"ws-a": hash_client_token("secret")},
        "admin_token": "admin-token-strong",
        "host": "127.0.0.1",
        "port": 0,
    }
    config_path = config_dir / "mirror.json"
    config_path.write_text(json.dumps(raw), encoding="utf-8")
    cfg = load_config(config_path)
    assert cfg.data_dir == (tmp_path / "data").resolve()
    assert cfg.trusted_keys_file == keys_path
    assert "builder-1" in cfg.load_all_trusted_keys()
    assert cfg.workspace_tokens[0].workspace == "ws-a"
    assert cfg.workspace_tokens[0].token_hash == hash_client_token("secret")

    raw["unknown_field"] = True
    config_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(config_path)


def test_config_rejects_bad_inline_trusted_keys(tmp_path):
    _, public = generate_keypair()
    with pytest.raises(ConfigError):
        base_config(
            tmp_path,
            "http://127.0.0.1:5000",
            public,
            trusted_keys=({"key_id": "builder-1", "public_key": "not base64!!"},),
        )
    with pytest.raises(ConfigError):
        base_config(
            tmp_path,
            "http://127.0.0.1:5000",
            public,
            trusted_keys=(
                TrustedKey("builder-1", public),
                TrustedKey("builder-1", public),
            ),
        )


# -------------------------------------------------------------- provenance


def test_provenance_roundtrip_raw_base64_and_pem(tmp_path):
    private, public = generate_keypair()
    doc = _sample_document(private)
    payload = verify_provenance(
        doc,
        {"builder-1": TrustedKey("builder-1", public)},
        expected_manifest_digest=doc["manifest_digest"],
        expected_config_digest=doc["config_digest"],
        expected_layers=doc["layers"],
        expected_repository=doc["repository"],
        expected_reference=doc["reference"],
    )
    assert payload["format"] == PROVENANCE_FORMAT
    assert payload["key_id"] == "builder-1"
    assert "signature" not in payload

    pem_entries = [trusted_key_entry("builder-1", public, pem=True)]
    pem_file = write_keys_file(tmp_path / "pem.json", pem_entries)
    verify_provenance(doc, pem_file, expected_manifest_digest=doc["manifest_digest"])


def test_provenance_signature_is_canonical_and_deterministic(tmp_path):
    private, public = generate_keypair()
    doc = _sample_document(private)
    reordered = {key: doc[key] for key in reversed(list(doc))}
    assert provenance_payload_bytes(doc) == provenance_payload_bytes(reordered)
    verify_provenance(reordered, {"builder-1": public}, expected_manifest_digest=doc["manifest_digest"])
    assert provenance_digest(doc) == digest_bytes(canonical_json_bytes(doc))


def test_provenance_rejects_bad_signature_and_untrusted_key():
    private, public = generate_keypair()
    other_private, other_public = generate_keypair()
    doc = _sample_document(private)
    tampered = dict(doc)
    tampered["builder"] = "evil-builder"
    with pytest.raises(ProvenanceError) as excinfo:
        verify_provenance(tampered, {"builder-1": public})
    assert excinfo.value.code == "provenance_invalid"

    corrupt_sig = dict(doc)
    corrupt_sig["signature"] = base64.b64encode(b"\x00" * 64).decode()
    with pytest.raises(ProvenanceError) as excinfo:
        verify_provenance(corrupt_sig, {"builder-1": public})
    assert excinfo.value.code == "provenance_invalid"

    with pytest.raises(ProvenanceError) as excinfo:
        verify_provenance(doc, {"builder-1": other_public})
    assert excinfo.value.code == "provenance_invalid"

    signed_by_other = _sample_document(other_private, key_id="builder-1")
    with pytest.raises(ProvenanceError) as excinfo:
        verify_provenance(signed_by_other, {"builder-1": public})
    assert excinfo.value.code == "provenance_invalid"

    unknown_key = _sample_document(private, key_id="builder-2")
    with pytest.raises(ProvenanceError) as excinfo:
        verify_provenance(unknown_key, {"builder-1": public})
    assert excinfo.value.code == "provenance_untrusted"


def test_provenance_rejects_field_mismatches():
    private, public = generate_keypair()
    doc = _sample_document(private)
    keys = {"builder-1": public}
    with pytest.raises(ProvenanceError) as excinfo:
        verify_provenance(doc, keys, expected_manifest_digest=digest_bytes(b"other-manifest"))
    assert excinfo.value.code == "provenance_mismatch"
    with pytest.raises(ProvenanceError):
        verify_provenance(doc, keys, expected_repository="library/other")
    with pytest.raises(ProvenanceError):
        verify_provenance(doc, keys, expected_reference="v2")
    with pytest.raises(ProvenanceError):
        verify_provenance(doc, keys, expected_config_digest=digest_bytes(b"other-config"))
    with pytest.raises(ProvenanceError):
        verify_provenance(
            doc,
            keys,
            expected_layers=[{"digest": digest_bytes(b"different"), "size": 7}],
        )
    # Layer order and size are both bound.
    swapped = list(reversed(doc["layers"]))
    with pytest.raises(ProvenanceError):
        verify_provenance(doc, keys, expected_layers=swapped)
    resized = [dict(doc["layers"][0], size=8), doc["layers"][1]]
    with pytest.raises(ProvenanceError):
        verify_provenance(doc, keys, expected_layers=resized)


def test_provenance_rejects_malformed_documents():
    private, public = generate_keypair()
    doc = _sample_document(private)
    keys = {"builder-1": public}
    for bad in (
        [],
        {},
        {**doc, "format": "other-format"},
        {**doc, "extra": "field"},
        {k: v for k, v in doc.items() if k != "sbom_digest"},
        {**doc, "manifest_digest": "sha256:short"},
        {**doc, "created_at": "2026-01-01T00:00:00"},
        {**doc, "layers": [{"digest": "bad", "size": 1}]},
        {**doc, "builder": ""},
        {**doc, "signature": "not-base64!!"},
        {**doc, "config_digest": None},
        {**doc, "image": None},
    ):
        with pytest.raises(ProvenanceError) as excinfo:
            verify_provenance(bad, keys)
        assert excinfo.value.code == "provenance_invalid"


def test_provenance_accepts_empty_config_and_layers_for_index():
    private, public = generate_keypair()
    doc = _sample_document(
        private,
        manifest_digest=digest_bytes(b"index"),
        config_digest="",
        layers=[],
        image="library/demo@sha256:" + "0" * 64,
    )
    payload = verify_provenance(
        doc,
        {"builder-1": public},
        expected_manifest_digest=digest_bytes(b"index"),
        expected_config_digest="",
        expected_layers=[],
    )
    assert payload["config_digest"] == ""
    assert payload["layers"] == []


def test_trusted_keys_file_permissions_and_symlink(tmp_path):
    private, public = generate_keypair()
    entry = trusted_key_entry("builder-1", public)
    loose = write_keys_file(tmp_path / "loose.json", [entry], mode=0o644)
    with pytest.raises(ConfigError):
        load_trusted_keys(loose)
    group_read = write_keys_file(tmp_path / "group.json", [entry], mode=0o640)
    with pytest.raises(ConfigError):
        load_trusted_keys(group_read)
    good = write_keys_file(tmp_path / "good.json", [entry], mode=0o400)
    assert set(load_trusted_keys(good)) == {"builder-1"}
    link = tmp_path / "link.json"
    os.symlink(good, link)
    with pytest.raises(ConfigError):
        load_trusted_keys(link)
    missing = tmp_path / "missing.json"
    with pytest.raises(ConfigError):
        load_trusted_keys(missing)


def test_trusted_keys_file_rejects_invalid_entries(tmp_path):
    _, public = generate_keypair()
    valid = trusted_key_entry("builder-1", public)
    cases = [
        [valid, valid],
        [{"key_id": "builder-1"}],
        [{"key_id": "builder-1", "public_key": public_key_b64(public), "algorithm": "rsa"}],
        [{"key_id": "builder-1", "public_key": base64.b64encode(b"x" * 31).decode()}],
        [{"key_id": "bad key", "public_key": public_key_b64(public)}],
        [],
    ]
    for index, entries in enumerate(cases):
        path = tmp_path / f"bad-{index}.json"
        write_keys_file(path, entries)
        with pytest.raises(ConfigError):
            load_trusted_keys(path)
    bad_json = tmp_path / "bad-json.json"
    bad_json.write_text("{not json", encoding="utf-8")
    bad_json.chmod(0o600)
    with pytest.raises(ConfigError):
        load_trusted_keys(bad_json)


def test_coerce_trusted_keys_supports_mapping_iterable_and_path(tmp_path):
    _, public = generate_keypair()
    keys = coerce_trusted_keys({"builder-1": public})
    assert set(keys) == {"builder-1"}
    keys = coerce_trusted_keys([TrustedKey("builder-1", public)])
    assert set(keys) == {"builder-1"}
    path = write_keys_file(tmp_path / "keys.json", [trusted_key_entry("builder-1", public, pem=True)])
    assert set(coerce_trusted_keys(path)) == {"builder-1"}
    assert set(coerce_trusted_keys(str(path))) == {"builder-1"}
    with pytest.raises(ProvenanceError):
        coerce_trusted_keys(None)
    with pytest.raises(ProvenanceError):
        coerce_trusted_keys([])


def test_build_provenance_referrer_manifest_fields():
    doc_digest = digest_bytes(b"doc")
    manifest = build_provenance_referrer_manifest(
        provenance_blob_digest=doc_digest,
        provenance_blob_size=10,
        subject_manifest_digest=digest_bytes(b"subject"),
        subject_manifest_size=20,
        subject_media_type="application/vnd.oci.image.manifest.v1+json",
        annotations={"x": "y"},
    )
    assert manifest["schemaVersion"] == 2
    assert manifest["artifactType"] == PROVENANCE_ARTIFACT_TYPE
    assert manifest["config"]["mediaType"] == "application/vnd.oci.empty.v1+json"
    assert manifest["config"]["digest"] == digest_bytes(b"{}")
    assert manifest["config"]["size"] == 2
    assert manifest["layers"][0]["digest"] == doc_digest
    assert manifest["layers"][0]["mediaType"] == PROVENANCE_ARTIFACT_TYPE
    assert manifest["subject"]["digest"] == digest_bytes(b"subject")
    assert manifest["annotations"] == {"x": "y"}


# ------------------------------------------------------- util / storage


def test_validate_digest_repo_tag_and_reference():
    digest = "sha256:" + "a" * 64
    assert validate_digest(digest) == digest
    assert validate_reference(digest) == ("digest", digest)
    assert validate_reference("v1.2.3") == ("tag", "v1.2.3")
    assert validate_tag("Latest_1-2.3") == "Latest_1-2.3"
    assert validate_repository("library/alpine") == "library/alpine"
    assert validate_repository("my-org/my.repo_1") == "my-org/my.repo_1"
    for bad_digest in (
        "sha256:" + "A" * 64,
        "sha256:" + "a" * 63,
        "sha512:" + "a" * 64,
        "sha256:../" + "a" * 64,
        "",
        None,
    ):
        with pytest.raises(ValidationError):
            validate_digest(bad_digest)
    for bad_repo in (
        "Library/alpine",
        "library/../secret",
        "/library/alpine",
        "library//alpine",
        "library/alpine/",
        "library/alp ine",
        "library\\alpine",
        "a" * 256,
        "library/-bad",
        "library/bad-",
        "library/./x",
        "",
    ):
        with pytest.raises(ValidationError):
            validate_repository(bad_repo)
    for bad_tag in ("", "-bad", "bad tag", "a" * 129, "tag/slash", "tag:colon"):
        with pytest.raises(ValidationError):
            validate_tag(bad_tag)
    for bad_path in (
        "/v2/library/../x/manifests/v1",
        "/v2/%2e%2e/x",
        "/v2//library/manifests/v1",
        "v2/library/manifests/v1",
        "/v2/library/manifests/v1?x=1",
        "/v2/library/manifests/v1#x",
        "/v2/\\evil",
        "/v2/library/manifests/v1\x00",
        "/" + "a" * 2000,
    ):
        with pytest.raises(ValidationError):
            validate_safe_request_path(bad_path)


def test_repo_pattern_matching():
    assert validate_repo_pattern("library/*") == "library/*"
    assert repo_matches("library/*", "library/alpine")
    assert not repo_matches("library/*", "library/team/alpine")
    assert repo_matches("library/**", "library/team/alpine")
    assert repo_matches("**", "anything/at/all")
    assert repo_matches("my-org/*", "my-org/app")
    assert not repo_matches("my-org/*", "other-org/app")
    assert repo_matches("library/alpine", "library/alpine")
    assert not repo_matches("library/alpine", "library/alpine-extra")
    for bad in ("", "/x", "x/", "x//y", "x/../y", "x/*y", "X/*"):
        with pytest.raises(ValidationError):
            validate_repo_pattern(bad)


def test_strict_json_loads_limits():
    assert strict_json_loads(b'{"a": 1}', max_depth=4) == {"a": 1}
    for bad, kwargs in (
        (b'{"a": 1, "a": 2}', {}),
        (b'{"a": NaN}', {}),
        (b"[1,2,3,", {}),
        ("{}".encode() + b" " * 100, {"max_bytes": 10}),
        (b"[" * 20 + b"]" * 20, {"max_depth": 5}),
        (b"[" + b"1," * 50 + b"1]", {"max_nodes": 10}),
        (b"\xff", {}),
    ):
        with pytest.raises(ValidationError):
            strict_json_loads(bad, **kwargs)


def test_atomic_write_private_permissions_and_escape(tmp_path):
    root = tmp_path / "root"
    ensure_private_dir(root)
    assert (os.stat(root).st_mode & 0o777) == 0o700
    target = root / "a" / "b" / "file"
    atomic_write_private(target, b"hello", root=root)
    assert target.read_bytes() == b"hello"
    assert (os.stat(target).st_mode & 0o777) == 0o600
    assert (os.stat(target.parent).st_mode & 0o777) == 0o700
    with pytest.raises(ValidationError):
        atomic_write_private(tmp_path / "escape", b"x", root=root)
    with pytest.raises(ValidationError):
        atomic_write_private(root / ".." / "escape", b"x", root=root)
    link = root / "link"
    os.symlink(tmp_path / "outside", link)
    with pytest.raises(ValidationError):
        atomic_write_private(link / "file", b"x", root=root)


def test_integration_helpers():
    from guardian_registry_mirror.integration import (
        containerd_registry_mirror_config,
        docker_registry_mirror_config,
        gateway_integration_config,
    )

    cfg = gateway_integration_config()
    assert cfg["package_gate_upstream"] == {"name": "registry-mirror", "host": "127.0.0.1", "port": 8800}
    assert cfg["package_mirrors"] == [
        {"host": "mirror.workspace.test", "path_prefix": "/v2", "upstream": "registry-mirror"}
    ]
    with pytest.raises(ValueError):
        gateway_integration_config(mirror_host="127.0.0.1")
    with pytest.raises(ValueError):
        gateway_integration_config(path_prefix="v2")
    docker = docker_registry_mirror_config()
    assert docker["registry-mirrors"] == ["http://127.0.0.1:8800"]
    assert docker["insecure-registries"] == ["127.0.0.1:8800"]
    containerd = containerd_registry_mirror_config()
    assert 'registry.mirrors."docker.io"' in containerd
    assert 'endpoint = ["http://127.0.0.1:8800"]' in containerd


def test_storage_schema_dirs_clients_settings_and_append_only_events(tmp_path):
    storage = Storage(tmp_path / "data")
    for rel in ("blobs/sha256", "manifests/sha256", "provenance/sha256", "quarantine"):
        path = tmp_path / "data" / rel
        assert path.is_dir()
        assert (os.stat(path).st_mode & 0o777) == 0o700
    assert (os.stat(tmp_path / "data" / "mirror.sqlite3").st_mode & 0o777) == 0o600
    token = make_workspace_token("ws-a", "secret-token")
    storage.sync_clients((token,))
    assert storage.lookup_client(hash_client_token("secret-token")) == "ws-a"
    assert storage.lookup_client(hash_client_token("wrong")) is None
    # plaintext token is not stored in SQLite
    raw_db = (tmp_path / "data" / "mirror.sqlite3").read_bytes()
    assert b"secret-token" not in raw_db
    assert storage.get_setting("missing") is None
    storage.set_setting("k", "v")
    assert storage.get_setting("k") == "v"
    event_id = storage.record_event(
        "fetch", "fetched", workspace="ws-a", repository="library/demo", digest=digest_bytes(b"x"), data={"a": 1}
    )
    assert event_id == 1
    events = storage.list_events(after=0, limit=10)
    assert events[0]["kind"] == "fetch" and events[0]["data"] == {"a": 1}
    assert storage.stats()["events"] == 1
    conn = sqlite3.connect(tmp_path / "data" / "mirror.sqlite3")
    try:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE events SET outcome = 'tampered'")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM events")
        conn.rollback()
    finally:
        conn.close()
    assert len(storage.list_events()) == 1
