from __future__ import annotations

import base64
import json
import os
import threading

import pytest

from fakes import (
    CLIENT_TOKEN_A,
    CLIENT_TOKEN_B,
    FakeRegistryServer,
    admin_auth,
    auth,
    http_request,
)
from guardian_registry_mirror.mirror import OCI_IMAGE_MANIFEST, OCI_INDEX
from guardian_registry_mirror.provenance import create_signed_provenance
from guardian_registry_mirror.util import digest_bytes


def mpath(repo="library/demo", ref="v1"):
    return f"/v2/{repo}/manifests/{ref}"


def bpath(digest, repo="library/demo"):
    return f"/v2/{repo}/blobs/{digest}"


def get(env, path, token=CLIENT_TOKEN_A, method="GET", headers=None):
    base = auth(token) if token is not None else {}
    merged = dict(base)
    merged.update(headers or {})
    return http_request(env.url, method, path, headers=merged)


def events(env):
    return env.mirror.list_events(after=0, limit=1000)


def test_v2_root_requires_auth_and_accepts_bearer_and_basic(harness):
    with harness() as env:
        status, headers, body = http_request(env.url, "GET", "/v2/")
        assert status == 401
        assert "bearer" in headers.get("www-authenticate", "").lower()
        assert events(env)[-1]["kind"] == "blocked"
        assert events(env)[-1]["reason"] == "auth_failed"

        for bad_header in (
            {"Authorization": "Basic !!!notbase64"},
            {"Authorization": "Bearer wrong-token"},
            {"Authorization": "Digest abc"},
            {"Authorization": "Bearer "},
        ):
            status, _, _ = http_request(env.url, "GET", "/v2/", headers=bad_header)
            assert status == 401

        status, headers, body = http_request(env.url, "GET", "/v2/", headers=auth(CLIENT_TOKEN_A))
        assert status == 200
        assert json.loads(body) == {}
        assert headers["docker-distribution-api-version"] == "registry/2.0"

        basic = base64.b64encode(f"ignored:{CLIENT_TOKEN_B}".encode()).decode()
        status, _, _ = http_request(
            env.url, "GET", "/v2/", headers={"Authorization": f"Basic {basic}"}
        )
        assert status == 200
        status, _, _ = http_request(env.url, "HEAD", "/v2/", headers=auth(CLIENT_TOKEN_A))
        assert status == 200
        assert status == 200


def test_unknown_token_blocked_before_upstream(harness, image):
    with harness() as env:
        status, _, _ = http_request(env.url, "GET", mpath(), headers=auth("bad-token"))
        assert status == 401
        assert env.fake.requests == []
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "auth_failed"


def test_pull_through_valid_image(harness, image, keys):
    with harness() as env:
        status, headers, body = get(env, mpath())
        assert status == 200
        assert body == image.manifest_body
        assert headers["content-type"] == OCI_IMAGE_MANIFEST
        assert headers["docker-content-digest"] == image.manifest_digest
        assert headers["content-length"] == str(len(image.manifest_body))
        assert env.fake.counts[mpath()] == 1

        status, headers, body = get(env, bpath(image.config_digest))
        assert status == 200
        assert body == image.config_bytes
        assert headers["docker-content-digest"] == image.config_digest
        assert headers["content-type"] == "application/octet-stream"

        layer_digest, layer_bytes = image.layers[0]
        status, headers, body = get(env, bpath(layer_digest))
        assert status == 200
        assert body == layer_bytes
        assert headers["content-length"] == str(len(layer_bytes))
        assert env.fake.counts[bpath(layer_digest)] == 1

        # Cached manifest still revalidates referenced blobs without upstream calls.
        before = len(env.fake.requests)
        status, _, body = get(env, mpath())
        assert status == 200
        assert body == image.manifest_body
        assert len(env.fake.requests) == before
        assert env.fake.counts[mpath()] == 1

        # Cached blob request.
        status, _, body = get(env, bpath(layer_digest))
        assert status == 200 and body == layer_bytes
        assert env.fake.counts[bpath(layer_digest)] == 1

        stored_events = events(env)
        kinds = {e["kind"] for e in stored_events}
        assert {"fetch", "cache_hit", "provenance_verified"}.issubset(kinds)
        fetch_resources = {(e["data"].get("resource"), e["data"].get("media_type")) for e in stored_events if e["kind"] == "fetch"}
        assert ("manifest", OCI_IMAGE_MANIFEST) in fetch_resources
        assert any(e["kind"] == "fetch" and e["data"].get("resource") == "blob" for e in stored_events)
        hit_resources = {e["data"].get("resource") for e in stored_events if e["kind"] == "cache_hit"}
        assert {"manifest", "blob"}.issubset(hit_resources)
        all_ws = {e["workspace"] for e in stored_events if e["kind"] in {"fetch", "cache_hit"}}
        assert all_ws == {"ws-a"}


def test_manifest_by_digest_and_head_requests(harness, image):
    with harness() as env:
        status, headers, body = get(env, mpath(ref=image.manifest_digest), method="HEAD")
        assert status == 200
        assert body == b""
        assert headers["content-length"] == str(len(image.manifest_body))
        assert headers["docker-content-digest"] == image.manifest_digest
        assert headers["content-type"] == OCI_IMAGE_MANIFEST

        status, headers, body = get(env, mpath(ref=image.manifest_digest))
        assert status == 200
        assert body == image.manifest_body

        layer_digest, layer_bytes = image.layers[0]
        status, headers, body = get(env, bpath(layer_digest), method="HEAD")
        assert status == 200
        assert body == b""
        assert headers["content-length"] == str(len(layer_bytes))
        assert headers["docker-content-digest"] == layer_digest

        status, _, body = get(env, bpath(layer_digest))
        assert status == 200 and body == layer_bytes
        assert env.fake.counts[bpath(layer_digest)] == 1


def test_blob_direct_fetch_cache_hit_and_workspace(harness, image):
    with harness() as env:
        layer_digest, layer_bytes = image.layers[1]
        status, _, body = get(env, bpath(layer_digest), token=CLIENT_TOKEN_B)
        assert status == 200 and body == layer_bytes
        status, _, body = get(env, bpath(layer_digest), token=CLIENT_TOKEN_B)
        assert status == 200 and body == layer_bytes
        assert env.fake.counts[bpath(layer_digest)] == 1
        matching = [
            e for e in events(env) if e["digest"] == layer_digest and e["kind"] in {"fetch", "cache_hit"}
        ]
        assert [e["kind"] for e in matching] == ["fetch", "cache_hit"]
        assert all(e["workspace"] == "ws-b" for e in matching)


def test_cache_served_after_upstream_stops_and_after_restart(harness, image, registry):
    layer_digest, layer_bytes = image.layers[0]
    with harness() as env:
        assert get(env, mpath())[0] == 200
        assert get(env, bpath(layer_digest))[0] == 200
        registry.stop()
        status, headers, body = get(env, mpath())
        assert status == 200
        assert body == image.manifest_body
        assert headers["docker-content-digest"] == image.manifest_digest
        status, _, body = get(env, bpath(layer_digest))
        assert status == 200 and body == layer_bytes
        assert any(e["kind"] == "cache_hit" for e in events(env))
    # New process-equivalent instance with the same data_dir and upstream down.
    with harness() as env:
        status, _, body = get(env, mpath())
        assert status == 200 and body == image.manifest_body
        status, _, body = get(env, bpath(layer_digest))
        assert status == 200 and body == layer_bytes


def test_missing_provenance_blocks_and_does_not_cache(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        status, _, body = get(env, mpath())
        assert status == 403
        payload = json.loads(body)
        assert payload["errors"][0]["code"] == "PROVENANCE_MISSING"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None
        assert not (env.mirror.config.data_dir / "manifests" / "sha256" / image.manifest_digest.split(":")[1][:2] / image.manifest_digest.split(":")[1]).exists()
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "provenance_missing"
        assert blocked[-1]["repository"] == "library/demo"
        # no layer blob should have been fetched before provenance failed
        assert all("/blobs/" not in r["path"] for r in env.fake.requests)


def test_referrers_unsupported_blocks(harness, keys):
    with harness() as env:
        env.fake.referrers_supported = False
        image = env.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        status, _, body = get(env, mpath())
        assert status == 403
        assert json.loads(body)["errors"][0]["code"] == "PROVENANCE_MISSING"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_missing"


def test_referrers_500_returns_502_and_audits(harness, keys):
    with harness() as env:
        env.fake.referrers_force_status = 500
        image = env.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        status, _, _ = get(env, mpath())
        assert status == 502
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "upstream_unavailable"


def test_referrers_invalid_json_returns_403(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        # Rebuild with provenance then corrupt the referrers response.
        image = env.fake.build_image(
            "library/demo",
            "v2",
            keys.private,
            key_id=keys.key_id,
            provenance_mutator=lambda doc: doc,
        )
        env.fake.referrers_raw[("library/demo", image.manifest_digest)] = b"{not valid json"
        status, _, _ = get(env, mpath(ref="v2"))
        assert status == 403
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "provenance_invalid"


def test_invalid_signature_provenance_blocks(harness, keys):
    with harness() as env:
        def tamper(doc):
            doc = dict(doc)
            doc["signature"] = base64.b64encode(b"\x00" * 64).decode()
            return doc

        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, provenance_mutator=tamper
        )
        status, _, body = get(env, mpath())
        assert status == 403
        assert json.loads(body)["errors"][0]["code"] == "PROVENANCE_INVALID"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "provenance_invalid"


def test_untrusted_and_wrong_key_provenance_blocks(harness, keys):
    from fakes import generate_keypair

    other_private, _ = generate_keypair()
    with harness() as env:
        # Correct key_id but signed by a key we do not trust.
        env.fake.build_image("library/demo", "wrong-key", other_private, key_id=keys.key_id)
        status, _, _ = get(env, mpath(ref="wrong-key"))
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_invalid"

        # Unknown key_id.
        env.fake.build_image("library/demo", "unknown-key", keys.private, key_id="unknown-builder")
        status, _, _ = get(env, mpath(ref="unknown-key"))
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_untrusted"


def _signed_doc(keys, repo, tag, image, *, manifest_digest=None, layers=None, config_digest=None):
    layer_list = layers if layers is not None else [
        {"digest": d, "size": len(b)} for d, b in image.layers
    ]
    return create_signed_provenance(
        keys.private,
        key_id=keys.key_id,
        repository=repo,
        reference=tag,
        manifest_digest=manifest_digest or image.manifest_digest,
        config_digest=config_digest or image.config_digest,
        layers=layer_list,
        sbom_digest=digest_bytes(b"sbom"),
        base_image_digest=digest_bytes(b"base"),
        builder="fake-builder",
        source_identity="test://fixture",
        recipe_digest=digest_bytes(b"recipe"),
        created_at="2026-01-01T00:00:00Z",
    )


def test_provenance_manifest_digest_mismatch_blocks(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        env.fake.add_manifest("library/demo", "v1", image.manifest_body, image.media_type)
        wrong = _signed_doc(keys, "library/demo", "v1", image, manifest_digest=digest_bytes(b"other"))
        env.fake.publish_provenance("library/demo", image.manifest_digest, len(image.manifest_body), wrong)
        status, _, _ = get(env, mpath())
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_mismatch"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None


def test_provenance_layer_or_config_mismatch_blocks(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "layers", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        env.fake.add_manifest("library/demo", "layers", image.manifest_body, image.media_type)
        wrong_layers = _signed_doc(
            keys, "library/demo", "layers", image, layers=[{"digest": digest_bytes(b"bad"), "size": 3}]
        )
        env.fake.publish_provenance("library/demo", image.manifest_digest, len(image.manifest_body), wrong_layers)
        status, _, _ = get(env, mpath(ref="layers"))
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_mismatch"

        image2 = env.fake.build_image(
            "library/demo", "config", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        env.fake.add_manifest("library/demo", "config", image2.manifest_body, image2.media_type)
        wrong_config = _signed_doc(
            keys, "library/demo", "config", image2, config_digest=digest_bytes(b"bad-config")
        )
        env.fake.publish_provenance("library/demo", image2.manifest_digest, len(image2.manifest_body), wrong_config)
        status, _, _ = get(env, mpath(ref="config"))
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_mismatch"


def test_provenance_artifact_via_annotation_marker_and_missing_subject(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "ann", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        env.fake.add_manifest("library/demo", "ann", image.manifest_body, image.media_type)
        doc = _signed_doc(keys, "library/demo", "ann", image)
        env.fake.publish_provenance(
            "library/demo",
            image.manifest_digest,
            len(image.manifest_body),
            doc,
            descriptor_uses_annotation=True,
        )
        status, _, _ = get(env, mpath(ref="ann"))
        assert status == 200

        image2 = env.fake.build_image(
            "library/demo", "nosub", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        env.fake.add_manifest("library/demo", "nosub", image2.manifest_body, image2.media_type)
        doc2 = _signed_doc(keys, "library/demo", "nosub", image2)
        env.fake.publish_provenance(
            "library/demo",
            image2.manifest_digest,
            len(image2.manifest_body),
            doc2,
            include_subject=False,
        )
        status, _, _ = get(env, mpath(ref="nosub"))
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_invalid"


def test_provenance_artifact_annotation_digest_marker(harness, keys):
    from guardian_registry_mirror.provenance import PROVENANCE_ANNOTATION, provenance_digest
    from guardian_registry_mirror.util import canonical_json_bytes

    with harness() as env:
        image = env.fake.build_image("library/demo", "annotated", keys.private, key_id=keys.key_id)
        # Rewrite the referrer artifact to point at the provenance blob only via
        # the sidecar artifact annotation dev.guardian.provenance.digest.
        descriptor = env.fake.referrers[("library/demo", image.manifest_digest)][0]
        artifact = json.loads(
            env.fake.manifests[("library/demo", descriptor["digest"])]["body"].decode()
        )
        artifact["annotations"] = {PROVENANCE_ANNOTATION: image.provenance_digest}
        artifact["layers"] = [
            {
                "mediaType": "application/octet-stream",
                "digest": image.provenance_digest,
                "size": len(image.provenance_bytes),
            }
        ]
        new_body = canonical_json_bytes(artifact)
        new_digest = env.fake.add_manifest_by_digest("library/demo", new_body, OCI_IMAGE_MANIFEST)
        descriptor["digest"] = new_digest
        descriptor["size"] = len(new_body)
        status, _, body = get(env, mpath(ref="annotated"))
        assert status == 200
        assert json.loads(body)["schemaVersion"] == 2

        # A wrong annotation digest is rejected as an invalid provenance request.
        image2 = env.fake.build_image(
            "library/demo", "bad-annotated", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        env.fake.add_manifest("library/demo", "bad-annotated", image2.manifest_body, image2.media_type)
        doc = _signed_doc(keys, "library/demo", "bad-annotated", image2)
        env.fake.publish_provenance(
            "library/demo", image2.manifest_digest, len(image2.manifest_body), doc
        )
        descriptor2 = env.fake.referrers[("library/demo", image2.manifest_digest)][0]
        artifact2 = json.loads(
            env.fake.manifests[("library/demo", descriptor2["digest"])]["body"].decode()
        )
        artifact2["annotations"] = {PROVENANCE_ANNOTATION: digest_bytes(b"missing-provenance")}
        artifact2["layers"] = []
        new_body2 = canonical_json_bytes(artifact2)
        new_digest2 = env.fake.add_manifest_by_digest("library/demo", new_body2, OCI_IMAGE_MANIFEST)
        descriptor2["digest"] = new_digest2
        descriptor2["size"] = len(new_body2)
        status, _, _ = get(env, mpath(ref="bad-annotated"))
        assert status == 403


def test_manifest_bad_content_type_rejected(harness, image):
    with harness() as env:
        env.fake.content_type_overrides[("library/demo", "v1")] = "application/json"
        status, _, _ = get(env, mpath())
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "manifest_media_type_invalid"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None

        env.fake.content_type_overrides[("library/demo", "v1")] = ""
        status, _, _ = get(env, mpath())
        assert status == 502


def test_manifest_oversized_rejected(harness, keys):
    with harness(max_manifest_bytes=64) as env:
        image = env.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        status, _, _ = get(env, mpath())
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "manifest_too_large"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None


def test_blob_oversized_rejected(harness, keys):
    with harness(max_blob_bytes=8) as env:
        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, layer_payloads=[b"0123456789abcdef"]
        )
        layer_digest, _ = image.layers[0]
        status, _, _ = get(env, bpath(layer_digest))
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "blob_too_large"
        assert env.mirror.storage.get_blob(layer_digest) is None


def test_blob_digest_mismatch_rejected_and_not_cached(harness, image):
    with harness() as env:
        layer_digest, layer_bytes = image.layers[0]
        env.fake.override_blobs[layer_digest] = b"tampered bytes from upstream"
        status, _, body = get(env, bpath(layer_digest))
        assert status == 502
        assert body != b"tampered bytes from upstream"
        assert env.mirror.storage.get_blob(layer_digest) is None
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "digest_mismatch"
        # Later request with healthy upstream succeeds (failure did not poison cache).
        env.fake.override_blobs.pop(layer_digest)
        status, _, body = get(env, bpath(layer_digest))
        assert status == 200 and body == layer_bytes


def test_manifest_digest_mismatch_rejected(harness, keys):
    with harness() as env:
        image = env.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        other = env.fake.build_image("library/demo", "other", keys.private, key_id=keys.key_id)
        env.fake.override_manifests[("library/demo", image.manifest_digest)] = (
            other.manifest_body,
            other.media_type,
        )
        status, _, _ = get(env, mpath(ref=image.manifest_digest))
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "digest_mismatch"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None


def test_manifest_with_corrupted_layer_fails_closed(harness, keys):
    with harness() as env:
        image = env.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        layer_digest, _ = image.layers[0]
        env.fake.override_blobs[layer_digest] = b"corrupt layer"
        status, _, _ = get(env, mpath())
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "digest_mismatch"
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None


def test_environment_proxy_variables_are_ignored(harness, image, monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    with harness() as env:
        status, _, body = get(env, mpath())
        assert status == 200
        assert body == image.manifest_body


def test_upstream_500_404_and_unknown_blob(harness, image):
    with harness() as env:
        env.fake.fail_status[mpath()] = 500
        status, _, _ = get(env, mpath())
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "upstream_unavailable"
        env.fake.fail_status.pop(mpath())

        status, _, body = get(env, mpath(ref="does-not-exist"))
        assert status == 404
        assert json.loads(body)["errors"][0]["code"] == "MANIFEST_UNKNOWN"
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "manifest_not_found"

        missing_digest = "sha256:" + "f" * 64
        status, _, body = get(env, bpath(missing_digest))
        assert status == 404
        assert json.loads(body)["errors"][0]["code"] == "BLOB_UNKNOWN"
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "blob_not_found"


def test_upstream_timeout_returns_502(harness, image):
    with harness(timeout_seconds=0.15) as env:
        env.fake.delays[mpath()] = 0.8
        status, _, _ = get(env, mpath())
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "upstream_unavailable"


def test_redirects_blocked_by_default_and_same_origin_bounded(harness, image, registry, tmp_path):
    with harness(data_dir=tmp_path / "redir-1") as env:
        env.fake.redirects[mpath()] = registry.url + mpath(ref="v1-redirected")
        status, _, _ = get(env, mpath())
        assert status == 502
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "redirect_blocked"

    with harness(max_redirects=1, data_dir=tmp_path / "redir-2") as env:
        env.fake.add_manifest("library/demo", "v1-redirected", image.manifest_body, image.media_type)
        env.fake.redirects[mpath()] = "/v2/library/demo/manifests/v1-redirected"
        status, headers, body = get(env, mpath())
        assert status == 200
        assert body == image.manifest_body
        assert headers["docker-content-digest"] == image.manifest_digest

    with harness(max_redirects=2, data_dir=tmp_path / "redir-3") as env:
        env.fake.redirects[mpath()] = "http://127.0.0.1:1/v2/library/demo/manifests/v1"
        status, _, _ = get(env, mpath())
        assert status == 502
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "redirect_blocked"


def test_upstream_credentials_are_forwarded_and_not_leaked(harness, registry, keys, tmp_path):
    from guardian_registry_mirror.config import Upstream

    upstream_secret = "upstream-secret-token"
    registry.fake.require_auth = f"Bearer {upstream_secret}"
    with harness(
        upstreams=(Upstream(url=registry.url, bearer_token=upstream_secret),),
        data_dir=tmp_path / "creds-1",
    ) as env:
        image = env.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        status, headers, body = get(env, mpath())
        assert status == 200
        assert body == image.manifest_body
        assert upstream_secret.encode() not in body
        for value in headers.values():
            assert upstream_secret not in value
            assert CLIENT_TOKEN_A not in value
        assert env.fake.requests
        assert all(r["authorization"] == f"Bearer {upstream_secret}" for r in env.fake.requests)
        assert all(CLIENT_TOKEN_A not in (r["authorization"] or "") for r in env.fake.requests)

    with harness(
        upstreams=(Upstream(url=registry.url, bearer_token="wrong-upstream-token"),),
        data_dir=tmp_path / "creds-2",
    ) as env:
        status, headers, body = get(env, mpath())
        assert status == 502
        assert b"wrong-upstream-token" not in body
        assert b"upstream-secret-token" not in body
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "upstream_auth_failed"


def test_upstream_basic_auth_and_multiple_upstream_failover(harness, registry, keys, tmp_path):
    from guardian_registry_mirror.config import Upstream

    basic = "Basic " + base64.b64encode(b"up-user:up-pass").decode()
    registry.fake.require_auth = basic
    with harness(
        upstreams=(
            Upstream(url=registry.url, basic_username="up-user", basic_password="up-pass"),
        ),
        data_dir=tmp_path / "basic-data",
    ) as env:
        env.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        status, _, _ = get(env, mpath())
        assert status == 200
    first = FakeRegistryServer().start()
    second = FakeRegistryServer().start()
    try:
        first.fake.fail_contains.append(("/v2/", 500))
        second.fake.build_image("library/demo", "v1", keys.private, key_id=keys.key_id)
        with harness(
            upstreams=(Upstream(url=first.url), Upstream(url=second.url)),
            data_dir=tmp_path / "failover-data",
        ) as env:
            status, _, body = get(env, mpath())
            assert status == 200
            assert second.fake.counts[mpath()] == 1
            assert first.fake.counts[mpath()] >= 1
    finally:
        first.stop()
        second.stop()


def test_client_auth_disabled_uses_anonymous_workspace(harness, image):
    with harness(require_client_auth=False, workspace_tokens=()) as env:
        status, _, body = get(env, mpath(), token=None)
        assert status == 200
        assert body == image.manifest_body
        fetched = [e for e in events(env) if e["kind"] == "fetch" and e["data"].get("resource") == "manifest"]
        assert fetched[-1]["workspace"] == "anonymous"


def test_concurrent_blob_fetch_is_deduplicated(harness, image):
    with harness() as env:
        layer_digest, layer_bytes = image.layers[0]
        env.fake.delays[bpath(layer_digest)] = 0.15
        results = []
        barrier = threading.Barrier(4)

        def worker():
            barrier.wait()
            results.append(get(env, bpath(layer_digest)))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert len(results) == 4
        assert all(status == 200 and body == layer_bytes for status, _, body in results)
        assert env.fake.counts[bpath(layer_digest)] == 1


def test_concurrent_manifest_fetch_is_deduplicated(harness, image):
    with harness() as env:
        env.fake.delays[mpath()] = 0.15
        results = []
        barrier = threading.Barrier(4)

        def worker():
            barrier.wait()
            results.append(get(env, mpath()))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert len(results) == 4
        assert all(status == 200 and body == image.manifest_body for status, _, body in results)
        assert env.fake.counts[mpath()] == 1


def test_corrupted_cached_blob_is_rejected_and_quarantined(harness, image):
    with harness() as env:
        layer_digest, layer_bytes = image.layers[0]
        assert get(env, bpath(layer_digest))[0] == 200
        hex_digest = layer_digest.split(":")[1]
        path = env.mirror.config.data_dir / "blobs" / "sha256" / hex_digest[:2] / hex_digest
        assert path.is_file()
        path.write_bytes(b"corrupted cache data")
        status, _, body = get(env, bpath(layer_digest))
        assert status == 502
        assert b"corrupted cache data" not in body
        assert not path.exists()
        assert env.mirror.storage.get_blob(layer_digest) is None
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "digest_mismatch"
        quarantine = env.mirror.config.data_dir / "quarantine"
        assert any(p.name.startswith("blobs-") for p in quarantine.iterdir())


def test_corrupted_cached_manifest_is_rejected(harness, image):
    with harness() as env:
        assert get(env, mpath())[0] == 200
        hex_digest = image.manifest_digest.split(":")[1]
        path = env.mirror.config.data_dir / "manifests" / "sha256" / hex_digest[:2] / hex_digest
        path.write_bytes(b'{"schemaVersion":2}')
        status, _, body = get(env, mpath())
        assert status == 502
        assert b'"schemaVersion":2' not in body
        assert not path.exists()
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "digest_mismatch"


def test_cache_layout_permissions_and_no_partial_files(harness, image):
    with harness() as env:
        assert get(env, mpath())[0] == 200
        data_dir = env.mirror.config.data_dir
        for kind, digest in (
            ("manifests", image.manifest_digest),
            ("blobs", image.config_digest),
            ("blobs", image.layers[0][0]),
            ("provenance", image.provenance_digest),
        ):
            hex_digest = digest.split(":")[1]
            path = data_dir / kind / "sha256" / hex_digest[:2] / hex_digest
            assert path.is_file()
            assert (os.stat(path).st_mode & 0o777) == 0o600
            assert (os.stat(path.parent).st_mode & 0o777) == 0o700
        assert list((data_dir / "quarantine").iterdir()) == []


def _build_index(env, keys, repo="library/demo", tag="index", *, with_provenance=True):
    child = env.fake.build_image(repo, "child", keys.private, key_id=keys.key_id)
    index_doc = {
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [
            {
                "mediaType": OCI_IMAGE_MANIFEST,
                "digest": child.manifest_digest,
                "size": len(child.manifest_body),
                "platform": {"architecture": "amd64", "os": "linux"},
            }
        ],
    }
    index_body = json.dumps(index_doc, separators=(",", ":"), sort_keys=True).encode()
    index_digest = env.fake.add_manifest(repo, tag, index_body, OCI_INDEX)
    if with_provenance:
        doc = create_signed_provenance(
            keys.private,
            key_id=keys.key_id,
            repository=repo,
            reference=tag,
            manifest_digest=index_digest,
            config_digest="",
            layers=[],
            sbom_digest=digest_bytes(b"sbom-index"),
            base_image_digest=digest_bytes(b"base-index"),
            builder="fake-builder",
            source_identity="test://fixture",
            recipe_digest=digest_bytes(b"recipe-index"),
            created_at="2026-01-01T00:00:00Z",
        )
        env.fake.publish_provenance(
            repo,
            index_digest,
            len(index_body),
            doc,
            subject_media_type=OCI_INDEX,
        )
    return child, index_digest, index_body


def test_index_manifest_and_lazy_child_verification(harness, keys):
    with harness() as env:
        child, index_digest, index_body = _build_index(env, keys)
        status, headers, body = get(env, mpath(ref="index"))
        assert status == 200
        assert body == index_body
        assert headers["content-type"] == OCI_INDEX
        assert headers["docker-content-digest"] == index_digest
        # Child manifest is verified lazily when requested.
        status, headers, body = get(env, mpath(repo=child.repo, ref=child.manifest_digest))
        assert status == 200
        assert body == child.manifest_body
        status, _, body = get(env, bpath(child.layers[0][0], repo=child.repo))
        assert status == 200 and body == child.layers[0][1]


def test_index_missing_provenance_blocks(harness, keys):
    with harness() as env:
        _, index_digest, _ = _build_index(env, keys, with_provenance=False)
        status, _, _ = get(env, mpath(ref="index"))
        assert status == 403
        assert env.mirror.storage.get_manifest(index_digest) is None
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_missing"


def test_methods_and_unknown_routes(harness, image):
    with harness() as env:
        for method in ("PUT", "POST", "DELETE", "PATCH"):
            status, headers, _ = get(env, mpath(), method=method)
            assert status == 405
            assert "GET" in headers.get("allow", "")
        status, _, _ = http_request(
            env.url, "PUT", mpath(), headers=auth(CLIENT_TOKEN_A), body=b"{}"
        )
        assert status == 405
        status, _, _ = get(env, "/v2/library/demo/unknown/v1")
        assert status == 404
        status, _, _ = http_request(env.url, "GET", "/unknown", headers=auth(CLIENT_TOKEN_A))
        assert status == 404
        assert env.fake.requests == []
