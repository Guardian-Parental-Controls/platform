from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from fakes import (
    ADMIN_TOKEN,
    CLIENT_TOKEN_A,
    CLIENT_TOKEN_B,
    admin_auth,
    auth,
    http_request,
)
from guardian_registry_mirror.provenance import provenance_digest
from guardian_registry_mirror.server import MAX_ADMIN_BODY


def mpath(repo="library/demo", ref="v1"):
    return f"/v2/{repo}/manifests/{ref}"


def bpath(digest, repo="library/demo"):
    return f"/v2/{repo}/blobs/{digest}"


def get(env, path, token=CLIENT_TOKEN_A, method="GET", headers=None):
    base = auth(token) if token is not None else {}
    merged = dict(base)
    merged.update(headers or {})
    return http_request(env.url, method, path, headers=merged)


def admin_get(env, path, token=ADMIN_TOKEN):
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    return http_request(env.url, "GET", path, headers=headers)


def admin_post(env, path, payload, token=ADMIN_TOKEN, raw_body=None):
    data = raw_body if raw_body is not None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return http_request(env.url, "POST", path, headers=headers, body=data)


def events(env):
    return env.mirror.list_events(after=0, limit=1000)


def test_admin_attach_provenance_allows_manifest_without_referrers(harness, keys):
    with harness() as env:
        env.fake.referrers_supported = False
        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, use_referrers=False
        )
        assert image.provenance_doc is not None
        status, _, _ = get(env, mpath())
        assert status == 403
        assert env.mirror.storage.get_manifest(image.manifest_digest) is None
        referrer_requests_before = sum(1 for r in env.fake.requests if "/referrers/" in r["path"])

        status, _, body = admin_post(
            env,
            "/admin/v1/provenance",
            {"repository": "library/demo", "provenance": image.provenance_doc},
        )
        assert status == 201
        result = json.loads(body)
        assert result["repository"] == "library/demo"
        assert result["manifest_digest"] == image.manifest_digest
        assert result["provenance_digest"] == provenance_digest(image.provenance_doc)
        assert result["key_id"] == keys.key_id

        updates = [e for e in events(env) if e["kind"] == "provenance_update"]
        assert len(updates) == 1
        assert updates[0]["outcome"] == "attached"
        assert updates[0]["workspace"] == "admin"
        assert updates[0]["digest"] == image.manifest_digest

        status, headers, body = get(env, mpath())
        assert status == 200
        assert body == image.manifest_body
        assert headers["docker-content-digest"] == image.manifest_digest
        assert env.mirror.storage.get_manifest(image.manifest_digest) is not None
        # No further provenance referrer was fetched after admin attachment.
        assert sum(1 for r in env.fake.requests if "/referrers/" in r["path"]) == referrer_requests_before


def test_admin_attach_accepts_raw_provenance_document(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, use_referrers=False
        )
        status, _, body = admin_post(env, "/admin/v1/provenance", image.provenance_doc)
        assert status == 201
        assert json.loads(body)["manifest_digest"] == image.manifest_digest
        status, _, _ = get(env, mpath())
        assert status == 200


def test_admin_attach_invalid_signature_and_repository_mismatch(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "v1", keys.private, key_id=keys.key_id, use_referrers=False
        )
        tampered = dict(image.provenance_doc)
        tampered["builder"] = "tampered-builder"
        status, _, _ = admin_post(env, "/admin/v1/provenance", tampered)
        assert status == 403
        assert env.mirror.storage.get_provenance_link(image.manifest_digest, "library/demo") is None
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["workspace"] == "admin"
        assert blocked[-1]["reason"] == "provenance_invalid"

        status, _, _ = admin_post(
            env,
            "/admin/v1/provenance",
            {"repository": "library/other", "provenance": image.provenance_doc},
        )
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "provenance_mismatch"

        status, _, _ = admin_post(env, "/admin/v1/provenance", [])
        assert status == 403
        status, _, _ = admin_post(env, "/admin/v1/provenance", {"provenance": image.provenance_doc, "extra": 1})
        assert status == 400


def test_admin_endpoints_require_loopback_admin_token_and_can_be_disabled(harness, tmp_path):
    with harness() as env:
        status, _, _ = admin_get(env, "/admin/v1/stats", token=None)
        assert status == 401
        status, _, _ = admin_get(env, "/admin/v1/stats", token="wrong-admin-token")
        assert status == 401
        reasons = [e["reason"] for e in events(env) if e["kind"] == "blocked"]
        assert "admin_auth_failed" in reasons
        status, _, body = admin_get(env, "/admin/v1/stats")
        assert status == 200
        assert json.loads(body)["provenance_required"] is True
        status, _, _ = http_request(
            env.url, "GET", "/admin/v1/stats", headers={"X-Admin-Token": ADMIN_TOKEN}
        )
        assert status == 200
        status, _, _ = admin_get(env, "/admin/v1/unknown")
        assert status == 404

    with harness(admin_token=None, data_dir=tmp_path / "no-admin") as env:
        status, _, body = admin_get(env, "/admin/v1/stats")
        assert status == 403
        assert "disabled" in body.decode()


def test_healthz_stats_cache_listing_and_no_secret_leaks(harness, image):
    with harness() as env:
        assert get(env, mpath())[0] == 200
        status, _, body = http_request(env.url, "GET", "/healthz")
        assert status == 200
        payload = json.loads(body)
        assert payload["status"] == "ok"
        assert payload["service"] == "guardian-registry-mirror"
        assert payload["provenance_required"] is True
        assert payload["cache"]["manifest_count"] == 1
        assert payload["cache"]["blob_count"] >= 3
        text = body.decode()
        for secret in (ADMIN_TOKEN, CLIENT_TOKEN_A, CLIENT_TOKEN_B):
            assert secret not in text

        status, _, _ = http_request(env.url, "POST", "/healthz", body=b"{}")
        assert status == 405
        status, _, _ = http_request(env.url, "GET", "/healthz?x=1")
        assert status == 400

        status, _, body = admin_get(env, "/admin/v1/stats")
        assert status == 200
        stats = json.loads(body)
        assert stats["blob_count"] >= 3
        assert stats["manifest_count"] == 1
        assert stats["provenance_links"] == 1
        assert stats["workspace_tokens"] == 2
        for secret in (ADMIN_TOKEN, CLIENT_TOKEN_A, CLIENT_TOKEN_B):
            assert secret not in body.decode()

        status, _, body = admin_get(env, "/admin/v1/cache")
        assert status == 200
        listing = json.loads(body)
        assert set(listing) == {"blobs", "manifests", "tags", "provenance"}
        assert listing["manifests"][0]["digest"] == image.manifest_digest
        assert listing["manifests"][0]["media_type"] == image.media_type
        assert {"repository": "library/demo", "tag": "v1", "digest": image.manifest_digest}.items() <= listing["tags"][0].items()
        assert any(b["digest"] == image.config_digest for b in listing["blobs"])
        assert listing["provenance"][0]["manifest_digest"] == image.manifest_digest
        assert listing["provenance"][0]["provenance_digest"] == image.provenance_digest


def test_admin_events_pagination_and_query_validation(harness, image):
    with harness() as env:
        assert get(env, mpath())[0] == 200
        status, _, body = admin_get(env, "/admin/v1/events?after=0&limit=2")
        assert status == 200
        page = json.loads(body)
        assert len(page["events"]) == 2
        assert page["after"] == 0 and page["limit"] == 2
        first_ids = [e["id"] for e in page["events"]]
        assert first_ids == sorted(first_ids)
        assert page["next_after"] == first_ids[-1]

        status, _, body = admin_get(env, f"/admin/v1/events?after={page['next_after']}&limit=100")
        page2 = json.loads(body)
        assert page2["events"]
        assert all(e["id"] > page["next_after"] for e in page2["events"])
        combined = first_ids + [e["id"] for e in page2["events"]]
        assert combined == sorted(combined) and len(set(combined)) == len(combined)

        status, _, body = admin_get(env, "/admin/v1/events?after=999999")
        empty = json.loads(body)
        assert empty["events"] == []
        assert empty["next_after"] == 999999

        for query in (
            "after=-1",
            "after=abc",
            "after=1&after=2",
            "limit=0",
            "limit=1001",
            "limit=abc",
            "unknown=1",
            "after=1&unknown=2",
        ):
            status, _, _ = admin_get(env, f"/admin/v1/events?{query}")
            assert status == 400, query
        status, _, _ = admin_get(env, "/admin/v1/events?after=0&limit=1000")
        assert status == 200
        status, _, _ = admin_get(env, "/admin/v1/events", token=None)
        assert status == 401
        status, _, _ = admin_get(env, "/admin/v1/events?after=0&limit=5")
        assert status == 200


def test_admin_policy_provenance_required_toggle(harness, keys):
    with harness() as env:
        image = env.fake.build_image(
            "library/demo", "missing", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        image2 = env.fake.build_image(
            "library/demo", "missing2", keys.private, key_id=keys.key_id, publish_provenance=False
        )
        assert get(env, mpath(ref="missing"))[0] == 403

        status, _, body = admin_post(env, "/admin/v1/policy", {"provenance_required": False})
        assert status == 200
        assert json.loads(body)["provenance_required"] is False
        updates = [e for e in events(env) if e["kind"] == "policy_update"]
        assert len(updates) == 1
        assert updates[0]["data"]["new"]["provenance_required"] is False

        # New and previously blocked manifests now work without provenance.
        status, _, body = get(env, mpath(ref="missing"))
        assert status == 200 and body == image.manifest_body
        status, _, body = get(env, mpath(ref="missing2"))
        assert status == 200 and body == image2.manifest_body

        status, _, body = admin_post(env, "/admin/v1/policy", {"provenance_required": True})
        assert status == 200
        assert json.loads(body)["provenance_required"] is True
        # Cached manifests without provenance are now refused.
        for tag in ("missing", "missing2"):
            status, _, _ = get(env, mpath(ref=tag))
            assert status == 403
        blocked = [e for e in events(env) if e["kind"] == "blocked"]
        assert blocked[-1]["reason"] == "provenance_missing"
        assert len([e for e in events(env) if e["kind"] == "policy_update"]) == 2


def test_admin_policy_and_repositories_updates(harness, keys):
    with harness() as env:
        env.fake.build_image("other/app", "v1", keys.private, key_id=keys.key_id)
        status, _, _ = get(env, mpath(repo="other/app"))
        assert status == 403
        assert [e for e in events(env) if e["kind"] == "blocked"][-1]["reason"] == "repo_denied"

        status, _, body = admin_get(env, "/admin/v1/repositories")
        assert json.loads(body) == {"allowed_repositories": ["library/*"]}
        status, _, body = admin_post(
            env, "/admin/v1/repositories", {"allowed_repositories": ["library/*", "other/*"]}
        )
        assert status == 200
        assert json.loads(body)["allowed_repositories"] == ["library/*", "other/*"]
        assert [e for e in events(env) if e["kind"] == "policy_update"][-1]["workspace"] == "admin"
        status, _, _ = get(env, mpath(repo="other/app"))
        assert status == 200

        status, _, body = admin_get(env, "/admin/v1/policy")
        assert json.loads(body)["allowed_repositories"] == ["library/*", "other/*"]
        status, _, body = admin_post(
            env, "/admin/v1/policy", {"allowed_repositories": ["library/*"]}
        )
        assert status == 200
        assert json.loads(body)["allowed_repositories"] == ["library/*"]
        env.fake.build_image("other/app", "v2", keys.private, key_id=keys.key_id)
        status, _, _ = get(env, mpath(repo="other/app", ref="v2"))
        assert status == 403


def test_admin_policy_invalid_updates(harness, tmp_path):
    with harness() as env:
        for payload in (
            {},
            {"unknown": True},
            {"provenance_required": "yes"},
            {"provenance_required": 1},
            {"allowed_repositories": "library/*"},
            {"allowed_repositories": ["../bad"]},
            {"allowed_repositories": ["Library/*"]},
        ):
            status, _, _ = admin_post(env, "/admin/v1/policy", payload)
            assert status == 400, payload
        assert [e for e in events(env) if e["kind"] == "policy_update"] == []
        status, _, _ = admin_post(env, "/admin/v1/repositories", {"allowed_repositories": ["a/*"]})
        assert status == 200
        status, _, _ = admin_post(env, "/admin/v1/repositories", {})
        assert status == 400
        status, _, _ = admin_post(env, "/admin/v1/repositories", {"allowed_repositories": ["a/*"], "x": 1})
        assert status == 400

    with harness(
        data_dir=tmp_path / "no-keys",
        provenance_required=False,
        trusted_keys=(),
        trusted_keys_file=None,
    ) as env:
        status, _, body = admin_post(env, "/admin/v1/policy", {"provenance_required": True})
        assert status == 400
        assert "trusted keys" in body.decode()
        assert env.mirror.policy()["provenance_required"] is False


def test_policy_persists_across_restart(tmp_path, harness, image):
    data_dir = tmp_path / "persist-policy"
    with harness(data_dir=data_dir) as env:
        status, _, _ = admin_post(
            env, "/admin/v1/policy", {"provenance_required": False, "allowed_repositories": ["library/*", "other/*"]}
        )
        assert status == 200
    with harness(data_dir=data_dir) as env:
        assert env.mirror.policy() == {
            "provenance_required": False,
            "allowed_repositories": ["library/*", "other/*"],
        }
        updates = [e for e in events(env) if e["kind"] == "policy_update"]
        assert len(updates) == 1


def test_denied_repo_uppercase_names_and_unsafe_paths_do_not_hit_upstream(harness, keys):
    with harness() as env:
        env.fake.build_image("other/app", "v1", keys.private, key_id=keys.key_id)
        status, _, _ = get(env, mpath(repo="other/app"))
        assert status == 403
        status, _, _ = get(env, "/v2/Library/demo/manifests/v1")
        assert status == 400
        for path in (
            "/v2/library/../secret/manifests/v1",
            "/v2/%2e%2e/secret/manifests/v1",
            "/v2/library%2fdemo/manifests/v1",
            "/v2//library/demo/manifests/v1",
            "/v2/library/demo/manifests/..",
            "/v2/library/demo/manifests/v1?foo=bar",
            "/v2/library/demo/blobs/sha256:" + "A" * 64,
            "/v2/library/demo/blobs/not-a-digest",
            f"/v2/library/demo/manifests/sha256:{'a' * 63}",
        ):
            status, _, _ = get(env, path)
            assert status == 400, path
        assert env.fake.requests == []
        reasons = [e["reason"] for e in events(env) if e["kind"] == "blocked"]
        assert "repo_denied" in reasons
        assert "name_invalid" in reasons
        assert "path_invalid" in reasons
        assert "digest_invalid" in reasons


def test_admin_request_body_limits_and_invalid_json(harness):
    with harness() as env:
        status, _, _ = admin_post(env, "/admin/v1/provenance", {}, raw_body=b"{not json")
        assert status == 400
        status, _, _ = admin_post(env, "/admin/v1/provenance", {}, raw_body=b"")
        assert status == 400
        big = b"{" + b"a" * (MAX_ADMIN_BODY + 10) + b"}"
        status, _, _ = admin_post(env, "/admin/v1/policy", {}, raw_body=big)
        assert status == 413
        status, _, _ = admin_post(env, "/admin/v1/events", {"a": 1})
        assert status == 405
        status, _, _ = admin_post(env, "/admin/v1/stats", {"a": 1})
        assert status == 405


def test_cache_and_audit_survive_service_restart_with_upstream_stopped(harness, image, registry, keys):
    data_dir = None
    with harness() as env:
        data_dir = env.mirror.config.data_dir
        assert get(env, mpath())[0] == 200
        assert get(env, bpath(image.layers[0][0]))[0] == 200
        registry.stop()
        status, _, _ = get(env, mpath())
        assert status == 200
    with harness(data_dir=data_dir) as env:
        status, _, body = get(env, mpath())
        assert status == 200 and body == image.manifest_body
        status, _, body = get(env, bpath(image.layers[0][0]))
        assert status == 200 and body == image.layers[0][1]
        # Provenance verification was cached and is revalidated locally.
        verified = [e for e in events(env) if e["kind"] in {"cache_hit", "provenance_verified"}]
        assert verified
