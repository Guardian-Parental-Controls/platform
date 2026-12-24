"""Loopback fake upstream registry and test helpers (no external network)."""

from __future__ import annotations

import base64
import json
import ssl
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from guardian_registry_mirror.config import MirrorConfig, Upstream, make_workspace_token
from guardian_registry_mirror.mirror import (
    OCI_INDEX,
    OCI_IMAGE_MANIFEST,
)
from guardian_registry_mirror.provenance import (
    PROVENANCE_ARTIFACT_TYPE,
    TrustedKey,
    build_provenance_referrer_manifest,
    create_signed_provenance,
    provenance_digest,
)
from guardian_registry_mirror.util import canonical_json_bytes, digest_bytes

CLIENT_TOKEN_A = "client-secret-a"
CLIENT_TOKEN_B = "client-secret-b"
ADMIN_TOKEN = "admin-secret-token"


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    private = Ed25519PrivateKey.generate()
    return private, private.public_key()


def public_key_b64(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


def public_key_pem(public: Ed25519PublicKey) -> str:
    return public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def trusted_key_entry(key_id: str, key: Ed25519PrivateKey | Ed25519PublicKey, *, pem: bool = False) -> dict[str, str]:
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return {
        "key_id": key_id,
        "public_key": public_key_pem(public) if pem else public_key_b64(public),
    }


def write_keys_file(
    path: Path,
    entries: list[dict[str, Any]],
    *,
    mode: int = 0o600,
    make_parent: bool = True,
) -> Path:
    if make_parent:
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"keys": entries}), encoding="utf-8")
    path.chmod(mode)
    return path


def base_config(
    tmp_path: Path,
    upstream_url: str,
    public_key: Ed25519PublicKey | dict[str, TrustedKey],
    *,
    key_id: str = "builder-1",
    **overrides: Any,
) -> MirrorConfig:
    if isinstance(public_key, dict):
        keys = tuple(public_key.values())
    else:
        keys = (TrustedKey(key_id=key_id, public_key=public_key),)
    params: dict[str, Any] = {
        "data_dir": tmp_path / "mirror-data",
        "upstreams": (Upstream(url=upstream_url),),
        "allowed_repositories": ("library/*",),
        "allow_private_upstreams": True,
        "timeout_seconds": 3.0,
        "trusted_keys": keys,
        "workspace_tokens": (
            make_workspace_token("ws-a", CLIENT_TOKEN_A),
            make_workspace_token("ws-b", CLIENT_TOKEN_B),
        ),
        "admin_token": ADMIN_TOKEN,
        "host": "127.0.0.1",
        "port": 0,
    }
    params.update(overrides)
    return MirrorConfig(**params)


@dataclass
class ImageInfo:
    repo: str
    tag: str
    manifest_digest: str
    manifest_body: bytes
    media_type: str
    config_digest: str
    config_bytes: bytes
    layers: list[tuple[str, bytes]]
    provenance_doc: dict[str, Any] | None
    provenance_bytes: bytes | None
    provenance_digest: str | None
    artifact_digest: str | None


class FakeRegistry:
    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.manifests: dict[tuple[str, str], dict[str, Any]] = {}
        self.override_manifests: dict[tuple[str, str], tuple[bytes, str]] = {}
        self.override_blobs: dict[str, bytes] = {}
        self.referrers: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.referrers_supported = True
        self.referrers_force_status: int | None = None
        self.referrers_raw: dict[tuple[str, str], bytes] = {}
        self.requests: list[dict[str, Any]] = []
        self.counts: Counter[str] = Counter()
        self.lock = threading.Lock()
        self.fail_status: dict[str, int] = {}
        self.fail_contains: list[tuple[str, int]] = []
        self.redirects: dict[str, str] = {}
        self.delays: dict[str, float] = {}
        self.content_type_overrides: dict[tuple[str, str], str] = {}
        self.require_auth: str | None = None

    # -------------------------------------------------------- setup helpers
    def add_blob(self, data: bytes) -> str:
        digest = digest_bytes(data)
        self.blobs[digest] = data
        return digest

    def add_manifest(self, repo: str, tag: str, body: bytes, media_type: str) -> str:
        digest = digest_bytes(body)
        entry = {"body": body, "media_type": media_type, "digest": digest}
        self.manifests[(repo, tag)] = entry
        self.manifests[(repo, digest)] = entry
        return digest

    def add_manifest_by_digest(self, repo: str, body: bytes, media_type: str) -> str:
        digest = digest_bytes(body)
        self.manifests[(repo, digest)] = {"body": body, "media_type": media_type, "digest": digest}
        return digest

    def publish_provenance(
        self,
        repo: str,
        manifest_digest: str,
        manifest_size: int,
        document: dict[str, Any],
        *,
        use_referrers: bool = True,
        subject_media_type: str = OCI_IMAGE_MANIFEST,
        descriptor_uses_annotation: bool = False,
        artifact_annotations: dict[str, str] | None = None,
        include_subject: bool = True,
        include_artifact_type: bool = True,
    ) -> tuple[str, str | None]:
        raw = canonical_json_bytes(document)
        doc_digest = provenance_digest(document)
        assert digest_bytes(raw) == doc_digest
        self.blobs[doc_digest] = raw
        if not use_referrers:
            return doc_digest, None
        artifact = build_provenance_referrer_manifest(
            provenance_blob_digest=doc_digest,
            provenance_blob_size=len(raw),
            subject_manifest_digest=manifest_digest,
            subject_manifest_size=manifest_size,
            subject_media_type=subject_media_type,
            annotations=artifact_annotations,
        )
        if not include_artifact_type:
            artifact.pop("artifactType", None)
        if not include_subject:
            artifact.pop("subject", None)
        artifact_body = canonical_json_bytes(artifact)
        artifact_digest = self.add_manifest_by_digest(repo, artifact_body, OCI_IMAGE_MANIFEST)
        descriptor: dict[str, Any] = {
            "mediaType": OCI_IMAGE_MANIFEST,
            "digest": artifact_digest,
            "size": len(artifact_body),
        }
        if descriptor_uses_annotation:
            descriptor["annotations"] = {"dev.guardian.provenance.type": PROVENANCE_ARTIFACT_TYPE}
        else:
            descriptor["artifactType"] = PROVENANCE_ARTIFACT_TYPE
        if artifact_annotations:
            descriptor["annotations"] = dict(artifact_annotations)
        self.referrers.setdefault((repo, manifest_digest), []).append(descriptor)
        return doc_digest, artifact_digest

    def build_image(
        self,
        repo: str,
        tag: str,
        private_key: Ed25519PrivateKey,
        *,
        key_id: str = "builder-1",
        layer_payloads: list[bytes] | None = None,
        publish: bool = True,
        use_referrers: bool = True,
        provenance_mutator: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
        reference_for_provenance: str | None = None,
        config_bytes: bytes | None = None,
        media_type: str = OCI_IMAGE_MANIFEST,
        publish_provenance: bool = True,
        sbom_digest: str | None = None,
        base_image_digest: str | None = None,
        layer_descriptor_mutator: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
        media_type_body_override: str | None = None,
    ) -> ImageInfo:
        if layer_payloads is None:
            layer_payloads = [f"layer-a:{repo}:{tag}".encode(), f"layer-b:{repo}:{tag}".encode()]
        layer_descriptors: list[dict[str, Any]] = []
        layers: list[tuple[str, bytes]] = []
        for payload in layer_payloads:
            digest = self.add_blob(payload)
            layers.append((digest, payload))
            layer_descriptors.append(
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": digest,
                    "size": len(payload),
                }
            )
        if layer_descriptor_mutator is not None:
            layer_descriptors = layer_descriptor_mutator(layer_descriptors)
        if config_bytes is None:
            config_bytes = json.dumps(
                {"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}},
                separators=(",", ":"),
                sort_keys=True,
            ).encode()
        config_digest = self.add_blob(config_bytes)
        manifest_doc = {
            "schemaVersion": 2,
            "mediaType": media_type_body_override or media_type,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": len(config_bytes),
            },
            "layers": layer_descriptors,
        }
        manifest_body = json.dumps(manifest_doc, separators=(",", ":"), sort_keys=True).encode()
        manifest_digest = digest_bytes(manifest_body)
        if publish:
            self.add_manifest(repo, tag, manifest_body, media_type)

        doc = None
        raw_doc = None
        doc_digest = None
        artifact_digest = None
        if publish_provenance:
            doc = create_signed_provenance(
                private_key,
                key_id=key_id,
                repository=repo,
                reference=reference_for_provenance if reference_for_provenance is not None else tag,
                manifest_digest=manifest_digest,
                config_digest=config_digest,
                layers=[{"digest": d["digest"], "size": d["size"]} for d in layer_descriptors],
                sbom_digest=sbom_digest or digest_bytes(b"sbom:" + manifest_digest.encode()),
                base_image_digest=base_image_digest or digest_bytes(b"base:" + repo.encode()),
                builder="fake-builder",
                source_identity="test://fixture",
                recipe_digest=digest_bytes(b"recipe:" + repo.encode()),
                created_at="2026-01-01T00:00:00Z",
            )
            if provenance_mutator is not None:
                mutated = provenance_mutator(doc)
                if mutated is not None:
                    doc = mutated
            if publish:
                doc_digest, artifact_digest = self.publish_provenance(
                    repo, manifest_digest, len(manifest_body), doc, use_referrers=use_referrers
                )
                raw_doc = canonical_json_bytes(doc)
        return ImageInfo(
            repo=repo,
            tag=tag,
            manifest_digest=manifest_digest,
            manifest_body=manifest_body,
            media_type=media_type,
            config_digest=config_digest,
            config_bytes=config_bytes,
            layers=layers,
            provenance_doc=doc,
            provenance_bytes=raw_doc,
            provenance_digest=doc_digest,
            artifact_digest=artifact_digest,
        )


def _split_v2_path(path: str) -> tuple[str, str, str] | None:
    if not path.startswith("/v2/"):
        return None
    parts = path[len("/v2/"):].split("/")
    if len(parts) < 3:
        return None
    marker = parts[-2]
    if marker not in {"manifests", "blobs", "referrers"}:
        return None
    return "/".join(parts[:-2]), marker, parts[-1]


class _FakeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    @property
    def fake(self) -> FakeRegistry:
        return self.server.fake  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, status: int, body: bytes, content_type: str = "application/json", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(payload).encode(), headers=headers)

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def _handle(self) -> None:
        fake = self.fake
        path = self.path
        with fake.lock:
            fake.requests.append(
                {
                    "method": self.command,
                    "path": path,
                    "authorization": self.headers.get("Authorization"),
                }
            )
            fake.counts[path] += 1
        if path in fake.delays:
            time.sleep(fake.delays[path])
        if path in fake.fail_status:
            self._json(fake.fail_status[path], {"error": "injected failure"})
            return
        for needle, status in fake.fail_contains:
            if needle in path:
                self._json(status, {"error": "injected failure"})
                return
        if path in fake.redirects:
            self._send(302, b"", headers={"Location": fake.redirects[path]})
            return
        if fake.require_auth is not None and self.headers.get("Authorization") != fake.require_auth:
            self._json(401, {"error": "unauthorized"}, headers={"WWW-Authenticate": 'Bearer realm="fake"'})
            return
        split = _split_v2_path(path)
        if split is None:
            self._json(404, {"error": "not found"})
            return
        repo, marker, ref = split
        if marker == "manifests":
            override = fake.override_manifests.get((repo, ref))
            if override is not None:
                body, media_type = override
            else:
                entry = fake.manifests.get((repo, ref))
                if entry is None:
                    self._json(404, {"errors": [{"code": "MANIFEST_UNKNOWN"}]})
                    return
                body, media_type = entry["body"], entry["media_type"]
            media_type = fake.content_type_overrides.get((repo, ref), media_type)
            digest = digest_bytes(body)
            headers = {}
            if media_type:
                headers["Docker-Content-Digest"] = digest
            self._send(200, body, content_type=media_type or "", headers=headers)
            return
        if marker == "blobs":
            body = fake.override_blobs.get(ref)
            if body is None:
                body = fake.blobs.get(ref)
            if body is None:
                self._json(404, {"errors": [{"code": "BLOB_UNKNOWN"}]})
                return
            self._send(200, body, content_type="application/octet-stream")
            return
        # referrers
        if not fake.referrers_supported:
            self._json(404, {"errors": [{"code": "UNSUPPORTED"}]})
            return
        if fake.referrers_force_status is not None:
            self._json(fake.referrers_force_status, {"error": "referrers failure"})
            return
        raw = fake.referrers_raw.get((repo, ref))
        if raw is not None:
            self._send(200, raw, content_type=OCI_INDEX)
            return
        index = {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": list(fake.referrers.get((repo, ref), [])),
        }
        self._send(200, canonical_json_bytes(index), content_type=OCI_INDEX)


class _FakeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False

    def __init__(self, fake: FakeRegistry):
        self.fake = fake
        super().__init__(("127.0.0.1", 0), _FakeHandler)


class FakeRegistryServer:
    def __init__(self, fake: FakeRegistry | None = None):
        self.fake = fake or FakeRegistry()
        self.httpd = _FakeServer(self.fake)
        self.thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "FakeRegistryServer":
        self.thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self.thread.start()
        return self

    def stop(self) -> None:
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass
        if self.thread is not None:
            self.thread.join(timeout=3)
            self.thread = None


def http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 8.0,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlsplit(base_url)
    conn = HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        response_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, response_headers, data
    finally:
        conn.close()


def auth(token: str, workspace: str = "ws-a") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def admin_auth(token: str = ADMIN_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@contextmanager
def serving(mirror):
    from guardian_registry_mirror.server import MirrorService

    service = MirrorService(mirror).start()
    try:
        yield service
    finally:
        service.stop()
