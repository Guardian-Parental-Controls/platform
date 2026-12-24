"""Pull-through OCI registry mirror with digest and provenance verification."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from .config import MirrorConfig, hash_client_token
from .errors import (
    AuthError,
    MirrorError,
    ProvenanceError,
    UpstreamError,
    ValidationError,
)
from .provenance import (
    PROVENANCE_ANNOTATION,
    PROVENANCE_ARTIFACT_TYPE,
    TrustedKey,
    verify_provenance,
)
from .storage import Storage
from .upstream import UpstreamClient
from .util import (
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
)

OCI_IMAGE_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
OCI_ARTIFACT_MANIFEST = "application/vnd.oci.artifact.manifest.v1+json"

IMAGE_MANIFEST_TYPES = frozenset({OCI_IMAGE_MANIFEST, DOCKER_MANIFEST})
INDEX_TYPES = frozenset({OCI_INDEX, DOCKER_LIST})
MANIFEST_MEDIA_TYPES = frozenset(
    {OCI_IMAGE_MANIFEST, DOCKER_MANIFEST, OCI_INDEX, DOCKER_LIST, OCI_ARTIFACT_MANIFEST}
)

PROVENANCE_MAX_BYTES = 64 * 1024
PROVENANCE_MAX_MANIFEST_BYTES = 64 * 1024
MAX_REFERRERS = 1024
MAX_MANIFEST_LAYERS = 4096
MAX_ANNOTATIONS = 512
MAX_ANNOTATION_KEY = 256
MAX_ANNOTATION_VALUE = 4096
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class ParsedManifest:
    media_type: str
    schema_version: int
    document: dict[str, Any]
    annotations: dict[str, str]
    config_digest: str
    layers: list[dict[str, Any]]
    references: list[dict[str, Any]]
    is_index: bool


@dataclass
class ManifestResult:
    digest: str
    media_type: str
    size: int
    body: bytes


@dataclass
class BlobResult:
    digest: str
    size: int
    file: BinaryIO


def _parse_content_type(value: str | None) -> str:
    if not value:
        return ""
    return value.split(";", 1)[0].strip().lower()


def _validate_descriptor(descriptor: Any, what: str, *, max_size: int) -> dict[str, Any]:
    if not isinstance(descriptor, dict):
        raise ValidationError("MANIFEST_INVALID", f"{what} descriptor must be an object")
    digest = descriptor.get("digest")
    if not isinstance(digest, str) or len(digest) != 71:
        raise ValidationError("MANIFEST_INVALID", f"{what} descriptor digest is invalid")
    try:
        validate_digest(digest, f"{what} digest")
    except ValidationError as exc:
        raise ValidationError("MANIFEST_INVALID", exc.message) from exc
    size = descriptor.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or not (0 <= size <= max_size):
        raise ValidationError("MANIFEST_INVALID", f"{what} descriptor size is invalid or too large")
    media_type = descriptor.get("mediaType")
    if (
        not isinstance(media_type, str)
        or not media_type
        or len(media_type) > 256
        or any(ord(ch) < 33 or ord(ch) == 127 for ch in media_type)
    ):
        raise ValidationError("MANIFEST_INVALID", f"{what} descriptor mediaType is invalid")
    return {"digest": digest, "size": size, "mediaType": media_type}


def parse_manifest_body(
    body: bytes,
    header_media_type: str,
    *,
    max_bytes: int,
    max_depth: int,
    max_nodes: int,
    max_blob_bytes: int,
) -> ParsedManifest:
    """Parse and structurally validate an allowlisted OCI/Docker manifest."""

    media_type = header_media_type.lower()
    if media_type not in MANIFEST_MEDIA_TYPES:
        raise ValidationError("MANIFEST_MEDIA_TYPE_INVALID", "manifest media type is not allowlisted")
    document = strict_json_loads(
        body, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes, what="manifest"
    )
    if not isinstance(document, dict):
        raise ValidationError("MANIFEST_INVALID", "manifest must be a JSON object")
    schema_version = document.get("schemaVersion")
    if isinstance(schema_version, bool) or schema_version != 2:
        raise ValidationError("MANIFEST_INVALID", "manifest schemaVersion must be 2")
    body_media_type = document.get("mediaType")
    if not isinstance(body_media_type, str) or body_media_type.lower() != media_type:
        raise ValidationError("MANIFEST_INVALID", "manifest mediaType must match Content-Type")
    if body_media_type.lower() not in MANIFEST_MEDIA_TYPES:
        raise ValidationError("MANIFEST_MEDIA_TYPE_INVALID", "manifest mediaType is not allowlisted")

    annotations: dict[str, str] = {}
    raw_annotations = document.get("annotations")
    if raw_annotations is not None:
        if not isinstance(raw_annotations, dict) or len(raw_annotations) > MAX_ANNOTATIONS:
            raise ValidationError("MANIFEST_INVALID", "manifest annotations are invalid")
        for key, value in raw_annotations.items():
            if (
                not isinstance(key, str)
                or not key
                or len(key) > MAX_ANNOTATION_KEY
                or not isinstance(value, str)
                or len(value) > MAX_ANNOTATION_VALUE
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in key + value)
            ):
                raise ValidationError("MANIFEST_INVALID", "manifest annotation is invalid")
            annotations[key] = value

    if "subject" in document:
        _validate_descriptor(document["subject"], "subject", max_size=2**63 - 1)

    is_index = media_type in INDEX_TYPES
    config_digest = ""
    layers: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []

    if media_type in IMAGE_MANIFEST_TYPES:
        config = _validate_descriptor(document.get("config"), "config", max_size=max_blob_bytes)
        raw_layers = document.get("layers")
        if not isinstance(raw_layers, list) or len(raw_layers) > MAX_MANIFEST_LAYERS:
            raise ValidationError("MANIFEST_INVALID", "manifest layers must be a bounded list")
        layer_entries = []
        for index, raw_layer in enumerate(raw_layers):
            layer = _validate_descriptor(raw_layer, f"layers[{index}]", max_size=max_blob_bytes)
            layers.append({"digest": layer["digest"], "size": layer["size"]})
            layer_entries.append(layer)
        config_digest = config["digest"]
        references = [
            {"digest": config["digest"], "size": config["size"], "mediaType": config["mediaType"]}
        ] + layer_entries
    elif media_type in INDEX_TYPES:
        is_index = True
        raw_manifests = document.get("manifests")
        if not isinstance(raw_manifests, list) or not (1 <= len(raw_manifests) <= MAX_REFERRERS):
            raise ValidationError("MANIFEST_INVALID", "manifest index entries are invalid")
        for index, raw_entry in enumerate(raw_manifests):
            entry = _validate_descriptor(raw_entry, f"manifests[{index}]", max_size=2**63 - 1)
            if entry["mediaType"] not in MANIFEST_MEDIA_TYPES:
                raise ValidationError("MANIFEST_INVALID", "manifest index entry media type is not allowlisted")
    else:
        # OCI artifact manifest: content lives in blobs; config is optional.
        raw_config = document.get("config")
        if raw_config is not None:
            config = _validate_descriptor(raw_config, "config", max_size=max_blob_bytes)
            config_digest = config["digest"]
        raw_blobs = document.get("blobs")
        if not isinstance(raw_blobs, list) or len(raw_blobs) > MAX_MANIFEST_LAYERS:
            raise ValidationError("MANIFEST_INVALID", "artifact manifest blobs must be a bounded list")
        for index, raw_blob in enumerate(raw_blobs):
            blob = _validate_descriptor(raw_blob, f"blobs[{index}]", max_size=max_blob_bytes)
            layers.append({"digest": blob["digest"], "size": blob["size"]})
            references.append(blob)

    return ParsedManifest(
        media_type=media_type,
        schema_version=schema_version,
        document=document,
        annotations=annotations,
        config_digest=config_digest,
        layers=layers,
        references=references,
        is_index=is_index,
    )


class RegistryMirror:
    def __init__(
        self,
        config: MirrorConfig,
        *,
        trusted_keys: dict[str, TrustedKey] | None = None,
    ):
        self.config = config
        self.storage = Storage(config.data_dir)
        self.upstream = UpstreamClient(config)
        self.trusted_keys: dict[str, TrustedKey] = (
            dict(trusted_keys) if trusted_keys is not None else config.load_all_trusted_keys()
        )
        self.storage.sync_clients(config.workspace_tokens)
        self._locks_guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}
        self._policy_guard = threading.RLock()
        self._provenance_required = config.provenance_required
        self._allowed_repositories = list(config.allowed_repositories)
        saved_required = self.storage.get_setting("provenance_required")
        if saved_required in {"0", "1"}:
            self._provenance_required = saved_required == "1"
        saved_repos = self.storage.get_setting("allowed_repositories")
        if saved_repos is not None:
            try:
                parsed = json.loads(saved_repos)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                validated = []
                for pattern in parsed:
                    try:
                        validated.append(validate_repo_pattern(pattern))
                    except ValidationError:
                        validated = None
                        break
                if validated is not None:
                    self._allowed_repositories = validated
        if self._provenance_required and not self.trusted_keys:
            raise MirrorError(
                "CONFIG_INVALID", "provenance is required but no trusted keys are configured", status=500
            )

    # ------------------------------------------------------------------ auth
    def authenticate(self, authorization: str | None) -> str:
        if not self.config.require_client_auth:
            return "anonymous"
        if not isinstance(authorization, str) or not authorization:
            raise AuthError("missing client credentials")
        scheme, _, rest = authorization.partition(" ")
        scheme_lower = scheme.lower()
        token = ""
        if scheme_lower == "bearer":
            token = rest.strip()
        elif scheme_lower == "basic":
            try:
                decoded = base64.b64decode(rest.strip().encode("ascii"), validate=True).decode("utf-8")
            except Exception as exc:
                raise AuthError("invalid basic credentials") from exc
            username, sep, password = decoded.partition(":")
            if not sep:
                raise AuthError("invalid basic credentials")
            token = password or username
        else:
            raise AuthError("unsupported authorization scheme")
        if not token or len(token) > 1024:
            raise AuthError("invalid client credentials")
        workspace = self.storage.lookup_client(hash_client_token(token))
        if workspace is None:
            raise AuthError("client token is not recognized")
        return workspace

    # ---------------------------------------------------------------- policy
    def policy(self) -> dict[str, Any]:
        with self._policy_guard:
            return {
                "provenance_required": self._provenance_required,
                "allowed_repositories": list(self._allowed_repositories),
            }

    def update_policy(
        self,
        *,
        provenance_required: bool | None = None,
        allowed_repositories: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        with self._policy_guard:
            old = self.policy()
            new_required = self._provenance_required if provenance_required is None else provenance_required
            if not isinstance(new_required, bool):
                raise ValidationError("POLICY_INVALID", "provenance_required must be true or false", status=400)
            if provenance_required is True and not self.trusted_keys:
                raise ValidationError(
                    "POLICY_INVALID", "trusted keys are not configured; cannot require provenance", status=400
                )
            if allowed_repositories is None:
                new_repos = list(self._allowed_repositories)
            else:
                if not isinstance(allowed_repositories, (list, tuple)) or len(allowed_repositories) > 256:
                    raise ValidationError("POLICY_INVALID", "allowed_repositories must be a bounded list", status=400)
                new_repos = []
                for pattern in allowed_repositories:
                    new_repos.append(validate_repo_pattern(pattern))
            self._provenance_required = new_required
            self._allowed_repositories = new_repos
            self.storage.set_setting("provenance_required", "1" if new_required else "0")
            self.storage.set_setting(
                "allowed_repositories", json.dumps(new_repos, separators=(",", ":"))
            )
            new = self.policy()
            self.storage.record_event(
                "policy_update",
                "updated",
                workspace="admin",
                data={"old": old, "new": new},
            )
            return new

    def _is_provenance_required(self) -> bool:
        with self._policy_guard:
            return self._provenance_required

    def _repo_allowed(self, repository: str) -> bool:
        with self._policy_guard:
            patterns = tuple(self._allowed_repositories)
        return any(repo_matches(pattern, repository) for pattern in patterns)

    def _require_repo_allowed(self, repository: str) -> None:
        if not self._repo_allowed(repository):
            raise MirrorError("repo_denied", "repository is not allowed by mirror policy", status=403)

    # -------------------------------------------------------------- cache io
    def _cache_path(self, kind: str, digest: str) -> Path:
        validate_digest(digest, f"{kind} digest")
        hex_digest = digest.split(":", 1)[1]
        return self.config.data_dir / kind / "sha256" / hex_digest[:2] / hex_digest

    def _quarantine(self, path: Path, kind: str) -> None:
        quarantine = ensure_private_dir(self.config.data_dir / "quarantine")
        if os.path.islink(path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            return
        target = quarantine / f"{kind}-{uuid.uuid4().hex}.quarantined"
        try:
            os.replace(path, target)
            os.chmod(target, 0o600)
        except OSError:
            pass

    def _open_verified_file(
        self, kind: str, digest: str, *, max_bytes: int | None = None
    ) -> tuple[BinaryIO, int] | None:
        path = self._cache_path(kind, digest)
        if not os.path.lexists(path):
            return None
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            try:
                os.unlink(path)
            except OSError:
                pass
            raise ValidationError("cache_unsafe", f"cached {kind} path is a symlink")
        if not stat.S_ISREG(st.st_mode):
            raise ValidationError("cache_unsafe", f"cached {kind} path is not a regular file")
        if max_bytes is not None and st.st_size > max_bytes:
            raise UpstreamError("blob_too_large" if kind == "blobs" else "manifest_too_large", "cached file exceeds size limit")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise ValidationError("cache_unsafe", f"cached {kind} could not be opened safely") from exc
        handle = os.fdopen(fd, "rb")
        try:
            hasher = hashlib.sha256()
            total = 0
            while True:
                chunk = handle.read(_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise UpstreamError(
                        "blob_too_large" if kind == "blobs" else "manifest_too_large",
                        "cached file exceeds size limit",
                    )
                hasher.update(chunk)
            actual = "sha256:" + hasher.hexdigest()
            if actual != digest:
                handle.close()
                self._quarantine(path, kind)
                if kind == "blobs":
                    self.storage.delete_blob(digest)
                raise UpstreamError(
                    "digest_mismatch",
                    f"cached {kind} failed digest verification",
                    status=502,
                    detail={"kind": kind, "cached": True},
                )
            handle.seek(0)
            return handle, total
        except Exception:
            try:
                handle.close()
            except Exception:
                pass
            raise

    def _ensure_cache_parent(self, kind: str, digest: str) -> Path:
        hex_digest = digest.split(":", 1)[1]
        root = ensure_private_dir(self.config.data_dir / kind / "sha256")
        ensure_private_dir(root / hex_digest[:2])
        return root / hex_digest[:2] / hex_digest

    def _install_cache_bytes(self, kind: str, digest: str, data: bytes, *, max_bytes: int | None = None) -> None:
        if max_bytes is not None and len(data) > max_bytes:
            raise ValidationError("file_too_large", "cache write exceeds size limit")
        target = self._cache_path(kind, digest)
        atomic_write_private(target, data, root=self.config.data_dir)

    @contextmanager
    def _key_lock(self, key: str) -> Iterator[None]:
        with self._locks_guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._locks[key] = lock
        with lock:
            yield

    # ---------------------------------------------------------------- audit
    def audit_blocked(
        self,
        *,
        workspace: str | None,
        repository: str | None,
        reference: str | None,
        digest: str | None,
        reason: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        self.storage.record_event(
            "blocked",
            "blocked",
            workspace=workspace,
            repository=repository,
            reference=reference,
            digest=digest,
            reason=reason,
            data=data,
        )

    # -------------------------------------------------------------- blobs
    def _open_or_fetch_blob(
        self,
        repository: str,
        digest: str,
        *,
        workspace: str,
        max_bytes: int,
        expected_size: int | None = None,
        audit_hit: bool = True,
        audit_fetch: bool = True,
    ) -> tuple[BinaryIO, int, bool]:
        opened = self._open_verified_file("blobs", digest, max_bytes=max_bytes)
        if opened is not None:
            handle, size = opened
            if expected_size is not None and size != expected_size:
                handle.close()
                raise UpstreamError(
                    "descriptor_size_mismatch",
                    "blob size does not match the manifest descriptor",
                    status=502,
                )
            if audit_hit:
                self.storage.record_event(
                    "cache_hit",
                    "hit",
                    workspace=workspace,
                    repository=repository,
                    digest=digest,
                    data={"resource": "blob", "size": size},
                )
            return handle, size, True

        with self._key_lock(f"blob:{digest}"):
            opened = self._open_verified_file("blobs", digest, max_bytes=max_bytes)
            if opened is not None:
                handle, size = opened
                if expected_size is not None and size != expected_size:
                    handle.close()
                    raise UpstreamError(
                        "descriptor_size_mismatch",
                        "blob size does not match the manifest descriptor",
                        status=502,
                    )
                if audit_hit:
                    self.storage.record_event(
                        "cache_hit",
                        "hit",
                        workspace=workspace,
                        repository=repository,
                        digest=digest,
                        data={"resource": "blob", "size": size},
                    )
                return handle, size, True

            quarantine = ensure_private_dir(self.config.data_dir / "quarantine")
            temp = quarantine / f"blob-{uuid.uuid4().hex}.part"
            target = self._cache_path("blobs", digest)
            try:
                size = self.upstream.fetch_blob_to_file(
                    repository, digest, temp, max_bytes=max_bytes
                )
                if expected_size is not None and size != expected_size:
                    raise UpstreamError(
                        "descriptor_size_mismatch",
                        "blob size does not match the manifest descriptor",
                        status=502,
                    )
                self._ensure_cache_parent("blobs", digest)
                if os.path.islink(target):
                    raise ValidationError("cache_unsafe", "refusing to replace a symlink in the cache")
                os.replace(temp, target)
                os.chmod(target, 0o600)
                self.storage.put_blob(digest, size)
            finally:
                if os.path.lexists(temp):
                    try:
                        os.unlink(temp)
                    except OSError:
                        pass
            fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            handle = os.fdopen(fd, "rb")
            if audit_fetch:
                self.storage.record_event(
                    "fetch",
                    "fetched",
                    workspace=workspace,
                    repository=repository,
                    digest=digest,
                    data={"resource": "blob", "size": size},
                )
            return handle, size, False

    def get_blob(self, repository: str, digest: str, workspace: str) -> BlobResult:
        validate_repository(repository)
        validate_digest(digest, "blob digest")
        self._require_repo_allowed(repository)
        handle, size, _ = self._open_or_fetch_blob(
            repository,
            digest,
            workspace=workspace,
            max_bytes=self.config.max_blob_bytes,
            audit_hit=True,
            audit_fetch=True,
        )
        return BlobResult(digest=digest, size=size, file=handle)

    def _ensure_blob(self, repository: str, digest: str, size: int, workspace: str) -> None:
        handle, _, _ = self._open_or_fetch_blob(
            repository,
            digest,
            workspace=workspace,
            max_bytes=self.config.max_blob_bytes,
            expected_size=size,
            audit_hit=False,
            audit_fetch=True,
        )
        handle.close()

    # ----------------------------------------------------------- provenance
    def _read_provenance_cache(self, digest: str) -> bytes | None:
        try:
            opened = self._open_verified_file("provenance", digest, max_bytes=PROVENANCE_MAX_BYTES)
        except UpstreamError as exc:
            if exc.code == "digest_mismatch":
                raise ProvenanceError(
                    "provenance_invalid", "cached provenance failed digest verification"
                ) from exc
            raise ProvenanceError("provenance_invalid", "cached provenance could not be read") from exc
        if opened is None:
            return None
        handle, _ = opened
        try:
            return handle.read()
        finally:
            handle.close()

    def _parse_provenance_document(self, raw: bytes) -> dict[str, Any]:
        try:
            document = strict_json_loads(
                raw, max_bytes=PROVENANCE_MAX_BYTES, max_depth=16, what="provenance document"
            )
        except ValidationError as exc:
            raise ProvenanceError("provenance_invalid", f"provenance document is invalid JSON: {exc.message}") from exc
        if not isinstance(document, dict):
            raise ProvenanceError("provenance_invalid", "provenance document must be a JSON object")
        return document

    def _verify_cached_provenance(
        self,
        repository: str,
        manifest_digest: str,
        expected_config_digest: str,
        expected_layers: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        link = self.storage.get_provenance_link(manifest_digest, repository)
        if link is None:
            return None
        doc_digest = link.get("provenance_digest")
        if not isinstance(doc_digest, str):
            raise ProvenanceError("provenance_invalid", "cached provenance link is invalid")
        try:
            validate_digest(doc_digest, "provenance digest")
        except ValidationError as exc:
            raise ProvenanceError("provenance_invalid", "cached provenance link digest is invalid") from exc
        raw = self._read_provenance_cache(doc_digest)
        if raw is None:
            raise ProvenanceError("provenance_invalid", "cached provenance blob is missing")
        document = self._parse_provenance_document(raw)
        payload = verify_provenance(
            document,
            self.trusted_keys,
            expected_manifest_digest=manifest_digest,
            expected_config_digest=expected_config_digest,
            expected_layers=expected_layers,
            expected_repository=repository,
        )
        return {
            "provenance_digest": doc_digest,
            "key_id": payload["key_id"],
            "payload": payload,
        }

    def _obtain_provenance_bytes(self, repository: str, doc_digest: str, workspace: str) -> bytes:
        cached = self._read_provenance_cache(doc_digest)
        if cached is not None:
            return cached
        with self._key_lock(f"provenance:{doc_digest}"):
            cached = self._read_provenance_cache(doc_digest)
            if cached is not None:
                return cached
            quarantine = ensure_private_dir(self.config.data_dir / "quarantine")
            temp = quarantine / f"provenance-{uuid.uuid4().hex}.part"
            try:
                try:
                    self.upstream.fetch_blob_to_file(
                        repository, doc_digest, temp, max_bytes=PROVENANCE_MAX_BYTES
                    )
                except UpstreamError as exc:
                    if exc.code == "blob_not_found":
                        raise ProvenanceError(
                            "provenance_missing", "provenance blob was not found upstream"
                        ) from exc
                    if exc.code in {"blob_too_large", "digest_mismatch"}:
                        raise ProvenanceError(
                            "provenance_invalid", "upstream provenance blob failed verification"
                        ) from exc
                    raise
                with open(temp, "rb") as handle:
                    return handle.read(PROVENANCE_MAX_BYTES + 1)
            finally:
                if os.path.lexists(temp):
                    try:
                        os.unlink(temp)
                    except OSError:
                        pass

    def _install_provenance(
        self,
        *,
        repository: str,
        manifest_digest: str,
        raw_bytes: bytes,
        doc_digest: str,
        key_id: str,
        workspace: str,
        audit_verified: bool,
    ) -> None:
        self._install_cache_bytes("provenance", doc_digest, raw_bytes, max_bytes=PROVENANCE_MAX_BYTES)
        self.storage.put_provenance_link(manifest_digest, repository, doc_digest, key_id)
        if audit_verified:
            self.storage.record_event(
                "provenance_verified",
                "verified",
                workspace=workspace,
                repository=repository,
                digest=manifest_digest,
                data={"provenance_digest": doc_digest, "key_id": key_id},
            )

    def _provenance_descriptor_matches(self, descriptor: Any) -> bool:
        if not isinstance(descriptor, dict):
            return False
        if descriptor.get("artifactType") == PROVENANCE_ARTIFACT_TYPE:
            return True
        annotations = descriptor.get("annotations")
        if isinstance(annotations, dict):
            for key, value in annotations.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    continue
                if key in {"dev.guardian.provenance.type", "artifactType"} and value == PROVENANCE_ARTIFACT_TYPE:
                    return True
                if value == PROVENANCE_ARTIFACT_TYPE:
                    return True
        return False

    def _verify_document_for_manifest(
        self,
        raw: bytes,
        *,
        repository: str,
        manifest_digest: str,
        expected_config_digest: str,
        expected_layers: list[dict[str, Any]],
    ) -> dict[str, Any]:
        document = self._parse_provenance_document(raw)
        return verify_provenance(
            document,
            self.trusted_keys,
            expected_manifest_digest=manifest_digest,
            expected_config_digest=expected_config_digest,
            expected_layers=expected_layers,
            expected_repository=repository,
        )

    def _fetch_referrers_document(
        self, repository: str, manifest_digest: str
    ) -> list[dict[str, Any]]:
        raw = self.upstream.fetch_referrers(repository, manifest_digest)
        if raw is None:
            return []
        try:
            document = strict_json_loads(
                raw,
                max_bytes=self.config.max_manifest_bytes,
                max_depth=self.config.max_json_depth,
                max_nodes=self.config.max_json_nodes,
                what="referrers index",
            )
        except ValidationError as exc:
            raise ProvenanceError("provenance_invalid", "upstream referrers response is invalid") from exc
        if not isinstance(document, dict):
            raise ProvenanceError("provenance_invalid", "upstream referrers response must be an object")
        if document.get("schemaVersion") != 2 or isinstance(document.get("schemaVersion"), bool):
            raise ProvenanceError("provenance_invalid", "upstream referrers index schemaVersion is invalid")
        body_media = document.get("mediaType")
        if body_media is not None and body_media not in INDEX_TYPES:
            raise ProvenanceError("provenance_invalid", "upstream referrers index mediaType is invalid")
        manifests = document.get("manifests")
        if not isinstance(manifests, list) or len(manifests) > MAX_REFERRERS:
            raise ProvenanceError("provenance_invalid", "upstream referrers manifests list is invalid")
        return [entry for entry in manifests if self._provenance_descriptor_matches(entry)]

    def _resolve_provenance(
        self,
        *,
        repository: str,
        manifest_digest: str,
        parsed: ParsedManifest,
        workspace: str,
        from_cache: bool,
    ) -> dict[str, Any] | None:
        cached = self._verify_cached_provenance(
            repository, manifest_digest, parsed.config_digest, parsed.layers
        )
        if cached is not None:
            return cached
        if not self._is_provenance_required():
            return None
        if from_cache:
            raise ProvenanceError(
                "provenance_missing", "cached manifest has no verified provenance"
            )

        # 1. OCI referrers API.
        candidates = self._fetch_referrers_document(repository, manifest_digest)
        last_error: Exception | None = None
        for descriptor in candidates[:8]:
            try:
                if not isinstance(descriptor, dict):
                    raise ProvenanceError("provenance_invalid", "provenance referrer descriptor is invalid")
                desc_digest = descriptor.get("digest")
                try:
                    validate_digest(desc_digest, "provenance referrer digest")
                except ValidationError as exc:
                    raise ProvenanceError("provenance_invalid", exc.message) from exc
                desc_size = descriptor.get("size")
                if desc_size is not None:
                    if isinstance(desc_size, bool) or not isinstance(desc_size, int) or desc_size > PROVENANCE_MAX_MANIFEST_BYTES:
                        raise ProvenanceError("provenance_invalid", "provenance referrer size is invalid")
                try:
                    artifact_response = self.upstream.fetch_manifest(repository, desc_digest)
                except UpstreamError as exc:
                    if exc.code in {
                        "upstream_unavailable",
                        "redirect_blocked",
                        "upstream_auth_failed",
                        "upstream_blocked",
                    }:
                        raise
                    raise ProvenanceError(
                        "provenance_invalid", "provenance referrer manifest could not be fetched"
                    ) from exc
                artifact_body = artifact_response.body
                if len(artifact_body) > PROVENANCE_MAX_MANIFEST_BYTES:
                    raise ProvenanceError("provenance_invalid", "provenance referrer manifest is too large")
                if desc_size is not None and len(artifact_body) != desc_size:
                    raise ProvenanceError("provenance_invalid", "provenance referrer manifest size does not match")
                if digest_bytes(artifact_body) != desc_digest:
                    raise ProvenanceError("provenance_invalid", "provenance referrer manifest digest does not match")
                artifact_type_header = _parse_content_type(artifact_response.headers.get("content-type"))
                if artifact_type_header not in IMAGE_MANIFEST_TYPES | {OCI_ARTIFACT_MANIFEST}:
                    raise ProvenanceError("provenance_invalid", "provenance referrer manifest media type is invalid")
                try:
                    artifact = strict_json_loads(
                        artifact_body,
                        max_bytes=PROVENANCE_MAX_MANIFEST_BYTES,
                        max_depth=16,
                        max_nodes=self.config.max_json_nodes,
                        what="provenance referrer manifest",
                    )
                except ValidationError as exc:
                    raise ProvenanceError("provenance_invalid", "provenance referrer manifest is invalid JSON") from exc
                if not isinstance(artifact, dict) or artifact.get("schemaVersion") != 2:
                    raise ProvenanceError("provenance_invalid", "provenance referrer manifest is invalid")
                marker = artifact.get("artifactType")
                artifact_annotations = artifact.get("annotations")
                marker_ok = marker == PROVENANCE_ARTIFACT_TYPE
                if not marker_ok and isinstance(artifact_annotations, dict):
                    marker_ok = any(
                        isinstance(k, str)
                        and isinstance(v, str)
                        and (
                            (k in {"dev.guardian.provenance.type", "artifactType"} and v == PROVENANCE_ARTIFACT_TYPE)
                            or v == PROVENANCE_ARTIFACT_TYPE
                        )
                        for k, v in artifact_annotations.items()
                    )
                if not marker_ok:
                    raise ProvenanceError("provenance_invalid", "provenance referrer artifactType is invalid")
                subject = artifact.get("subject")
                if not isinstance(subject, dict) or subject.get("digest") != manifest_digest:
                    raise ProvenanceError("provenance_invalid", "provenance referrer subject does not match manifest")
                artifact_annotations = artifact.get("annotations")
                doc_digest = None
                doc_size: int | None = None
                if isinstance(artifact_annotations, dict):
                    annotated_digest = artifact_annotations.get(PROVENANCE_ANNOTATION)
                    if annotated_digest is not None:
                        try:
                            doc_digest = validate_digest(annotated_digest, "provenance annotation digest")
                        except ValidationError as exc:
                            raise ProvenanceError("provenance_invalid", exc.message) from exc
                layers = artifact.get("layers")
                if not isinstance(layers, list):
                    layers = artifact.get("blobs")
                if doc_digest is None:
                    if not isinstance(layers, list):
                        raise ProvenanceError("provenance_invalid", "provenance referrer has no layers")
                    layer = None
                    for entry in layers:
                        if isinstance(entry, dict) and entry.get("mediaType") == PROVENANCE_ARTIFACT_TYPE:
                            layer = entry
                            break
                    if layer is None:
                        raise ProvenanceError("provenance_invalid", "provenance referrer layer is missing")
                    try:
                        doc_digest = validate_digest(layer.get("digest"), "provenance blob digest")
                    except ValidationError as exc:
                        raise ProvenanceError("provenance_invalid", exc.message) from exc
                    doc_size = layer.get("size")
                if isinstance(layers, list):
                    for entry in layers:
                        if isinstance(entry, dict) and entry.get("digest") == doc_digest:
                            candidate_size = entry.get("size")
                            if isinstance(candidate_size, int) and not isinstance(candidate_size, bool):
                                doc_size = candidate_size
                            break
                if doc_size is not None and (
                    isinstance(doc_size, bool) or not isinstance(doc_size, int) or not (0 <= doc_size <= PROVENANCE_MAX_BYTES)
                ):
                    raise ProvenanceError("provenance_invalid", "provenance blob size is invalid")
                raw = self._obtain_provenance_bytes(repository, doc_digest, workspace)
                if doc_size is not None and len(raw) != doc_size:
                    raise ProvenanceError("provenance_invalid", "provenance blob size does not match descriptor")
                payload = self._verify_document_for_manifest(
                    raw,
                    repository=repository,
                    manifest_digest=manifest_digest,
                    expected_config_digest=parsed.config_digest,
                    expected_layers=parsed.layers,
                )
                self._install_provenance(
                    repository=repository,
                    manifest_digest=manifest_digest,
                    raw_bytes=raw,
                    doc_digest=doc_digest,
                    key_id=payload["key_id"],
                    workspace=workspace,
                    audit_verified=True,
                )
                return {"provenance_digest": doc_digest, "key_id": payload["key_id"], "payload": payload}
            except (ProvenanceError, ValidationError) as exc:
                if isinstance(exc, ValidationError):
                    exc = ProvenanceError("provenance_invalid", exc.message)
                last_error = exc
                continue
        if candidates and last_error is not None:
            raise last_error
        raise ProvenanceError("provenance_missing", "no verified provenance is available for this manifest")

    def attach_provenance(
        self, document: Any, *, repository: str | None = None
    ) -> dict[str, Any]:
        """Admin attachment of a locally supplied signed provenance document."""

        try:
            if not isinstance(document, dict):
                raise ProvenanceError("provenance_invalid", "provenance document must be an object")
            doc_repo = document.get("repository")
            if repository is not None:
                try:
                    validate_repository(repository)
                except ValidationError as exc:
                    raise ProvenanceError("provenance_invalid", exc.message) from exc
                if doc_repo != repository:
                    raise ProvenanceError("provenance_mismatch", "provenance repository does not match")
            else:
                if not isinstance(doc_repo, str):
                    raise ProvenanceError("provenance_invalid", "provenance repository is invalid")
                try:
                    validate_repository(doc_repo)
                except ValidationError as exc:
                    raise ProvenanceError("provenance_invalid", exc.message) from exc
                repository = doc_repo
            payload = verify_provenance(
                document,
                self.trusted_keys,
                expected_repository=repository,
            )
            raw = canonical_json_bytes(document)
            doc_digest = digest_bytes(raw)
            self._install_cache_bytes("provenance", doc_digest, raw, max_bytes=PROVENANCE_MAX_BYTES)
            manifest_digest = payload["manifest_digest"]
            self.storage.put_provenance_link(
                manifest_digest, repository, doc_digest, payload["key_id"]
            )
            result = {
                "repository": repository,
                "manifest_digest": manifest_digest,
                "provenance_digest": doc_digest,
                "key_id": payload["key_id"],
            }
            self.storage.record_event(
                "provenance_update",
                "attached",
                workspace="admin",
                repository=repository,
                digest=manifest_digest,
                data=result,
            )
            return result
        except ProvenanceError as exc:
            self.storage.record_event(
                "blocked",
                "blocked",
                workspace="admin",
                repository=repository,
                reason=exc.code,
                data={"resource": "provenance_attach"},
            )
            raise

    # ----------------------------------------------------------- manifests
    def _parse_cached_or_upstream(
        self, body: bytes, header_media_type: str
    ) -> ParsedManifest:
        return parse_manifest_body(
            body,
            header_media_type,
            max_bytes=self.config.max_manifest_bytes,
            max_depth=self.config.max_json_depth,
            max_nodes=self.config.max_json_nodes,
            max_blob_bytes=self.config.max_blob_bytes,
        )

    def _serve_cached_manifest(
        self,
        repository: str,
        digest: str,
        workspace: str,
        reference: str,
    ) -> ManifestResult | None:
        meta = self.storage.get_manifest(digest)
        if meta is None:
            return None
        media_type = meta.get("media_type")
        if not isinstance(media_type, str) or media_type not in MANIFEST_MEDIA_TYPES:
            return None
        opened = self._open_verified_file(
            "manifests", digest, max_bytes=self.config.max_manifest_bytes
        )
        if opened is None:
            return None
        handle, _ = opened
        try:
            body = handle.read()
        finally:
            handle.close()
        try:
            parsed = self._parse_cached_or_upstream(body, media_type)
        except ValidationError as exc:
            raise UpstreamError("manifest_invalid", exc.message, status=502) from exc
        self._resolve_provenance(
            repository=repository,
            manifest_digest=digest,
            parsed=parsed,
            workspace=workspace,
            from_cache=True,
        )
        for reference_descriptor in parsed.references:
            self._ensure_blob(
                repository,
                reference_descriptor["digest"],
                reference_descriptor["size"],
                workspace,
            )
        self.storage.record_event(
            "cache_hit",
            "hit",
            workspace=workspace,
            repository=repository,
            reference=reference,
            digest=digest,
            data={"resource": "manifest", "media_type": media_type, "size": len(body)},
        )
        return ManifestResult(digest=digest, media_type=media_type, size=len(body), body=body)

    def get_manifest(self, repository: str, reference: str, workspace: str) -> ManifestResult:
        validate_repository(repository)
        kind, value = validate_reference(reference)
        self._require_repo_allowed(repository)

        if kind == "digest":
            cached = self._serve_cached_manifest(repository, value, workspace, reference)
            if cached is not None:
                return cached
        else:
            stored = self.storage.get_tag(repository, value)
            if stored is not None:
                try:
                    validate_digest(stored, "cached tag digest")
                except ValidationError:
                    stored = None
                if stored is not None:
                    cached = self._serve_cached_manifest(repository, stored, workspace, reference)
                    if cached is not None:
                        return cached

        with self._key_lock(f"manifest:{repository}:{reference}"):
            if kind == "digest":
                cached = self._serve_cached_manifest(repository, value, workspace, reference)
                if cached is not None:
                    return cached
            else:
                stored = self.storage.get_tag(repository, value)
                if stored is not None:
                    try:
                        validate_digest(stored, "cached tag digest")
                    except ValidationError:
                        stored = None
                    if stored is not None:
                        cached = self._serve_cached_manifest(repository, stored, workspace, reference)
                        if cached is not None:
                            return cached

            upstream_manifest = self.upstream.fetch_manifest(repository, reference)
            header_media_type = _parse_content_type(upstream_manifest.headers.get("content-type"))
            if header_media_type not in MANIFEST_MEDIA_TYPES:
                raise UpstreamError(
                    "manifest_media_type_invalid",
                    "upstream manifest Content-Type is missing or not allowlisted",
                    status=502,
                )
            body = upstream_manifest.body
            actual_digest = digest_bytes(body)
            if kind == "digest" and actual_digest != value:
                raise UpstreamError(
                    "digest_mismatch",
                    "upstream manifest digest does not match the requested digest",
                    status=502,
                    detail={"expected": value, "actual": actual_digest},
                )
            try:
                parsed = self._parse_cached_or_upstream(body, header_media_type)
            except ValidationError as exc:
                raise UpstreamError(
                    "manifest_invalid", exc.message, status=502, detail={"validation": exc.code}
                ) from exc
            self._resolve_provenance(
                repository=repository,
                manifest_digest=actual_digest,
                parsed=parsed,
                workspace=workspace,
                from_cache=False,
            )
            for reference_descriptor in parsed.references:
                self._ensure_blob(
                    repository,
                    reference_descriptor["digest"],
                    reference_descriptor["size"],
                    workspace,
                )
            self._install_cache_bytes(
                "manifests", actual_digest, body, max_bytes=self.config.max_manifest_bytes
            )
            self.storage.put_manifest(
                actual_digest,
                header_media_type,
                len(body),
                parsed.schema_version,
                repository,
            )
            if kind == "tag":
                self.storage.put_tag(repository, value, actual_digest)
            self.storage.record_event(
                "fetch",
                "fetched",
                workspace=workspace,
                repository=repository,
                reference=reference,
                digest=actual_digest,
                data={
                    "resource": "manifest",
                    "media_type": header_media_type,
                    "size": len(body),
                },
            )
            return ManifestResult(
                digest=actual_digest,
                media_type=header_media_type,
                size=len(body),
                body=body,
            )

    # ---------------------------------------------------------------- admin
    def stats(self) -> dict[str, Any]:
        stats = self.storage.stats()
        stats.update(
            {
                "provenance_required": self._is_provenance_required(),
                "allowed_repositories": self.policy()["allowed_repositories"],
                "trusted_keys": len(self.trusted_keys),
                "upstream_count": len(self.config.upstreams),
            }
        )
        return stats

    def cache_listing(self) -> dict[str, Any]:
        return self.storage.cache_listing()

    def list_events(self, *, after: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        return self.storage.list_events(after=after, limit=limit)
