"""Core package-gate orchestration: quarantine, verify, scan, decide, cache."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from pathlib import Path
from urllib.parse import quote

from .apt import (
    check_release_trust,
    decompress_packages,
    parse_metadata_request,
    parse_packages,
    parse_pool_request,
    parse_release,
    parse_release_checksums,
    release_text,
    verify_release_checksum,
)
from .archive_safety import inspect_archive, is_archive_filename
from .cache import ContentCache
from .config import GateConfig, origin_of
from .ecosystems import (
    ProtocolError,
    validate_npm_package,
    validate_pypi_project,
    validate_version,
    expected_from_payload,
    parse_pypi_filename,
    rewrite_npm_metadata,
    rewrite_pypi_project,
    rewrite_pypi_root,
)
from .errors import (
    AptDenied,
    ArchiveLimitError,
    CacheCapacityError,
    FeedUnavailable,
    GateError,
    ScannerUnavailable,
    TokenError,
    UpstreamError,
)
from .models import (
    ArtifactInfo,
    ArtifactRequest,
    ArtifactResult,
    Decision,
    FeedSnapshot,
    Remediation,
    ScanReport,
)
from .policy import decide_from_report, decide_unscanned
from .scanner import EmptyFeedProvider, FailClosedScanner
from .signing import SignedToken
from .storage import INVENTORY_STATUS, RUNNABLE_VERDICTS, Storage
from .upstream import UpstreamClient
from .util import (
    SUPPORTED_HASH_ALGORITHMS,
    ExpectedHash,
    canonical_json,
    now_iso,
    safe_filename,
    validate_digest,
    verify_expected_hashes,
)

log = logging.getLogger("guardian_package_gate")
GATE_VERSION = "0.2.0"


def _strip_url(url) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    from urllib.parse import urlsplit, urlunsplit

    try:
        parsed = urlsplit(url)
        if not parsed.scheme or not parsed.netloc:
            return None
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    except ValueError:
        return None


def build_provenance(
    *,
    ecosystem: str,
    name: str,
    version: str,
    artifact_sha256: str | None,
    upstream_identity: str | None = None,
    upstream_url: str | None = None,
    source: str | None = None,
    source_verified: bool = False,
    signature_verified: bool = False,
    feed: dict | None = None,
    scanner_engine: str | None = None,
    scanner_status: str | None = None,
    cached: bool = False,
    is_rescan: bool = False,
    checks: dict | None = None,
    upstream_provenance: dict | None = None,
) -> dict:
    """Build deterministic provenance metadata attached to decisions/events."""

    origin = None
    if isinstance(upstream_url, str) and upstream_url:
        try:
            origin = origin_of(upstream_url)
        except Exception:
            origin = None
    feed_data = dict(feed or {})
    provenance = {
        "gate": "guardian_package_gate",
        "gate_version": GATE_VERSION,
        "ecosystem": ecosystem,
        "name": name,
        "requested_version": version,
        "artifact_sha256": artifact_sha256,
        "artifact_digest": f"sha256:{artifact_sha256}" if artifact_sha256 else None,
        "source": source,
        "source_verified": bool(source_verified),
        "upstream": {
            "identity": upstream_identity,
            "origin": origin,
            "url": _strip_url(upstream_url),
        },
        "feed": {
            "advisory_version": feed_data.get("advisory_version"),
            "malicious_version": feed_data.get("malicious_version"),
            "version": feed_data.get("version"),
            "available": feed_data.get("available"),
            "signed_feed": feed_data.get("signed_feed"),
        },
        "scanner": {
            "engine": scanner_engine,
            "status": scanner_status,
        },
        "signature_verified": bool(signature_verified),
        "cached": bool(cached),
        "is_rescan": bool(is_rescan),
        "checks": dict(checks or {}),
    }
    if isinstance(upstream_provenance, dict) and upstream_provenance:
        provenance["upstream"]["metadata"] = dict(upstream_provenance)
    return provenance


class Gate:
    def __init__(self, config: GateConfig, feed_provider=None, scanner=None):
        self.config = config
        config.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.storage = Storage(config.data_dir / "gate.sqlite3")
        self.cache = ContentCache(config.data_dir / "cache", self.storage, config.max_cache_bytes)
        self.quarantine_dir = config.data_dir / "quarantine"
        self.quarantine_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.upstream = UpstreamClient(config)
        self.signer = SignedToken(
            config.token_secret, key_path=config.data_dir / "token.key"
        )
        self.feed_provider = feed_provider or EmptyFeedProvider()
        self.scanner = scanner or FailClosedScanner()
        self._policy_lock = threading.RLock()
        self._rescan_lock = threading.RLock()
        self._allow_unscanned = config.allow_unscanned
        self._policy_version = config.policy_version
        if config.public_base_url:
            self.public_base_url = config.public_base_url
        else:
            self.public_base_url = f"http://{config.host}:{config.port}"

    def close(self) -> None:
        self.storage.close()

    # -- policy -----------------------------------------------------------
    def policy_state(self) -> tuple[bool, int]:
        with self._policy_lock:
            return self._allow_unscanned, self._policy_version

    def update_policy(
        self, *, allow_unscanned: bool | None = None, policy_version: int | None = None
    ) -> tuple[bool, int]:
        """Local operator policy update. No HTTP endpoint exposes this."""

        with self._policy_lock:
            if allow_unscanned is not None:
                if not isinstance(allow_unscanned, bool):
                    raise ValueError("allow_unscanned must be true or false")
                if allow_unscanned != self._allow_unscanned:
                    self._allow_unscanned = allow_unscanned
                    if policy_version is None:
                        self._policy_version += 1
            if policy_version is not None:
                if isinstance(policy_version, bool) or not isinstance(policy_version, int) or policy_version < 1:
                    raise ValueError("policy_version must be a positive integer")
                self._policy_version = policy_version
            return self._allow_unscanned, self._policy_version

    # -- feeds and rescans ------------------------------------------------
    def _snapshot(self) -> FeedSnapshot:
        try:
            snapshot = self.feed_provider.snapshot()
        except GateError as exc:
            if isinstance(exc, FeedUnavailable):
                raise
            raise FeedUnavailable("feed provider failed") from exc
        except Exception as exc:
            raise FeedUnavailable("feed provider failed") from exc
        if not isinstance(snapshot, FeedSnapshot):
            raise FeedUnavailable("feed provider returned an invalid snapshot")
        if (
            not isinstance(snapshot.advisory_version, str)
            or not snapshot.advisory_version
            or not isinstance(snapshot.malicious_version, str)
            or not snapshot.malicious_version
        ):
            raise FeedUnavailable("feed snapshot has invalid versions")
        return snapshot

    def _current_versions(self, snapshot: FeedSnapshot | None) -> tuple[str, str]:
        """Return (advisory_version, combined_feed_version) for decisions/cache."""
        if snapshot is not None:
            self.storage.set_metadata("last_advisory_version", snapshot.advisory_version)
            self.storage.set_metadata("last_malicious_version", snapshot.malicious_version)
            self.storage.set_metadata("last_feed_version", snapshot.version)
            if snapshot.feed_provenance:
                self.storage.set_metadata(
                    "last_feed_provenance", canonical_json(snapshot.feed_provenance)
                )
            return snapshot.advisory_version, snapshot.version
        advisory = self.storage.get_metadata("last_advisory_version") or "unknown"
        malicious = self.storage.get_metadata("last_malicious_version") or "unknown"
        feed_version = self.storage.get_metadata("last_feed_version") or f"{advisory}+{malicious}"
        return advisory, feed_version

    def _feed_provenance(
        self, snapshot: FeedSnapshot | None, advisory_version: str, feed_version: str
    ) -> dict:
        if snapshot is not None:
            result = {
                "advisory_version": snapshot.advisory_version,
                "malicious_version": snapshot.malicious_version,
                "version": snapshot.version,
                "available": True,
            }
            if snapshot.feed_provenance:
                result["signed_feed"] = dict(snapshot.feed_provenance)
            return result
        malicious = self.storage.get_metadata("last_malicious_version") or "unknown"
        result = {
            "advisory_version": advisory_version,
            "malicious_version": malicious,
            "version": feed_version,
            "available": False,
        }
        raw = self.storage.get_metadata("last_feed_provenance")
        if raw:
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                result["signed_feed"] = parsed
        return result

    def rescan(self, *, workspace_id: str | None = None, force: bool = False) -> dict:
        """Apply advisory/malicious feed versions to workspace inventory.

        Updates inventory status and emits warning/blocked decisions and events.
        Never uninstalls or modifies projects.
        """

        with self._rescan_lock:
            snapshot = self._snapshot()
            feed_version = snapshot.version
            if workspace_id is None:
                applied = self.storage.get_metadata("applied_feed_version")
            else:
                applied = self.storage.get_metadata(
                    f"applied_feed_version:{workspace_id}"
                ) or self.storage.get_metadata("applied_feed_version")
            if not force and applied == feed_version:
                return {
                    "ran": False,
                    "reason": "unchanged",
                    "feed_version": feed_version,
                    "advisory_version": snapshot.advisory_version,
                    "malicious_version": snapshot.malicious_version,
                    "updated": [],
                    "uninstalled": 0,
                    "auto_uninstall": False,
                }
            allow_unscanned, policy_version = self.policy_state()
            feed_prov = self._feed_provenance(
                snapshot, snapshot.advisory_version, snapshot.version
            )
            updated = []
            for item in self.storage.list_inventory(workspace_id):
                if item["status"] == "unscanned" and item.get("artifact_digest") is None:
                    malicious_now = snapshot.lookup_malicious(
                        item["ecosystem"], item["name"], item["version"]
                    )
                    if not malicious_now:
                        continue
                digest = item.get("artifact_digest")
                malicious = snapshot.lookup_malicious(
                    item["ecosystem"], item["name"], item["version"]
                )
                if item["status"] == "unscanned" and not malicious:
                    continue
                vulnerabilities = snapshot.lookup_vulnerabilities(
                    item["ecosystem"], item["name"], item["version"]
                )
                report = ScanReport(
                    status="completed",
                    malicious_findings=malicious,
                    vulnerabilities=vulnerabilities,
                    engine="feed-rescan",
                )
                decision = decide_from_report(
                    report=report,
                    name=item["name"],
                    version=item["version"],
                    artifact_digest=digest,
                    signature_verified=bool(digest),
                    source_verified=True,
                    allow_unscanned=allow_unscanned,
                )
                findings = self._findings_from_report(
                    report,
                    signature_verified=bool(digest),
                    source_verified=True,
                    is_rescan=True,
                )
                findings["rescan_feed_version"] = feed_version
                decision_id, inventory = self._persist_decision(
                    workspace_id=item["workspace_id"],
                    request_id=None,
                    ecosystem=item["ecosystem"],
                    name=item["name"],
                    version=item["version"],
                    source="inventory-rescan",
                    source_verified=True,
                    artifact_digest=digest,
                    filename=None,
                    upstream_identity=None,
                    scan_status="completed",
                    cached=False,
                    decision=decision,
                    findings=findings,
                    policy_version=policy_version,
                    advisory_version=snapshot.advisory_version,
                    action="package.rescan",
                    is_rescan=True,
                    feed_provenance=feed_prov,
                    extra_checks={
                        "rescan_feed_version": feed_version,
                        "rescan": True,
                    },
                )
                if digest and (
                    decision.verdict == "blocked" or decision.reason_code == "malicious_package"
                ):
                    self.cache.purge(digest)
                elif digest and decision.verdict in RUNNABLE_VERDICTS:
                    self.storage.replace_cache_verdict(
                        digest,
                        policy_version=policy_version,
                        advisory_version=snapshot.version,
                        verdict=decision.verdict,
                        reason_code=decision.reason_code,
                        explanation=decision.explanation,
                        scan_status="completed",
                        findings=findings,
                        remediation=decision.remediation.to_dict() if decision.remediation else None,
                    )
                updated.append(
                    {
                        "decision_id": decision_id,
                        "workspace_id": item["workspace_id"],
                        "ecosystem": item["ecosystem"],
                        "name": item["name"],
                        "version": item["version"],
                        "verdict": decision.verdict,
                        "reason_code": decision.reason_code,
                        "status": inventory["status"] if inventory else item["status"],
                        "advisory_ids": [finding.id for finding in vulnerabilities],
                        "suggested_versions": (
                            list(decision.remediation.suggested_versions)
                            if decision.remediation
                            else []
                        ),
                        "uninstalled": False,
                    }
                )
            if workspace_id is None:
                self.storage.set_metadata("applied_feed_version", feed_version)
            else:
                self.storage.set_metadata(
                    f"applied_feed_version:{workspace_id}", feed_version
                )
            self.storage.set_metadata("applied_advisory_version", snapshot.advisory_version)
            self.storage.set_metadata("applied_malicious_version", snapshot.malicious_version)
            self.storage.set_metadata("last_advisory_version", snapshot.advisory_version)
            self.storage.set_metadata("last_malicious_version", snapshot.malicious_version)
            self.storage.set_metadata("last_feed_version", snapshot.version)
            self.storage.set_metadata("last_rescan_at", now_iso())
            return {
                "ran": True,
                "reason": "feed_changed" if not force else "forced",
                "feed_version": feed_version,
                "advisory_version": snapshot.advisory_version,
                "malicious_version": snapshot.malicious_version,
                "workspace_id": workspace_id,
                "updated": updated,
                "uninstalled": 0,
                "auto_uninstall": False,
            }

    # -- metadata translation --------------------------------------------
    def handle_pypi_simple(
        self, project: str | None = None, *, base_url: str | None = None
    ) -> tuple[bytes, str]:
        self._auto_rescan()
        base = (base_url or self.public_base_url).rstrip("/")
        try:
            if project is None:
                url = self.config.pypi_simple_url + "/"
                response = self.upstream.fetch_metadata(url)
                body = rewrite_pypi_root(
                    response.body, final_url=response.final_url, public_base_url=base
                )
                return body, "text/html; charset=utf-8"
            normalized = validate_pypi_project(project)
            url = f"{self.config.pypi_simple_url}/{quote(normalized, safe='')}/"
            response = self.upstream.fetch_metadata(url)
            body = rewrite_pypi_project(
                response.body,
                project=normalized,
                final_url=response.final_url,
                public_base_url=base,
                signer=self.signer,
                source_verified=self.config.upstream_source_verified,
            )
            return body, "text/html; charset=utf-8"
        except ProtocolError as exc:
            raise
        except UpstreamError:
            raise

    def handle_npm_metadata(self, project: str, *, base_url: str | None = None) -> tuple[bytes, str]:
        self._auto_rescan()
        name = validate_npm_package(project)
        base = (base_url or self.public_base_url).rstrip("/")
        url = f"{self.config.npm_registry_url}/{quote(name, safe='@')}"
        response = self.upstream.fetch_metadata(url)
        body = rewrite_npm_metadata(
            response.body,
            project=name,
            upstream_registry_url=self.config.npm_registry_url,
            public_base_url=base,
            signer=self.signer,
            source_verified=self.config.upstream_source_verified,
        )
        return body, "application/json"

    # -- apt pull-through ------------------------------------------------
    def _apt_url(self, rel_path: str) -> str:
        base = self.config.apt_upstream_url
        if base is None:
            raise AptDenied("apt support is not configured", status_code=404)
        segments = rel_path.split("/")
        quoted = "/".join(quote(segment, safe="-._~+:") for segment in segments)
        return f"{base.rstrip('/')}/{quoted}"

    def _apt_packages_limit(self) -> int:
        return min(max(self.config.max_metadata_bytes * 4, 1024 * 1024), 64 * 1024 * 1024)

    def _apt_fetch_release(self, suite: str) -> dict:
        last_error = None
        for filename in ("InRelease", "Release"):
            rel_path = f"dists/{suite}/{filename}"
            try:
                response = self.upstream.fetch_metadata(self._apt_url(rel_path))
            except UpstreamError as exc:
                if exc.status_code == 404:
                    last_error = exc
                    continue
                raise
            body = response.body
            trust = check_release_trust(
                self.config, suite=suite, filename=filename, body=body
            )
            text = release_text(body, filename)
            fields = parse_release(text)
            parse_release_checksums(fields)
            return {
                "suite": suite,
                "filename": filename,
                "body": body,
                "fields": fields,
                "trust": trust,
            }
        if last_error is not None:
            raise last_error
        raise AptDenied("apt release metadata was not found", status_code=404)

    def handle_apt_metadata(
        self, rel_path: str, *, base_url: str | None = None
    ) -> tuple[bytes, str]:
        del base_url
        self._auto_rescan()
        if self.config.apt_upstream_url is None:
            raise AptDenied("apt support is not configured", status_code=404)
        info = parse_metadata_request(rel_path, self.config)
        if info["kind"] == "release":
            response = self.upstream.fetch_metadata(self._apt_url(rel_path))
            body = response.body
            check_release_trust(
                self.config,
                suite=info["suite"],
                filename=info["filename"],
                body=body,
            )
            text = release_text(body, info["filename"])
            fields = parse_release(text)
            parse_release_checksums(fields)
            return body, "text/plain; charset=utf-8"
        release = self._apt_fetch_release(info["suite"])
        relative = (
            f"{info['component']}/binary-{info['architecture']}/{info['filename']}"
        )
        response = self.upstream.fetch_metadata(self._apt_url(rel_path))
        raw = response.body
        verify_release_checksum(
            release["fields"], relative_path=relative, data=raw, algorithm="sha256"
        )
        data = decompress_packages(
            raw, info["filename"], max_bytes=self._apt_packages_limit()
        )
        parse_packages(data)
        content_type = (
            "application/gzip"
            if info["filename"].endswith(".gz")
            else "text/plain; charset=utf-8"
        )
        return raw, content_type

    def _apt_lookup_package(self, rel_path: str, requested_component: str) -> dict | None:
        for suite in self.config.apt_distributions:
            try:
                release = self._apt_fetch_release(suite)
            except UpstreamError as exc:
                if exc.status_code == 404:
                    continue
                raise
            for component in self.config.apt_components:
                for architecture in self.config.apt_architectures:
                    raw = None
                    packages_filename = None
                    for candidate in ("Packages.gz", "Packages"):
                        rel = (
                            f"dists/{suite}/{component}/binary-{architecture}/{candidate}"
                        )
                        try:
                            response = self.upstream.fetch_metadata(self._apt_url(rel))
                        except UpstreamError as exc:
                            if exc.status_code == 404:
                                continue
                            raise
                        raw = response.body
                        packages_filename = candidate
                        break
                    if raw is None:
                        continue
                    relative = f"{component}/binary-{architecture}/{packages_filename}"
                    verification = verify_release_checksum(
                        release["fields"],
                        relative_path=relative,
                        data=raw,
                        algorithm="sha256",
                    )
                    data = decompress_packages(
                        raw, packages_filename, max_bytes=self._apt_packages_limit()
                    )
                    packages = parse_packages(data)
                    package = packages.get(rel_path)
                    if package is None:
                        continue
                    if requested_component != component:
                        continue
                    return {
                        "package": package,
                        "suite": suite,
                        "component": component,
                        "architecture": architecture,
                        "packages_file": relative,
                        "packages_sha256": hashlib.sha256(raw).hexdigest(),
                        "packages_verified_against_release": verification["verified"],
                        "release": release,
                    }
        return None

    def handle_apt_package(
        self, rel_path: str, *, workspace_id: str = "default"
    ) -> ArtifactResult:
        self._validate_workspace_id(workspace_id)
        if self.config.apt_upstream_url is None or self.config.apt_identity is None:
            raise AptDenied("apt support is not configured", status_code=404)
        info = parse_pool_request(rel_path, self.config)
        located = self._apt_lookup_package(rel_path, info["component"])
        if located is None:
            raise AptDenied(
                "apt package is not listed in configured metadata", status_code=404
            )
        package = located["package"]
        expected: list[ExpectedHash] = [
            ExpectedHash("sha256", package.sha256, "apt-packages")
        ]
        if package.sha512:
            expected.append(ExpectedHash("sha512", package.sha512, "apt-packages"))
        release = located["release"]
        trust = release["trust"]
        provenance_hint = {
            "apt": {
                "suite": located["suite"],
                "component": located["component"],
                "packages_architecture": located["architecture"],
                "package_architecture": package.architecture,
                "pool_path": package.filename,
                "release_file": release["filename"],
                "release_sha256": trust["release_sha256"],
                "release_trusted": trust["release_trusted"],
                "trusted_hash_key": trust["trusted_hash_key"],
                "release_signature_verified": False,
                "packages_file": located["packages_file"],
                "packages_sha256": located["packages_sha256"],
                "packages_verified_against_release": located[
                    "packages_verified_against_release"
                ],
                "package_size": package.size,
                "package_sha256": package.sha256,
                "package_sha512": package.sha512,
            }
        }
        request = ArtifactRequest(
            ecosystem="apt",
            name=package.name,
            version=package.version,
            filename=info["filename"],
            upstream_identity=self.config.apt_identity,
            upstream_url=self._apt_url(rel_path),
            expected_hashes=tuple(expected),
            source=self.config.apt_identity,
            source_verified=bool(self.config.upstream_source_verified),
            expected_size=package.size,
            upstream_provenance=provenance_hint,
        )
        return self._evaluate_artifact(request, workspace_id)

    # -- artifact paths ---------------------------------------------------
    def handle_pypi_file(
        self, filename: str, token: str, *, workspace_id: str = "default"
    ) -> ArtifactResult:
        self._validate_workspace_id(workspace_id)
        try:
            filename = safe_filename(filename)
            name, version = parse_pypi_filename(filename)
            payload = self.signer.verify(token)
        except (ValueError, ProtocolError, TokenError) as exc:
            raise ProtocolError(str(exc)) from exc
        if payload.get("kind") != "pypi_file":
            raise ProtocolError("token is not for a PyPI file")
        if payload.get("filename") != filename:
            raise ProtocolError("token filename does not match request")
        if normalize_project(payload.get("name")) != name:
            raise ProtocolError("token project does not match artifact filename")
        expected = expected_from_payload(payload.get("expected"))
        upstream_url = payload.get("url")
        try:
            self.upstream.validate_url(upstream_url)
        except UpstreamError as exc:
            raise ProtocolError("token upstream URL is not allowed") from exc
        source_verified = bool(payload.get("source_verified")) and bool(
            self.config.upstream_source_verified
        )
        request = ArtifactRequest(
            ecosystem="pypi",
            name=name,
            version=version,
            filename=filename,
            upstream_identity=self.config.pypi_identity,
            upstream_url=upstream_url,
            expected_hashes=tuple(expected),
            source=f"pypi:{self.config.pypi_identity}",
            source_verified=source_verified,
        )
        return self._evaluate_artifact(request, workspace_id)

    def handle_npm_tarball(
        self,
        project: str,
        filename: str,
        token: str,
        *,
        workspace_id: str = "default",
    ) -> ArtifactResult:
        self._validate_workspace_id(workspace_id)
        try:
            project = validate_npm_package(project)
            filename = safe_filename(filename)
            payload = self.signer.verify(token)
        except (ValueError, ProtocolError, TokenError) as exc:
            raise ProtocolError(str(exc)) from exc
        if payload.get("kind") != "npm_tarball":
            raise ProtocolError("token is not for an npm tarball")
        if payload.get("package") != project or payload.get("filename") != filename:
            raise ProtocolError("token does not match requested tarball")
        version = validate_version(payload.get("version"))
        expected = expected_from_payload(payload.get("expected"))
        upstream_url = payload.get("url")
        try:
            self.upstream.validate_url(upstream_url)
        except UpstreamError as exc:
            raise ProtocolError("token upstream URL is not allowed") from exc
        source_verified = bool(payload.get("source_verified")) and bool(
            self.config.upstream_source_verified
        )
        request = ArtifactRequest(
            ecosystem="npm",
            name=project,
            version=version,
            filename=filename,
            upstream_identity=self.config.npm_identity,
            upstream_url=upstream_url,
            expected_hashes=tuple(expected),
            source=f"npm:{self.config.npm_identity}",
            source_verified=source_verified,
        )
        return self._evaluate_artifact(request, workspace_id)

    def _auto_rescan(self) -> None:
        if not self.config.auto_rescan_on_request:
            return
        try:
            self.rescan(force=False)
        except GateError as exc:
            log.warning("automatic rescan skipped: %s", exc.code)

    def _validate_workspace_id(self, workspace_id: str) -> None:
        from .util import WORKSPACE_RE

        if not isinstance(workspace_id, str) or not WORKSPACE_RE.match(workspace_id):
            raise ProtocolError("invalid workspace identifier")

    # -- core artifact evaluation ----------------------------------------
    def _find_cached_entry(
        self,
        request: ArtifactRequest,
        *,
        allow_unscanned: bool,
        policy_version: int,
        advisory_version: str,
        expected_hashes: tuple[ExpectedHash, ...] | None = None,
    ) -> tuple[str, dict] | None:
        hashes = request.expected_hashes if expected_hashes is None else expected_hashes
        digest = None
        if hashes:
            digest = self.cache.find_digest_for_hashes(hashes)
        if not digest:
            return None
        entry = self.storage.get_cache_entry(
            digest, request.upstream_identity, policy_version, advisory_version
        )
        if entry is None:
            return None
        if bool(entry["source_verified"]) != bool(request.source_verified):
            return None
        if entry["verdict"] not in RUNNABLE_VERDICTS:
            return None
        if entry["verdict"] == "unscanned" and not allow_unscanned:
            return None
        if not self.cache.has_object(digest):
            return None
        return digest, entry

    def _entry_to_decision(self, entry: dict) -> Decision:
        remediation = (
            Remediation.from_dict(entry["remediation"]) if entry.get("remediation") else None
        )
        return Decision(
            verdict=entry["verdict"],
            reason_code=entry["reason_code"],
            explanation=entry["explanation"],
            remediation=remediation,
        )

    def _cached_result(
        self,
        request: ArtifactRequest,
        digest: str,
        entry: dict,
        workspace_id: str,
        *,
        policy_version: int,
        advisory_version: str,
        action: str = "package.download",
        feed_provenance: dict | None = None,
    ) -> ArtifactResult:
        decision = self._entry_to_decision(entry)
        findings = dict(entry.get("findings") or {})
        findings["cached_prior_decision"] = True
        self.storage.touch_cache_object(digest)
        decision_id, inventory = self._persist_decision(
            workspace_id=workspace_id,
            request_id=None,
            ecosystem=request.ecosystem,
            name=request.name,
            version=request.version,
            source=request.source,
            source_verified=request.source_verified,
            artifact_digest=digest,
            filename=request.filename,
            upstream_identity=request.upstream_identity,
            scan_status=entry["scan_status"],
            cached=True,
            decision=decision,
            findings=findings,
            policy_version=policy_version,
            advisory_version=advisory_version,
            action=action,
            request=request,
            feed_provenance=feed_provenance,
            extra_checks={
                "cached_prior_decision": True,
                "original_scan_status": entry["scan_status"],
            },
        )
        provenance = findings.get("provenance") or {}
        return ArtifactResult(
            decision=decision,
            decision_id=decision_id,
            http_status=200,
            path=self.cache.object_path(digest),
            cached=True,
            digest=digest,
            headers=self._headers_for(decision, digest, cached=True),
            findings=findings,
            remediation=decision.remediation,
            inventory=inventory,
            provenance=provenance,
        )

    def _evaluate_artifact(self, request: ArtifactRequest, workspace_id: str) -> ArtifactResult:
        self._auto_rescan()
        allow_unscanned, policy_version = self.policy_state()
        try:
            snapshot = self._snapshot()
            feed_error = None
        except FeedUnavailable as exc:
            snapshot = None
            feed_error = "feed_unavailable"
        advisory_version, feed_version = self._current_versions(snapshot)
        feed_prov = self._feed_provenance(snapshot, advisory_version, feed_version)

        hit = self._find_cached_entry(
            request,
            allow_unscanned=allow_unscanned,
            policy_version=policy_version,
            advisory_version=feed_version,
        )
        if hit is not None:
            digest, entry = hit
            return self._cached_result(
                request,
                digest,
                entry,
                workspace_id,
                policy_version=policy_version,
                advisory_version=advisory_version,
                feed_provenance=feed_prov,
            )

        try:
            quarantined = self.upstream.fetch_artifact(
                request.upstream_url,
                self.quarantine_dir,
                algorithms=set(SUPPORTED_HASH_ALGORITHMS),
            )
        except UpstreamError as exc:
            reason = "upstream_error"
            if exc.status_code == 404:
                reason = "upstream_not_found"
            elif exc.code in {"artifact_too_large", "upstream_too_large"}:
                reason = "artifact_too_large"
            elif exc.code == "blocked_upstream":
                reason = "blocked_upstream"
            decision = Decision(
                verdict="held",
                reason_code=reason,
                explanation=f"The artifact could not be fetched safely: {exc}. Nothing was cached.",
            )
            findings = {
                "error": exc.code,
                "upstream_status": exc.status_code,
                "scan_status": "failed",
                "malicious": [],
                "vulnerabilities": [],
            }
            decision_id, inventory = self._persist_decision(
                workspace_id=workspace_id,
                request_id=None,
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                source=request.source,
                source_verified=request.source_verified,
                artifact_digest=None,
                filename=request.filename,
                upstream_identity=request.upstream_identity,
                scan_status="failed",
                cached=False,
                decision=decision,
                findings=findings,
                policy_version=policy_version,
                advisory_version=advisory_version,
                action="package.download",
                request=request,
                feed_provenance=feed_prov,
                extra_checks={
                    "upstream_error": exc.code,
                    "upstream_status": exc.status_code,
                },
            )
            status = 404 if exc.status_code == 404 else 413 if reason == "artifact_too_large" else 502
            return ArtifactResult(
                decision=decision,
                decision_id=decision_id,
                http_status=status,
                headers=self._headers_for(decision, None, cached=False),
                findings=findings,
                inventory=inventory,
                provenance=findings.get("provenance") or {},
            )

        digest = quarantined.hashes["sha256"]
        if request.expected_size is not None and quarantined.size != request.expected_size:
            self._unlink_quarantine(quarantined.path)
            detail = (
                f"expected {request.expected_size} bytes, downloaded {quarantined.size} bytes"
            )
            decision = Decision(
                verdict="held",
                reason_code="size_mismatch",
                explanation=(
                    f"Artifact size verification failed ({detail}). "
                    "The download was rejected and was not cached."
                ),
            )
            findings = {
                "size_mismatch": detail,
                "expected_size": request.expected_size,
                "actual_size": quarantined.size,
                "scan_status": "failed",
                "malicious": [],
                "vulnerabilities": [],
            }
            decision_id, inventory = self._persist_decision(
                workspace_id=workspace_id,
                request_id=None,
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                source=request.source,
                source_verified=request.source_verified,
                artifact_digest=digest,
                filename=request.filename,
                upstream_identity=request.upstream_identity,
                scan_status="failed",
                cached=False,
                decision=decision,
                findings=findings,
                policy_version=policy_version,
                advisory_version=advisory_version,
                action="package.download",
                request=request,
                feed_provenance=feed_prov,
                extra_checks={"size_mismatch": detail},
            )
            return ArtifactResult(
                decision=decision,
                decision_id=decision_id,
                http_status=502,
                digest=digest,
                headers=self._headers_for(decision, digest, cached=False),
                findings=findings,
                inventory=inventory,
                provenance=findings.get("provenance") or {},
            )

        checked, matched, detail = verify_expected_hashes(
            quarantined.hashes, list(request.expected_hashes)
        )
        if checked and not matched:
            self._unlink_quarantine(quarantined.path)
            decision = Decision(
                verdict="held",
                reason_code="hash_mismatch",
                explanation=(
                    f"Artifact content hash verification failed ({detail}). "
                    "The download was rejected and was not cached."
                ),
            )
            findings = {
                "hash_mismatch": detail,
                "scan_status": "failed",
                "malicious": [],
                "vulnerabilities": [],
            }
            decision_id, inventory = self._persist_decision(
                workspace_id=workspace_id,
                request_id=None,
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                source=request.source,
                source_verified=request.source_verified,
                artifact_digest=digest,
                filename=request.filename,
                upstream_identity=request.upstream_identity,
                scan_status="failed",
                cached=False,
                decision=decision,
                findings=findings,
                policy_version=policy_version,
                advisory_version=advisory_version,
                action="package.download",
                request=request,
                feed_provenance=feed_prov,
                extra_checks={"hash_mismatch": detail},
            )
            return ArtifactResult(
                decision=decision,
                decision_id=decision_id,
                http_status=502,
                digest=digest,
                headers=self._headers_for(decision, digest, cached=False),
                findings=findings,
                inventory=inventory,
                provenance=findings.get("provenance") or {},
            )

        if quarantined.size > self.config.max_cache_bytes:
            self._unlink_quarantine(quarantined.path)
            decision = Decision(
                verdict="held",
                reason_code="cache_capacity_exceeded",
                explanation=(
                    "The artifact is larger than the bounded package cache capacity and cannot "
                    "be held for scanning and serving."
                ),
            )
            findings = {
                "size": quarantined.size,
                "max_cache_bytes": self.config.max_cache_bytes,
                "scan_status": "failed",
                "malicious": [],
                "vulnerabilities": [],
            }
            decision_id, inventory = self._persist_decision(
                workspace_id=workspace_id,
                request_id=None,
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                source=request.source,
                source_verified=request.source_verified,
                artifact_digest=digest,
                filename=request.filename,
                upstream_identity=request.upstream_identity,
                scan_status="failed",
                cached=False,
                decision=decision,
                findings=findings,
                policy_version=policy_version,
                advisory_version=advisory_version,
                action="package.download",
                request=request,
                feed_provenance=feed_prov,
                extra_checks={"cache_capacity_exceeded": True},
            )
            return ArtifactResult(
                decision=decision,
                decision_id=decision_id,
                http_status=413,
                digest=digest,
                headers=self._headers_for(decision, digest, cached=False),
                findings=findings,
                inventory=inventory,
                provenance=findings.get("provenance") or {},
            )

        # A post-fetch cache lookup covers artifacts whose upstream metadata did
        # not carry a usable hash, or when the same digest was stored earlier.
        if checked and matched:
            post_hit = self._find_cached_entry(
                request,
                allow_unscanned=allow_unscanned,
                policy_version=policy_version,
                advisory_version=feed_version,
                expected_hashes=(ExpectedHash("sha256", digest, "computed"),),
            )
            if post_hit is not None and post_hit[0] == digest:
                self._unlink_quarantine(quarantined.path)
                return self._cached_result(
                    request,
                    digest,
                    post_hit[1],
                    workspace_id,
                    policy_version=policy_version,
                    advisory_version=advisory_version,
                    feed_provenance=feed_prov,
                )

        archive_summary = None
        if is_archive_filename(request.filename):
            try:
                archive_summary = inspect_archive(
                    quarantined.path,
                    request.filename,
                    max_entries=self.config.max_archive_entries,
                    max_uncompressed_bytes=self.config.max_archive_uncompressed_bytes,
                )
            except ArchiveLimitError as exc:
                self._unlink_quarantine(quarantined.path)
                decision = Decision(
                    verdict="held",
                    reason_code="archive_limit_exceeded",
                    explanation=(
                        f"The archive could not be inspected within safe limits ({exc}). "
                        "Nothing was extracted, installed or cached."
                    ),
                )
                findings = {
                    "archive_error": str(exc),
                    "scan_status": "failed",
                    "signature_verified": bool(checked and matched),
                    "source_verified": request.source_verified,
                    "malicious": [],
                    "vulnerabilities": [],
                }
                decision_id, inventory = self._persist_decision(
                    workspace_id=workspace_id,
                    request_id=None,
                    ecosystem=request.ecosystem,
                    name=request.name,
                    version=request.version,
                    source=request.source,
                    source_verified=request.source_verified,
                    artifact_digest=digest,
                    filename=request.filename,
                    upstream_identity=request.upstream_identity,
                    scan_status="failed",
                    cached=False,
                    decision=decision,
                    findings=findings,
                    policy_version=policy_version,
                    advisory_version=advisory_version,
                    action="package.download",
                    request=request,
                    feed_provenance=feed_prov,
                    extra_checks={"archive_error": str(exc)},
                )
                return ArtifactResult(
                    decision=decision,
                    decision_id=decision_id,
                    http_status=422,
                    digest=digest,
                    headers=self._headers_for(decision, digest, cached=False),
                    findings=findings,
                    inventory=inventory,
                    provenance=findings.get("provenance") or {},
                )

        report: ScanReport
        if snapshot is None:
            report = ScanReport(
                status="failed",
                engine=getattr(self.scanner, "name", None)
                or getattr(self.scanner, "engine_name", None),
                error=feed_error,
            )
        else:
            artifact_info = ArtifactInfo(
                path=quarantined.path,
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                filename=request.filename,
                size=quarantined.size,
                sha256=digest,
                upstream_identity=request.upstream_identity,
                source_verified=request.source_verified,
                computed_hashes=dict(quarantined.hashes),
            )
            engine_name = getattr(self.scanner, "name", None) or getattr(
                self.scanner, "engine_name", None
            )
            try:
                report = self.scanner.scan(artifact_info, snapshot)
                if not isinstance(report, ScanReport):
                    raise TypeError("scanner returned an invalid report")
                if report.status not in ("completed", "failed", "pending", "not_scanned"):
                    raise ValueError("scanner returned an invalid status")
            except ScannerUnavailable as exc:
                report = ScanReport(status="failed", engine=engine_name, error=str(exc) or "scanner_unavailable")
            except FeedUnavailable as exc:
                report = ScanReport(status="failed", engine=engine_name, error=str(exc) or "feed_unavailable")
            except Exception as exc:  # fail closed, never surface internals
                log.warning("scanner failed: %s", type(exc).__name__)
                report = ScanReport(status="failed", engine=engine_name, error="scanner_error")

        prior_entry = self.storage.get_prior_cached_accepted(
            digest,
            request.upstream_identity,
            allow_unscanned=allow_unscanned,
            source_verified=request.source_verified,
        )
        prior_decision = None
        if prior_entry is not None and self.cache.has_object(digest):
            prior_decision = self._entry_to_decision(prior_entry)
            # Keep prior warnings visible in the new decision metadata.
            if prior_decision.remediation and not report.vulnerabilities:
                prior_decision = Decision(
                    verdict=prior_decision.verdict,
                    reason_code=prior_decision.reason_code,
                    explanation=prior_decision.explanation,
                    remediation=prior_decision.remediation,
                )

        signature_verified = bool(checked and matched)
        decision = decide_from_report(
            report=report,
            name=request.name,
            version=request.version,
            artifact_digest=digest,
            signature_verified=signature_verified,
            source_verified=request.source_verified,
            allow_unscanned=allow_unscanned,
            prior_cached=prior_decision,
        )
        findings = self._findings_from_report(
            report,
            signature_verified=signature_verified,
            source_verified=request.source_verified,
            is_rescan=False,
            archive_summary=archive_summary,
        )
        if decision.reason_code == "cached_prior_scan" and prior_entry is not None:
            findings["cached_prior"] = True
            prior_findings = prior_entry.get("findings") or {}
            if not findings["malicious"]:
                findings["malicious"] = prior_findings.get("malicious", [])
            if not findings["vulnerabilities"]:
                findings["vulnerabilities"] = prior_findings.get("vulnerabilities", [])
            findings["scan_engine"] = report.engine
            findings["scan_status"] = report.status

        if decision.verdict in RUNNABLE_VERDICTS:
            try:
                if self.cache.has_object(digest):
                    self._unlink_quarantine(quarantined.path)
                    cache_path = self.cache.object_path(digest)
                else:
                    cache_path = self.cache.put(
                        digest, quarantined.path, quarantined.size, quarantined.hashes
                    )
            except (CacheCapacityError, OSError) as exc:
                self._unlink_quarantine(quarantined.path)
                decision = Decision(
                    verdict="held",
                    reason_code="cache_capacity_exceeded",
                    explanation=str(exc),
                )
                findings["cache_error"] = str(exc)
                decision_id, inventory = self._persist_decision(
                    workspace_id=workspace_id,
                    request_id=None,
                    ecosystem=request.ecosystem,
                    name=request.name,
                    version=request.version,
                    source=request.source,
                    source_verified=request.source_verified,
                    artifact_digest=digest,
                    filename=request.filename,
                    upstream_identity=request.upstream_identity,
                    scan_status=report.status,
                    cached=False,
                    decision=decision,
                    findings=findings,
                    policy_version=policy_version,
                    advisory_version=advisory_version,
                    action="package.download",
                    request=request,
                    feed_provenance=feed_prov,
                    extra_checks={"cache_error": str(exc)},
                )
                return ArtifactResult(
                    decision=decision,
                    decision_id=decision_id,
                    http_status=413,
                    digest=digest,
                    headers=self._headers_for(decision, digest, cached=False),
                    findings=findings,
                    inventory=inventory,
                    provenance=findings.get("provenance") or {},
                )
            served_cached = decision.reason_code == "cached_prior_scan"
            decision_id, inventory = self._persist_decision(
                workspace_id=workspace_id,
                request_id=None,
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                source=request.source,
                source_verified=request.source_verified,
                artifact_digest=digest,
                filename=request.filename,
                upstream_identity=request.upstream_identity,
                scan_status=report.status,
                cached=served_cached,
                decision=decision,
                findings=findings,
                policy_version=policy_version,
                advisory_version=advisory_version,
                action="package.download",
                request=request,
                feed_provenance=feed_prov,
                extra_checks={
                    "expected_hashes_checked": bool(checked),
                    "expected_hashes_matched": bool(matched),
                    "served_from_cache": bool(served_cached),
                },
            )
            self.storage.upsert_cache_entry(
                digest=digest,
                upstream_identity=request.upstream_identity,
                policy_version=policy_version,
                advisory_version=feed_version,
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                filename=request.filename,
                verdict=decision.verdict,
                reason_code=decision.reason_code,
                explanation=decision.explanation,
                scan_status=report.status,
                source_verified=request.source_verified,
                findings=findings,
                remediation=decision.remediation.to_dict() if decision.remediation else None,
            )
            return ArtifactResult(
                decision=decision,
                decision_id=decision_id,
                http_status=200,
                path=self.cache.object_path(digest),
                cached=served_cached,
                digest=digest,
                headers=self._headers_for(decision, digest, cached=served_cached),
                findings=findings,
                remediation=decision.remediation,
                inventory=inventory,
                provenance=findings.get("provenance") or {},
            )

        self._unlink_quarantine(quarantined.path)
        if decision.reason_code == "malicious_package" or decision.verdict == "blocked":
            if decision.reason_code == "malicious_package":
                self.cache.purge(digest)
        decision_id, inventory = self._persist_decision(
            workspace_id=workspace_id,
            request_id=None,
            ecosystem=request.ecosystem,
            name=request.name,
            version=request.version,
            source=request.source,
            source_verified=request.source_verified,
            artifact_digest=digest,
            filename=request.filename,
            upstream_identity=request.upstream_identity,
            scan_status=report.status,
            cached=False,
            decision=decision,
            findings=findings,
            policy_version=policy_version,
            advisory_version=advisory_version,
            action="package.download",
            request=request,
            feed_provenance=feed_prov,
            extra_checks={
                "expected_hashes_checked": bool(checked),
                "expected_hashes_matched": bool(matched),
            },
        )
        return ArtifactResult(
            decision=decision,
            decision_id=decision_id,
            http_status=self._http_status_for(decision),
            digest=digest,
            headers=self._headers_for(decision, digest, cached=False),
            findings=findings,
            remediation=decision.remediation,
            inventory=inventory,
            provenance=findings.get("provenance") or {},
        )

    def evaluate_unscanned(
        self,
        *,
        workspace_id: str = "default",
        ecosystem: str,
        name: str,
        version: str,
        source: str,
        artifact_digest: str | None = None,
    ) -> ArtifactResult:
        """Record an explicit direct URL/Git/unsupported-source decision.

        There is no HTTP route that accepts arbitrary URLs; this seam is for a
        gateway/helper that already observed a direct install and reports it.
        """

        self._auto_rescan()
        self._validate_workspace_id(workspace_id)
        if not isinstance(ecosystem, str) or not ecosystem or len(ecosystem) > 32:
            raise ProtocolError("invalid ecosystem")
        ecosystem = ecosystem.lower()
        if ecosystem not in {"pypi", "npm", "apt"}:
            raise ProtocolError("unsupported ecosystem")
        if not isinstance(name, str) or not name or len(name) > 160:
            raise ProtocolError("invalid package name")
        if not isinstance(version, str) or not version or len(version) > 80:
            raise ProtocolError("invalid package version")
        if not isinstance(source, str) or not source or len(source) > 200:
            raise ProtocolError("invalid source label")
        if any(ord(ch) < 0x20 for ch in source):
            raise ProtocolError("invalid source label")
        digest = None
        if artifact_digest is not None:
            if not isinstance(artifact_digest, str):
                raise ProtocolError("invalid artifact digest")
            candidate = artifact_digest.removeprefix("sha256:")
            try:
                digest = validate_digest(candidate)
            except ValueError as exc:
                raise ProtocolError("invalid artifact digest") from exc
        allow_unscanned, policy_version = self.policy_state()
        try:
            snapshot = self._snapshot()
        except FeedUnavailable:
            snapshot = None
        advisory_version, feed_version = self._current_versions(snapshot)
        feed_prov = self._feed_provenance(snapshot, advisory_version, feed_version)
        decision = decide_unscanned(
            name=name, version=version, source=source, allow_unscanned=allow_unscanned
        )
        findings = {
            "malicious": [],
            "vulnerabilities": [],
            "scan_status": "not_scanned",
            "scan_engine": None,
            "signature_verified": False,
            "source_verified": False,
            "is_rescan": False,
        }
        decision_id, inventory = self._persist_decision(
            workspace_id=workspace_id,
            request_id=None,
            ecosystem=ecosystem,
            name=name,
            version=version,
            source=source,
            source_verified=False,
            artifact_digest=digest,
            filename=None,
            upstream_identity=None,
            scan_status="not_scanned",
            cached=False,
            decision=decision,
            findings=findings,
            policy_version=policy_version,
            advisory_version=advisory_version,
            action="package.unscanned_source",
            feed_provenance=feed_prov,
            extra_checks={"evaluated_as": "unscanned_source"},
        )
        return ArtifactResult(
            decision=decision,
            decision_id=decision_id,
            http_status=200 if decision.runnable else 403,
            digest=digest,
            headers=self._headers_for(decision, digest, cached=False, result=None),
            findings=findings,
            inventory=inventory,
            provenance=findings.get("provenance") or {},
        )

    # -- persistence / formatting ----------------------------------------
    def _findings_from_report(
        self,
        report: ScanReport,
        *,
        signature_verified: bool,
        source_verified: bool,
        is_rescan: bool,
        archive_summary=None,
    ) -> dict:
        findings = {
            "malicious": [finding.to_dict() for finding in report.malicious_findings],
            "vulnerabilities": [finding.to_dict() for finding in report.vulnerabilities],
            "scan_status": report.status,
            "scan_engine": report.engine,
            "signature_verified": signature_verified,
            "source_verified": source_verified,
            "is_rescan": is_rescan,
        }
        if report.error:
            findings["scan_error"] = report.error[:200]
        if archive_summary is not None:
            findings["archive"] = {
                "kind": archive_summary.kind,
                "entries": archive_summary.entries,
                "total_uncompressed": archive_summary.total_uncompressed,
                "suspicious_paths": list(archive_summary.suspicious_paths),
                "has_links": archive_summary.has_links,
            }
        return findings

    def _persist_decision(
        self,
        *,
        workspace_id: str,
        request_id: str | None,
        ecosystem: str,
        name: str,
        version: str,
        source: str | None,
        source_verified: bool,
        artifact_digest: str | None,
        filename: str | None,
        upstream_identity: str | None,
        scan_status: str,
        cached: bool,
        decision: Decision,
        findings: dict,
        policy_version: int,
        advisory_version: str,
        action: str,
        is_rescan: bool = False,
        request: ArtifactRequest | None = None,
        feed_provenance: dict | None = None,
        extra_checks: dict | None = None,
        provenance: dict | None = None,
    ) -> tuple[int, dict | None]:
        if provenance is None:
            if feed_provenance is not None:
                feed_data = dict(feed_provenance)
            else:
                malicious = self.storage.get_metadata("last_malicious_version") or "unknown"
                feed_version = (
                    self.storage.get_metadata("last_feed_version")
                    or f"{advisory_version}+{malicious}"
                )
                feed_data = {
                    "advisory_version": advisory_version,
                    "malicious_version": malicious,
                    "version": feed_version,
                    "available": None,
                }
            upstream_url = request.upstream_url if request is not None else None
            upstream_identity_value = (
                request.upstream_identity if request is not None else upstream_identity
            )
            upstream_provenance = (
                request.upstream_provenance if request is not None else None
            )
            scanner_engine = findings.get("scan_engine")
            if scanner_engine is None and "scan_engine" not in findings:
                scanner_engine = None
            checks = {
                "signature_verified": bool(findings.get("signature_verified")),
                "source_verified": bool(source_verified),
                "scan_status": scan_status,
                "malicious_findings": len(findings.get("malicious") or []),
                "vulnerability_findings": len(findings.get("vulnerabilities") or []),
            }
            if isinstance(request, ArtifactRequest) and request.expected_size is not None:
                checks["expected_size"] = request.expected_size
                checks["actual_size"] = findings.get("actual_size")
            if isinstance(findings.get("archive"), dict):
                archive = findings["archive"]
                checks["archive_kind"] = archive.get("kind")
                checks["archive_entries"] = archive.get("entries")
                checks["archive_suspicious_paths"] = len(
                    archive.get("suspicious_paths") or []
                )
                checks["archive_has_links"] = bool(archive.get("has_links"))
            for key in (
                "hash_mismatch",
                "size_mismatch",
                "archive_error",
                "cache_error",
                "scan_error",
                "error",
                "upstream_status",
                "cached_prior",
                "rescan_feed_version",
            ):
                if key in findings and findings[key] is not None:
                    checks[key] = findings[key]
            if request is not None and request.expected_hashes:
                checks["expected_hashes"] = [
                    {
                        "algorithm": item.algorithm,
                        "value": item.value_hex,
                        "source": item.source,
                    }
                    for item in request.expected_hashes
                ]
            if extra_checks:
                checks.update(extra_checks)
            provenance = build_provenance(
                ecosystem=ecosystem,
                name=name,
                version=version,
                artifact_sha256=artifact_digest,
                upstream_identity=upstream_identity_value,
                upstream_url=upstream_url,
                source=source,
                source_verified=source_verified,
                signature_verified=bool(findings.get("signature_verified")),
                feed=feed_data,
                scanner_engine=scanner_engine,
                scanner_status=findings.get("scan_status") or scan_status,
                cached=cached,
                is_rescan=is_rescan,
                checks=checks,
                upstream_provenance=upstream_provenance,
            )
        findings["provenance"] = provenance
        remediation = decision.remediation.to_dict() if decision.remediation else None
        decision_id = self.storage.record_decision(
            {
                "workspace_id": workspace_id,
                "request_id": request_id,
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "source": source,
                "source_verified": source_verified,
                "artifact_digest": artifact_digest,
                "filename": filename,
                "upstream_identity": upstream_identity,
                "scan_status": scan_status,
                "cached": cached,
                "verdict": decision.verdict,
                "reason_code": decision.reason_code,
                "explanation": decision.explanation,
                "findings": findings,
                "remediation": remediation,
                "policy_version": policy_version,
                "advisory_version": advisory_version,
                "is_rescan": is_rescan,
                "provenance": provenance,
            }
        )
        inventory = None
        malicious_ids = [
            str(item.get("id")) for item in findings.get("malicious", []) if isinstance(item, dict)
        ]
        vulnerability_ids = [
            str(item.get("id"))
            for item in findings.get("vulnerabilities", [])
            if isinstance(item, dict)
        ]
        if decision.verdict in RUNNABLE_VERDICTS:
            status = INVENTORY_STATUS[decision.verdict]
            inventory = self.storage.upsert_inventory(
                workspace_id=workspace_id,
                ecosystem=ecosystem,
                name=name,
                version=version,
                artifact_digest=artifact_digest,
                status=status,
                advisory_ids=vulnerability_ids,
                malicious_ids=malicious_ids,
                last_decision_id=decision_id,
                provenance=provenance,
            )
        elif decision.verdict == "blocked" and decision.reason_code == "malicious_package":
            inventory = self.storage.mark_inventory_malicious(
                workspace_id=workspace_id,
                ecosystem=ecosystem,
                name=name,
                decision_id=decision_id,
                malicious_ids=malicious_ids,
                provenance=provenance,
            )
        event_data = {
            "decision_id": decision_id,
            "request_id": request_id,
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "artifact_digest": artifact_digest,
            "verdict": decision.verdict,
            "reason_code": decision.reason_code,
            "scan_status": scan_status,
            "cached": cached,
            "is_rescan": is_rescan,
            "malicious_finding_ids": malicious_ids,
            "vulnerability_ids": vulnerability_ids,
            "remediation": remediation,
            "suggested_versions": (
                list(decision.remediation.suggested_versions) if decision.remediation else []
            ),
            "automatic_substitution": False,
            "provenance": provenance,
        }
        if decision.remediation:
            event_data["warning"] = {
                "message": decision.remediation.message,
                "advisory_ids": vulnerability_ids,
                "fixed_versions": list(decision.remediation.suggested_versions),
                "automatic_substitution": False,
            }
        self.storage.append_event(
            workspace_id,
            event_type="package",
            actor="workspace-package-gate",
            action=action,
            target=f"{ecosystem}:{name}@{version}",
            outcome=decision.verdict,
            rule_id=decision.reason_code,
            policy_version=policy_version,
            data=event_data,
        )
        return decision_id, inventory

    @staticmethod
    def _http_status_for(decision: Decision) -> int:
        if decision.verdict in RUNNABLE_VERDICTS:
            return 200
        if decision.verdict == "blocked":
            return 403
        if decision.reason_code in {
            "signature_not_verified",
            "missing_artifact_digest",
            "hash_mismatch",
            "size_mismatch",
        }:
            return 502
        if decision.reason_code in {"archive_limit_exceeded"}:
            return 422
        return 503

    @staticmethod
    def _header_value(value: str) -> str:
        cleaned = "".join(ch for ch in str(value) if ch not in "\r\n\x00")
        return cleaned.encode("ascii", errors="replace").decode("ascii")[:500]

    def _headers_for(
        self,
        decision: Decision,
        digest: str | None,
        *,
        cached: bool,
        result: ArtifactResult | None = None,
    ) -> dict[str, str]:
        headers = {
            "X-Guardian-Package-Verdict": self._header_value(decision.verdict),
            "X-Guardian-Package-Reason": self._header_value(decision.reason_code),
            "X-Guardian-Package-Cached": "true" if cached else "false",
            "X-Guardian-Package-Automatic-Substitution": "false",
        }
        if digest:
            headers["X-Guardian-Package-Digest"] = f"sha256:{digest}"
        if decision.verdict == "unscanned":
            headers["X-Guardian-Package-Unscanned"] = "true"
        if decision.remediation:
            ids = [
                str(item.get("id"))
                for item in decision.remediation.items
                if isinstance(item, dict) and item.get("id")
            ]
            if ids:
                headers["X-Guardian-Advisory-Ids"] = self._header_value(",".join(ids))
            if decision.remediation.suggested_versions:
                headers["X-Guardian-Suggested-Versions"] = self._header_value(
                    ",".join(decision.remediation.suggested_versions)
                )
            headers["X-Guardian-Package-Warning"] = "known_vulnerabilities_served_unchanged"
            headers["Warning"] = '299 - "Guardian: known vulnerabilities; requested version served unchanged"'
        return headers

    @staticmethod
    def _unlink_quarantine(path: Path) -> None:
        try:
            Path(path).unlink(missing_ok=True)
        except OSError:
            pass

    # -- read-only inspection --------------------------------------------
    def health(self) -> dict:
        allow_unscanned, policy_version = self.policy_state()
        return {
            "status": "ok",
            "gate_version": GATE_VERSION,
            "apt_enabled": self.config.apt_upstream_url is not None,
            "cache": self.cache.stats(),
            "policy_version": policy_version,
            "allow_unscanned": allow_unscanned,
            "applied_feed_version": self.storage.get_metadata("applied_feed_version"),
            "applied_advisory_version": self.storage.get_metadata("applied_advisory_version"),
            "applied_malicious_version": self.storage.get_metadata("applied_malicious_version"),
            "last_rescan_at": self.storage.get_metadata("last_rescan_at"),
        }

    def inspect_cache(self, limit: int = 200) -> dict:
        return {
            "stats": self.cache.stats(),
            "entries": self.storage.list_cache_entries(limit),
            "objects": self.storage.list_cache_objects(),
        }

    def inspect_decisions(
        self, workspace_id: str | None = None, limit: int = 200
    ) -> dict:
        return {
            "workspace_id": workspace_id,
            "decisions": self.storage.list_decisions(workspace_id, limit),
        }


def normalize_project(value) -> str:
    if not isinstance(value, str):
        raise ProtocolError("invalid PyPI project name")
    return validate_pypi_project(value)
