"""Control-plane worker that runs one review analysis and attaches the result.

The worker is deliberately a one-shot bridge, not a daemon or queue consumer:

1. fetch a review's metadata from the workspace supervisor API;
2. run the existing disposable ``ReviewRunnerService`` against a local source
   directory copy of the project (the server stores metadata, not source files);
3. reduce the runner result to a bounded advisory payload; and
4. attach that payload to the review, without changing its outcome.

Runner failures are converted into a bounded ``status="failed"`` analysis and
attached as evidence. Bridge/API failures are raised as ``ReviewBridgeError``.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shlex
import stat
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from .analyzers import AGE_PROFILES
from .bridge import (
    MAX_ERROR_CHARS,
    ReviewBridgeError,
    SupervisorReviewClient,
    analysis_payload_bytes,
    build_analysis_payload,
    build_failed_analysis_payload,
    resolve_workspace_token,
    sanitize_error_message,
)
from .runner import ANALYZER_VERSION, ValidationError
from .runtime import DEFAULT_IMAGE, RUNTIME_KIND

SUPPORTED_REVIEW_ACTIONS = frozenset(
    {
        "export_file",
        "share",
        "publish",
        "project_network_grant",
        "hardware_access",
    }
)


class ReviewAnalysisWorker:
    """One-shot bridge between a review runner service and the control plane."""

    def __init__(
        self,
        client: SupervisorReviewClient,
        service: Any = None,
        runtime: Any = None,
        podman_path: str = "podman",
        image: str = DEFAULT_IMAGE,
        allowed_source_root: str | os.PathLike[str] | None = None,
    ) -> None:
        if client is None or not hasattr(client, "get_review") or not hasattr(
            client, "attach_analysis"
        ):
            raise TypeError("client must provide get_review() and attach_analysis()")
        self.client = client
        self._auto_service = service is None
        self._runtime = runtime
        self._podman_path = podman_path
        self._image = image
        self._allowed_source_root = (
            Path(allowed_source_root) if allowed_source_root is not None else None
        )
        if service is None:
            from .service import ReviewRunnerService

            self.service = ReviewRunnerService(
                runtime=runtime,
                podman=podman_path,
                image=image,
                allowed_source_root=self._allowed_source_root,
            )
        else:
            self.service = service

    def _effective_allowed_root(self) -> Path | None:
        if self._allowed_source_root is not None:
            return self._allowed_source_root
        if not self._auto_service:
            configured = getattr(self.service, "allowed_source_root", None)
            if configured is not None:
                return Path(configured)
        return None

    def _validate_source_dir(self, source_dir: Any, allowed_root: Path) -> None:
        if not isinstance(source_dir, (str, os.PathLike)):
            raise ValidationError("'source_dir' must be a non-empty path string")
        raw = os.fspath(source_dir)
        if not isinstance(raw, str) or not raw or "\x00" in raw:
            raise ValidationError("'source_dir' must be a non-empty path string")
        try:
            root = allowed_root.resolve(strict=True)
        except OSError as exc:
            raise ValidationError("allowed source root does not exist") from exc
        if not root.is_dir():
            raise ValidationError("configured allowed source root is not a directory")
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            info = os.lstat(candidate)
        except OSError as exc:
            raise ValidationError("source_dir does not exist or is not accessible") from exc
        if stat.S_ISLNK(info.st_mode):
            raise ValidationError("source_dir must not be a symlink")
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise ValidationError("source_dir does not exist or is not accessible") from exc
        if not resolved.is_relative_to(root):
            raise ValidationError("source_dir must stay within the allowed source root")
        if not resolved.is_dir():
            raise ValidationError("source_dir must be a directory")

    def _service_for_call(self, source_dir: Any) -> Any:
        """Derive a default allowed root for an auto-created service if needed.

        Explicitly configured roots are always enforced. This mirrors the
        existing CLI's ``--workspace-dir`` behaviour: an operator pointing the
        worker at a local source copy may omit ``allowed_source_root`` and the
        source directory's parent becomes the allowed root.
        """
        if not self._auto_service or self._allowed_source_root is not None:
            return self.service
        raw = os.fspath(source_dir) if isinstance(source_dir, (str, os.PathLike)) else ""
        if not isinstance(raw, str) or not raw or "\x00" in raw:
            return self.service
        try:
            resolved = Path(raw).resolve(strict=True)
        except OSError:
            return self.service
        if not resolved.is_dir():
            return self.service
        from .service import ReviewRunnerService

        return ReviewRunnerService(
            runtime=self._runtime,
            podman=self._podman_path,
            image=self._image,
            allowed_source_root=resolved.parent,
        )

    def _runtime_kind(self) -> str:
        runtime = getattr(self.service, "runtime", None)
        kind = getattr(runtime, "runtime_kind", None)
        return str(kind) if isinstance(kind, str) and kind else RUNTIME_KIND

    def _runtime_failure_metadata(self) -> dict[str, Any]:
        runtime = getattr(self.service, "runtime", None)
        metadata: dict[str, Any] = {"runtime_kind": self._runtime_kind()}
        isolation = getattr(runtime, "isolation_kind", None)
        if isinstance(isolation, str) and isolation:
            metadata["isolation"] = isolation
        network_mode = getattr(runtime, "network_mode", None)
        if isinstance(network_mode, str) and network_mode:
            metadata["network"] = network_mode
        return metadata

    def _sanitize_client_message(self, value: Any) -> str:
        text = str(value)
        redact = getattr(self.client, "redact", None)
        if callable(redact):
            try:
                text = str(redact(text))
            except Exception:
                pass
        return sanitize_error_message(text, max_chars=MAX_ERROR_CHARS)

    def _success_summary(
        self, runner_result: Mapping[str, Any], payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        manifest = runner_result.get("source_manifest")
        manifest = manifest if isinstance(manifest, Mapping) else {}
        return {
            "status": payload.get("status"),
            "analyzer_version": payload.get("analyzer_version"),
            "exit_code": payload.get("exit_code"),
            "timed_out": payload.get("timed_out"),
            "duration_ms": payload.get("duration_ms"),
            "command": payload.get("command"),
            "observation_count": len(payload.get("observations") or [])
            if isinstance(payload.get("observations"), list)
            else 0,
            "contextual_note_count": len(payload.get("contextual_notes") or [])
            if isinstance(payload.get("contextual_notes"), list)
            else 0,
            "teaching_match_count": len(payload.get("teaching_matches") or [])
            if isinstance(payload.get("teaching_matches"), list)
            else 0,
            "source_file_count": manifest.get("file_count"),
            "source_total_bytes": manifest.get("total_bytes"),
            "source_manifest_digest": payload.get("source_manifest_digest"),
            "analysis_payload_bytes": analysis_payload_bytes(payload),
            "analysis_payload_truncated": bool(
                isinstance(payload.get("metadata"), Mapping)
                and payload["metadata"].get("payload_truncated")
            ),
        }

    def _failure_summary(
        self, error_type: str, message: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        return {
            "status": "failed",
            "analyzer_version": payload.get("analyzer_version", ANALYZER_VERSION),
            "error_type": error_type[:80],
            "message": message[:MAX_ERROR_CHARS],
            "analysis_payload_bytes": analysis_payload_bytes(payload),
            "analysis_payload_truncated": bool(
                isinstance(payload.get("metadata"), Mapping)
                and payload["metadata"].get("payload_truncated")
            ),
        }

    def analyze_review(
        self,
        review_ref: str | int,
        source_dir: str | os.PathLike[str],
        *,
        command: Sequence[str] = ("python3", "main.py"),
        timeout: float | None = None,
        static_findings: Sequence[Mapping[str, Any]] | None = None,
        age_profile: str | None = None,
    ) -> dict[str, Any]:
        review = self.client.get_review(review_ref)
        if not isinstance(review, Mapping):
            raise ReviewBridgeError(
                "Review bridge returned an invalid review payload.",
                code="invalid_response",
                transient=False,
            )
        action_type = review.get("action_type")
        if action_type not in SUPPORTED_REVIEW_ACTIONS:
            raise ReviewBridgeError(
                "Review action type is not supported by the analysis worker: "
                f"{action_type!r}.",
                code="unsupported_action",
                transient=False,
            )

        if isinstance(command, (str, bytes)):
            command_value: Any = command
        else:
            try:
                command_value = list(command)
            except TypeError:
                command_value = command

        request_payload: dict[str, Any] = {
            "source_dir": os.fspath(source_dir)
            if isinstance(source_dir, (str, os.PathLike))
            else source_dir,
            "command": command_value,
        }
        if timeout is not None:
            request_payload["timeout"] = timeout
        if static_findings is not None:
            request_payload["static_findings"] = (
                list(static_findings)
                if not isinstance(static_findings, (str, bytes))
                else static_findings
            )
        if age_profile is not None:
            request_payload["age_profile"] = age_profile

        failure_type = ""
        failure_message = ""
        runner_result: Mapping[str, Any] | None = None
        attachment: dict[str, Any]
        summary: dict[str, Any]
        try:
            effective_root = self._effective_allowed_root()
            if effective_root is not None:
                self._validate_source_dir(source_dir, effective_root)
            service = self._service_for_call(source_dir)
            raw_result = service.analyze(request_payload)
            if not isinstance(raw_result, Mapping):
                raise ValidationError("review runner service returned a non-object result")
            runner_result = raw_result
            attachment = build_analysis_payload(raw_result)
            summary = self._success_summary(raw_result, attachment)
        except Exception as exc:  # runner/bridge conversion failure -> failed evidence
            failure_type = type(exc).__name__[:80]
            failure_message = self._sanitize_client_message(exc) or "analysis failed"
            attachment = build_failed_analysis_payload(
                failure_message,
                error_type=failure_type,
                analyzer_version=ANALYZER_VERSION,
                metadata=self._runtime_failure_metadata(),
            )
            summary = self._failure_summary(
                failure_type, failure_message, attachment
            )

        attached_review = self.client.attach_analysis(review_ref, attachment)
        return {
            "review": attached_review,
            "analysis_payload": attachment,
            "runner_result_summary": summary,
        }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardian-review-worker",
        description=(
            "Run one Guardian review analysis from a local source directory copy "
            "and attach the bounded advisory result to the review through the "
            "workspace supervisor API."
        ),
    )
    parser.add_argument(
        "--server-url",
        default=os.environ.get("GUARDIAN_SUPERVISOR_SERVER_URL")
        or os.environ.get("GUARDIAN_REVIEW_WORKER_SERVER_URL"),
        help=(
            "Guardian server base URL (https, or loopback http for development). "
            "Defaults to GUARDIAN_SUPERVISOR_SERVER_URL."
        ),
    )
    parser.add_argument(
        "--workspace",
        default=os.environ.get("GUARDIAN_WORKSPACE_ID"),
        help="Workspace public id (ws_...). Defaults to GUARDIAN_WORKSPACE_ID.",
    )
    parser.add_argument(
        "--token-file",
        default=os.environ.get("GUARDIAN_WORKSPACE_TOKEN_FILE"),
        help=(
            "Path to a private mode-0600 workspace supervisor token file. "
            "Falls back to GUARDIAN_WORKSPACE_TOKEN_FILE or GUARDIAN_WORKSPACE_TOKEN."
        ),
    )
    parser.add_argument(
        "--review-id",
        required=True,
        help="Review id or request_id to fetch and attach analysis to.",
    )
    parser.add_argument(
        "--source-dir",
        required=True,
        help=(
            "Local copy of the project source directory to analyze. The server "
            "does not store source files for the worker."
        ),
    )
    parser.add_argument(
        "--command",
        default="python3 main.py",
        help="Allow-listed command as one shell-like string (default: 'python3 main.py').",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Analysis timeout in seconds (bounded 5..120 by the runner).",
    )
    parser.add_argument(
        "--podman",
        default=os.environ.get("GUARDIAN_REVIEW_WORKER_PODMAN", "podman"),
        help="Path to a rootless podman executable (or fake executable in tests).",
    )
    parser.add_argument(
        "--image",
        default=os.environ.get(
            "GUARDIAN_REVIEW_WORKER_IMAGE", DEFAULT_IMAGE
        ),
        help="Pre-loaded local container image reference (pull is disabled).",
    )
    parser.add_argument(
        "--allowed-source-root",
        default=None,
        help=(
            "Root directory source_dir must stay within. Defaults to the "
            "source directory's parent."
        ),
    )
    parser.add_argument(
        "--age-profile",
        choices=sorted(AGE_PROFILES),
        default=None,
        help=(
            "Optional age profile that enables conservative, advisory content "
            "checks (under8, eight12, teen). Omitted by default."
        ),
    )
    return parser


def _fail(message: str, *, code: int = 2, error: str = "validation_error", **extra: Any) -> int:
    payload = {"error": error, "message": message}
    payload.update(extra)
    print(json.dumps(payload, sort_keys=True), file=sys.stderr)
    return code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.server_url:
        return _fail("--server-url is required (or GUARDIAN_SUPERVISOR_SERVER_URL).")
    if not args.workspace:
        return _fail("--workspace is required (or GUARDIAN_WORKSPACE_ID).")

    try:
        token = resolve_workspace_token(token_file=args.token_file, env=os.environ)
    except ReviewBridgeError as exc:
        return _fail(
            sanitize_error_message(exc),
            code=2,
            error=exc.code or "invalid_token",
        )

    source_dir = Path(args.source_dir)
    allowed_root_value = args.allowed_source_root
    if allowed_root_value:
        try:
            allowed_root = Path(allowed_root_value).resolve(strict=True)
        except OSError:
            return _fail("--allowed-source-root is not accessible.", code=2)
        if not allowed_root.is_dir():
            return _fail("--allowed-source-root must be a directory.", code=2)
    else:
        try:
            resolved_source = source_dir.resolve(strict=True)
        except OSError:
            return _fail("--source-dir is not accessible.", code=2)
        if not resolved_source.is_dir():
            return _fail("--source-dir must be a directory.", code=2)
        allowed_root = resolved_source.parent

    try:
        command = shlex.split(args.command)
    except ValueError as exc:
        return _fail(f"--command is not valid: {exc}", code=2)
    if not command:
        return _fail("--command must not be empty.", code=2)

    if args.timeout is not None:
        if not math.isfinite(args.timeout):
            return _fail("--timeout must be finite.", code=2)

    try:
        client = SupervisorReviewClient(
            args.server_url, args.workspace, token
        )
    except ReviewBridgeError as exc:
        return _fail(
            sanitize_error_message(exc),
            code=2,
            error=exc.code or "invalid_config",
        )

    worker = ReviewAnalysisWorker(
        client,
        podman_path=args.podman,
        image=args.image,
        allowed_source_root=allowed_root,
    )
    try:
        result = worker.analyze_review(
            args.review_id,
            source_dir,
            command=command,
            timeout=args.timeout,
            age_profile=args.age_profile,
        )
    except ReviewBridgeError as exc:
        message = sanitize_error_message(exc, max_chars=500)
        redact = getattr(client, "redact", None)
        if callable(redact):
            message = sanitize_error_message(redact(message), max_chars=500)
        return _fail(
            message,
            code=1,
            error=exc.code or "bridge_error",
            status=exc.status,
            transient=exc.transient,
        )
    except Exception as exc:
        return _fail(
            sanitize_error_message(exc, max_chars=500),
            code=1,
            error="worker_error",
        )
    print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
