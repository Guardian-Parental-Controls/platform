"""Orchestration for one disposable dynamic analysis job.

This module coordinates snapshotting, runtime preparation/execution, bounded
output capture, deterministic observations, filesystem diffs, and contextual
notes. It never executes submitted code on the host.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping

from .analyzers import (
    AgeProfileError,
    normalize_age_profile,
    run_analyzers,
)
from .contextual import (
    ContextualExplainer,
    DISCLAIMER,
    normalize_static_findings,
)
from .runtime import (
    RUNTIME_KIND,
    ContainerLimits,
    DisposableRuntime,
    RuntimeJob,
    RuntimeResult,
    RuntimeValidationError,
)
from .snapshot import (
    SnapshotError,
    SnapshotLimits,
    build_manifest,
    copy_regular_tree,
    diff_manifests,
    normalize_rel_path,
    read_snapshot_texts,
    snapshot_from_files,
)

ANALYZER_NAME = "guardian-review-runner"
ANALYZER_VERSION = "0.2.0"

DEFAULT_TIMEOUT_SECONDS = 15.0
MIN_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 120.0
DEFAULT_STDOUT_LIMIT = 65_536
DEFAULT_STDERR_LIMIT = 65_536
MAX_STATIC_FINDINGS = 200
MAX_DIFF_OBSERVATIONS = 100
MAX_NETWORK_INDICATORS = 12

ALLOWED_INTERPRETERS = frozenset({"python3"})
ALLOWED_PAYLOAD_KEYS = frozenset(
    {
        "files",
        "source_dir",
        "command",
        "timeout",
        "limits",
        "static_findings",
        "age_profile",
    }
)
ALLOWED_LIMIT_KEYS = frozenset({"max_files", "max_file_bytes", "max_total_bytes"})

_ARG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/-]{0,127}$")

_NETWORK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("url_reference", re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)),
    (
        "network_library_reference",
        re.compile(
            r"(?:\bimport\s+(?:socket|urllib|requests|http\.client|ftplib|smtplib)\b|"
            r"\bsocket\.socket\b|\burllib\.request\b|"
            r"\brequests\.(?:get|post|put|delete|head|request)\b|"
            r"\b(?:curl|wget|nslookup|dig|telnet)\s+\S|\bnc\s+-\w)",
            re.IGNORECASE,
        ),
    ),
    (
        "network_error_wording",
        re.compile(
            r"(?:network is unreachable|temporary failure in name resolution|"
            r"could not resolve host|connection refused|name or service not known|"
            r"failed to establish a new connection|max retries exceeded|"
            r"\[errno 101\]|\[errno -3\])",
            re.IGNORECASE,
        ),
    ),
)


class ValidationError(ValueError):
    """Raised when an analysis request payload or configuration is invalid."""


def _positive_int(value: Any, name: str, *, maximum: int | None = None) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValidationError(f"{name} must be a positive integer")
    if maximum is not None and value > maximum:
        raise ValidationError(f"{name} must not exceed {maximum}")
    return value


def validate_command(command: Any) -> tuple[str, ...]:
    """Allow only ``python3 <relative script.py> [plain args...]``."""
    if isinstance(command, (str, bytes)) or not isinstance(command, (list, tuple)):
        raise ValidationError("command must be a JSON array of arguments, not a string")
    args = tuple(command)
    if len(args) < 2 or len(args) > 8:
        raise ValidationError("command must contain an interpreter and a script path")
    for arg in args:
        if not isinstance(arg, str) or not arg or len(arg) > 240:
            raise ValidationError("command arguments must be short non-empty strings")
        if "\x00" in arg or "\n" in arg or "\r" in arg:
            raise ValidationError("command arguments must not contain control characters")
    interpreter = args[0]
    if interpreter not in ALLOWED_INTERPRETERS:
        raise ValidationError(
            "command interpreter is not allowed; only 'python3' is supported"
        )
    script = args[1]
    if script.startswith("-"):
        raise ValidationError("script path must not start with '-'")
    if not script.endswith(".py"):
        raise ValidationError("script path must end with '.py'")
    try:
        normalized_script = normalize_rel_path(script)
    except SnapshotError as exc:
        raise ValidationError(f"invalid script path: {exc}") from exc
    if normalized_script != script:
        raise ValidationError("script path must already be normalized")
    if normalized_script.count("/") + 1 > 16:
        raise ValidationError("script path is too deeply nested")
    for extra in args[2:]:
        if extra.startswith("-"):
            raise ValidationError("script arguments must not start with '-'")
        if not _ARG_RE.fullmatch(extra) or ".." in extra.split("/"):
            raise ValidationError("script argument contains unsupported characters")
    return (interpreter, normalized_script, *args[2:])


def _validate_payload(
    payload: Any,
    *,
    allowed_source_root: Path | None,
    server_limits: SnapshotLimits,
    default_timeout: float,
) -> dict[str, Any]:
    if not isinstance(payload, Mapping):
        raise ValidationError("request payload must be a JSON object")
    unknown = set(payload.keys()) - ALLOWED_PAYLOAD_KEYS
    if unknown:
        raise ValidationError(
            "unsupported request field(s): " + ", ".join(sorted(str(k) for k in unknown))
        )
    has_files = "files" in payload and payload["files"] is not None
    has_source = "source_dir" in payload and payload["source_dir"] is not None
    if has_files == has_source:
        raise ValidationError("provide exactly one of 'files' or 'source_dir'")

    limits = SnapshotLimits(
        max_files=server_limits.max_files,
        max_file_bytes=server_limits.max_file_bytes,
        max_total_bytes=server_limits.max_total_bytes,
        max_path_length=server_limits.max_path_length,
        max_depth=server_limits.max_depth,
    )
    if "limits" in payload and payload["limits"] is not None:
        raw_limits = payload["limits"]
        if not isinstance(raw_limits, Mapping):
            raise ValidationError("'limits' must be an object")
        unknown_limits = set(raw_limits.keys()) - ALLOWED_LIMIT_KEYS
        if unknown_limits:
            raise ValidationError(
                "unsupported limits field(s): "
                + ", ".join(sorted(str(k) for k in unknown_limits))
            )
        limit_values = {
            "max_files": limits.max_files,
            "max_file_bytes": limits.max_file_bytes,
            "max_total_bytes": limits.max_total_bytes,
        }
        for key in ALLOWED_LIMIT_KEYS:
            if key in raw_limits:
                value = _positive_int(raw_limits[key], f"limits.{key}")
                if value > limit_values[key]:
                    raise ValidationError(
                        f"limits.{key} must not exceed server maximum {limit_values[key]}"
                    )
                limit_values[key] = value
        limits = SnapshotLimits(
            max_files=limit_values["max_files"],
            max_file_bytes=limit_values["max_file_bytes"],
            max_total_bytes=limit_values["max_total_bytes"],
            max_path_length=server_limits.max_path_length,
            max_depth=server_limits.max_depth,
        )

    files: list[Mapping[str, Any]] | None = None
    source_path: Path | None = None
    if has_files:
        raw_files = payload["files"]
        if not isinstance(raw_files, list):
            raise ValidationError("'files' must be a list")
        if not raw_files:
            raise ValidationError("'files' must contain at least one file")
        if len(raw_files) > limits.max_files:
            raise ValidationError(
                f"too many files in request (limit {limits.max_files})"
            )
        seen: set[str] = set()
        total = 0
        for index, item in enumerate(raw_files):
            if not isinstance(item, Mapping):
                raise ValidationError(f"files[{index}] must be an object")
            if set(item.keys()) - {"path", "content"}:
                raise ValidationError(f"files[{index}] has unsupported fields")
            try:
                rel_path = normalize_rel_path(
                    item.get("path"), max_path_length=limits.max_path_length
                )
            except SnapshotError as exc:
                raise ValidationError(f"files[{index}] path invalid: {exc}") from exc
            if rel_path.count("/") + 1 > limits.max_depth:
                raise ValidationError(f"files[{index}] path exceeds maximum depth")
            if rel_path in seen:
                raise ValidationError(f"duplicate file path '{rel_path}'")
            seen.add(rel_path)
            content = item.get("content")
            if isinstance(content, str):
                size = len(content.encode("utf-8"))
            elif isinstance(content, (bytes, bytearray)):
                size = len(content)
            else:
                raise ValidationError(f"files[{index}].content must be a string")
            if size > limits.max_file_bytes:
                raise ValidationError(
                    f"file '{rel_path}' exceeds per-file byte limit {limits.max_file_bytes}"
                )
            total += size
            if total > limits.max_total_bytes:
                raise ValidationError(
                    f"total request bytes exceed limit {limits.max_total_bytes}"
                )
        files = raw_files
    else:
        raw_source = payload["source_dir"]
        if not isinstance(raw_source, str) or not raw_source or "\x00" in raw_source:
            raise ValidationError("'source_dir' must be a non-empty path string")
        if allowed_source_root is None:
            raise ValidationError(
                "source_dir mode is disabled: no allowed source root is configured"
            )
        root = Path(allowed_source_root).resolve(strict=True)
        if not root.is_dir():
            raise ValidationError("configured allowed source root is not a directory")
        candidate = Path(raw_source)
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise ValidationError("source_dir does not exist or is not accessible") from exc
        if not resolved.is_relative_to(root):
            raise ValidationError("source_dir must stay within the allowed source root")
        if not resolved.is_dir():
            raise ValidationError("source_dir must be a directory")
        since = os.lstat(candidate)
        if stat.S_ISLNK(since.st_mode):
            raise ValidationError("source_dir must not be a symlink")
        source_path = candidate

    if "command" in payload and payload["command"] is not None:
        command = validate_command(payload["command"])
    else:
        command = validate_command(["python3", "main.py"])

    raw_timeout = payload.get("timeout", default_timeout)
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
        raise ValidationError("'timeout' must be a number of seconds")
    timeout = float(raw_timeout)
    if not math.isfinite(timeout):
        raise ValidationError("'timeout' must be finite")
    if not MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ValidationError(
            f"'timeout' must be between {MIN_TIMEOUT_SECONDS:g} and "
            f"{MAX_TIMEOUT_SECONDS:g} seconds"
        )

    static_findings: list[Mapping[str, Any]] = []
    if "static_findings" in payload and payload["static_findings"] is not None:
        raw_findings = payload["static_findings"]
        if not isinstance(raw_findings, list):
            raise ValidationError("'static_findings' must be a list")
        if len(raw_findings) > MAX_STATIC_FINDINGS:
            raise ValidationError(
                f"'static_findings' exceeds limit of {MAX_STATIC_FINDINGS}"
            )
        for index, finding in enumerate(raw_findings):
            if not isinstance(finding, Mapping):
                raise ValidationError(f"static_findings[{index}] must be an object")
        static_findings = raw_findings

    try:
        age_profile = normalize_age_profile(payload.get("age_profile"))
    except AgeProfileError as exc:
        raise ValidationError(str(exc)) from exc

    return {
        "mode": "files" if files is not None else "source_dir",
        "files": files,
        "source_path": source_path,
        "command": command,
        "timeout": timeout,
        "limits": limits,
        "static_findings": static_findings,
        "age_profile": age_profile,
    }


def _safe_manifest(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        return build_manifest(path), None
    except (SnapshotError, OSError) as exc:
        return None, str(exc)


def _empty_diff() -> dict[str, list[dict[str, Any]]]:
    return {"created": [], "modified": [], "deleted": []}


def _line_excerpt(line: str, limit: int = 180) -> str:
    cleaned = line.strip().replace("\x00", "")
    if len(cleaned) > limit:
        return cleaned[: limit - 1] + "…"
    return cleaned


def _scan_network_indicators(stream: str, text: str) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for label, regex in _NETWORK_PATTERNS:
            if regex.search(line):
                hits.append((label, line_no, _line_excerpt(line)))
                break
    return hits


class _ObservationBuilder:
    def __init__(self) -> None:
        self._items: list[dict[str, Any]] = []

    def add(
        self,
        kind: str,
        severity: str,
        message: str,
        evidence: list[dict[str, Any]] | None = None,
    ) -> None:
        self._items.append(
            {
                "id": f"obs-{len(self._items) + 1:04d}",
                "kind": kind,
                "severity": severity,
                "message": message,
                "evidence": evidence or [],
            }
        )

    def build(self) -> list[dict[str, Any]]:
        return self._items


def _build_observations(
    runtime_result: RuntimeResult,
    workspace_diff: dict[str, list[dict[str, Any]]],
    output_diff: dict[str, list[dict[str, Any]]],
    diff_errors: list[str],
    timeout_seconds: float,
    analyzer_findings: Iterable[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    obs = _ObservationBuilder()
    if getattr(runtime_result, "network_mode", None) == "review_only_restricted_user_net_sinkhole_only":
        obs.add(
            "network_policy",
            "warning",
            "Network is restricted to the opt-in synthetic review sinkhole over a "
            "QEMU user-mode network (restrict=on with a single guestfwd forward to "
            "host loopback); no external or real internet reachability is configured. "
            "This is a review-only fixture, not general network access.",
        )
    else:
        obs.add(
            "network_policy",
            "info",
            "Network is disabled by construction: the container was started with "
            "--network=none, so no inbound or outbound network traffic was available.",
        )

    indicator_count = 0
    for stream_name, text in (("stdout", runtime_result.stdout), ("stderr", runtime_result.stderr)):
        for label, line_no, excerpt in _scan_network_indicators(stream_name, text):
            if indicator_count >= MAX_NETWORK_INDICATORS:
                break
            indicator_count += 1
            obs.add(
                "network_indicator",
                "info",
                f"Output contains network-related wording indicator ({label}); "
                "the runtime had no network interface, so this does not show that a "
                "connection occurred.",
                [
                    {
                        "source": stream_name,
                        "line": line_no,
                        "excerpt": excerpt,
                    }
                ],
            )
        if indicator_count >= MAX_NETWORK_INDICATORS:
            break

    if runtime_result.timed_out:
        obs.add(
            "timeout",
            "warning",
            f"The analysis command exceeded the {timeout_seconds:g}s timeout and was terminated.",
        )
    elif runtime_result.exit_code not in (0, None):
        evidence: list[dict[str, Any]] = []
        for line_no in range(len(runtime_result.stderr.splitlines()), 0, -1):
            line = runtime_result.stderr.splitlines()[line_no - 1]
            if line.strip():
                evidence.append(
                    {"source": "stderr", "line": line_no, "excerpt": _line_excerpt(line)}
                )
                break
        obs.add(
            "nonzero_exit",
            "warning",
            f"The analysis command exited with status {runtime_result.exit_code}.",
            evidence,
        )

    if runtime_result.stdout_truncated or runtime_result.stderr_truncated:
        streams = [
            name
            for name, truncated in (
                ("stdout", runtime_result.stdout_truncated),
                ("stderr", runtime_result.stderr_truncated),
            )
            if truncated
        ]
        obs.add(
            "output_truncated",
            "info",
            "Captured output was truncated for: " + ", ".join(streams) + ".",
        )

    diff_observation_count = 0
    for volume, diff in (("workspace", workspace_diff), ("output", output_diff)):
        for action, kind in (
            ("created", "file_created"),
            ("modified", "file_modified"),
            ("deleted", "file_deleted"),
        ):
            for entry in diff.get(action, []):
                if diff_observation_count >= MAX_DIFF_OBSERVATIONS:
                    break
                diff_observation_count += 1
                path = str(entry.get("path", ""))
                size = entry.get("size")
                digest = str(entry.get("sha256", ""))
                excerpt = f"{volume}:{path} ({size} bytes, sha256={digest})"
                if action == "modified":
                    excerpt += f" previous_sha256={entry.get('previous_sha256', '')}"
                obs.add(
                    kind,
                    "info",
                    f"A file in the disposable {volume} volume was {action} during the run.",
                    [
                        {
                            "source": f"filesystem_diff:{volume}",
                            "line": None,
                            "excerpt": excerpt,
                        }
                    ],
                )

    for error in diff_errors:
        obs.add(
            "diff_error",
            "warning",
            "The post-run filesystem comparison could not be completed; "
            "the disposable workspace may contain unsupported files.",
            [{"source": "filesystem_diff", "line": None, "excerpt": _line_excerpt(error)}],
        )

    for finding in analyzer_findings or ():
        if not isinstance(finding, Mapping):
            continue
        kind = str(finding.get("kind") or "analyzer_indicator")[:60]
        severity = str(finding.get("severity") or "info")[:40]
        message = str(finding.get("message") or "Analyzer recorded an observation.")[:1000]
        raw_evidence = finding.get("evidence")
        evidence: list[dict[str, Any]] = []
        if isinstance(raw_evidence, Iterable) and not isinstance(raw_evidence, (str, bytes)):
            for entry in list(raw_evidence)[:8]:
                if not isinstance(entry, Mapping):
                    continue
                line = entry.get("line")
                evidence.append(
                    {
                        "source": str(entry.get("source") or "analyzer")[:60],
                        "line": line if isinstance(line, int) and not isinstance(line, bool) else None,
                        "excerpt": _line_excerpt(str(entry.get("excerpt") or "")),
                    }
                )
        obs.add(kind, severity, message, evidence)
    return obs.build()


def run_analysis(
    payload: Mapping[str, Any],
    *,
    runtime: DisposableRuntime,
    allowed_source_root: str | os.PathLike[str] | None = None,
    limits: SnapshotLimits | None = None,
    default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
    stdout_limit: int = DEFAULT_STDOUT_LIMIT,
    stderr_limit: int = DEFAULT_STDERR_LIMIT,
    explainer: ContextualExplainer | None = None,
) -> dict[str, Any]:
    """Validate and execute one analysis job without running code on the host."""
    server_limits = limits or SnapshotLimits()
    server_limits.validate()
    for name, value, upper in (
        ("stdout_limit", stdout_limit, 1_048_576),
        ("stderr_limit", stderr_limit, 1_048_576),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= upper:
            raise ValidationError(f"{name} must be between 1 and {upper}")
    if isinstance(default_timeout, bool) or not isinstance(default_timeout, (int, float)):
        raise ValidationError("default_timeout must be a number")
    if not MIN_TIMEOUT_SECONDS <= float(default_timeout) <= MAX_TIMEOUT_SECONDS:
        raise ValidationError("default_timeout is outside configured bounds")

    allowed_root = Path(allowed_source_root) if allowed_source_root is not None else None
    if allowed_root is not None and not allowed_root.exists():
        raise ValidationError("allowed source root does not exist")
    request = _validate_payload(
        payload,
        allowed_source_root=allowed_root,
        server_limits=server_limits,
        default_timeout=float(default_timeout),
    )
    explainer = explainer or ContextualExplainer()

    staging_root = Path(tempfile.mkdtemp(prefix="guardian-review-staging-"))
    try:
        try:
            os.chmod(staging_root, 0o700)
        except OSError:
            pass
        project_dir = staging_root / "project"
        try:
            if request["mode"] == "files":
                source_manifest = snapshot_from_files(
                    project_dir, request["files"], limits=request["limits"]
                )
            else:
                source_manifest = copy_regular_tree(
                    request["source_path"], project_dir, limits=request["limits"]
                )
        except SnapshotError as exc:
            raise ValidationError(f"project snapshot rejected: {exc}") from exc

        source_texts = read_snapshot_texts(
            project_dir,
            max_files=request["limits"].max_files,
            max_bytes_total=request["limits"].max_total_bytes,
            max_file_bytes=request["limits"].max_file_bytes,
        )
        job = RuntimeJob(
            command=request["command"],
            timeout_seconds=request["timeout"],
            limits=ContainerLimits(),
        )
        with runtime.prepare(job, project_dir) as prepared:
            before_workspace = prepared.source_manifest
            before_output = build_manifest(prepared.output)
            runtime_result = runtime.run(
                job,
                prepared,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
            )

            after_workspace, workspace_error = _safe_manifest(prepared.workspace)
            after_output, output_error = _safe_manifest(prepared.output)
            diff_errors: list[str] = []
            if workspace_error:
                diff_errors.append(f"workspace: {workspace_error}")
                workspace_diff = _empty_diff()
            else:
                assert after_workspace is not None
                workspace_diff = diff_manifests(before_workspace, after_workspace)
            if output_error:
                diff_errors.append(f"output: {output_error}")
                output_diff = _empty_diff()
            else:
                assert after_output is not None
                output_diff = diff_manifests(before_output, after_output)

            analyzer_findings = run_analyzers(
                runtime_result=runtime_result,
                workspace_diff=workspace_diff,
                output_diff=output_diff,
                source_manifest=before_workspace,
                project_files=source_texts,
                age_profile=request["age_profile"],
            )
            observations = _build_observations(
                runtime_result,
                workspace_diff,
                output_diff,
                diff_errors,
                request["timeout"],
                analyzer_findings,
            )

        contextual = explainer.explain(
            static_findings=request["static_findings"],
            observations=observations,
            project_files=source_texts,
        )
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)

    runtime_kind = getattr(runtime_result, "runtime_kind", RUNTIME_KIND)
    isolation_kind = (
        getattr(runtime_result, "isolation_kind", None)
        or getattr(runtime, "isolation_kind", None)
        or "os_level_rootless_container_prototype_not_vm"
    )
    network_mode = (
        getattr(runtime_result, "network_mode", None)
        or getattr(runtime, "network_mode", None)
        or "disabled_by_construction"
    )
    return {
        "analyzer": {
            "name": ANALYZER_NAME,
            "version": ANALYZER_VERSION,
            "runtime_kind": runtime_kind,
        },
        "analyzer_version": ANALYZER_VERSION,
        "status": "timed_out" if runtime_result.timed_out else "completed",
        "exit_code": runtime_result.exit_code,
        "timed_out": runtime_result.timed_out,
        "timed_out_phase": runtime_result.timed_out_phase,
        "duration_ms": runtime_result.duration_ms,
        "command": list(request["command"]),
        "timeout_seconds": request["timeout"],
        "age_profile": request["age_profile"],
        "stdout": runtime_result.stdout,
        "stderr": runtime_result.stderr,
        "stdout_truncated": runtime_result.stdout_truncated,
        "stderr_truncated": runtime_result.stderr_truncated,
        "source_manifest": source_manifest,
        "filesystem_diff": {
            "workspace": workspace_diff,
            "output": output_diff,
            "errors": diff_errors,
        },
        "observations": observations,
        "contextual_notes": contextual["contextual_notes"],
        "teaching_matches": contextual["teaching_matches"],
        "contextual_provider": contextual["provider"],
        "disclaimer": contextual["disclaimer"] or DISCLAIMER,
        "metadata": {
            "runtime_kind": runtime_kind,
            "container_name": getattr(runtime_result, "container_name", ""),
            "network": network_mode,
            "host_execution": False,
            "isolation": isolation_kind,
            "age_profile": request["age_profile"],
        },
    }
