"""Command-line entry point for manual local review runs."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Sequence

from .contextual import ContextualNoteError
from .runner import ValidationError
from .runtime import DEFAULT_IMAGE, PodmanRuntime, RuntimeUnavailable, RuntimeValidationError
from .service import ReviewRunnerService


def _fail(message: str, *, code: int = 2, error: str = "validation_error") -> int:
    print(
        json.dumps({"error": error, "message": message}, sort_keys=True),
        file=sys.stderr,
    )
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardian-review-runner",
        description=(
            "Run one disposable dynamic analysis request using a rootless Podman "
            "prototype runtime. Code is never executed on the host."
        ),
    )
    parser.add_argument(
        "--request-file",
        required=True,
        help="Path to a JSON request payload ('-' reads from stdin).",
    )
    parser.add_argument(
        "--workspace-dir",
        help="Project directory to analyze; sets source_dir in the request.",
    )
    parser.add_argument(
        "--allowed-root",
        help="Root directory that source_dir must stay within.",
    )
    parser.add_argument(
        "--podman",
        default="podman",
        help="Path to a rootless podman executable (or fake executable in tests).",
    )
    parser.add_argument(
        "--image",
        default=DEFAULT_IMAGE,
        help="Local container image reference (pull is disabled).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Override request timeout in seconds (bounded 5..120).",
    )
    return parser


def _load_request(path: str) -> Any:
    if path == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(path).read_text(encoding="utf-8")
    return json.loads(raw)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        payload = _load_request(args.request_file)
    except (OSError, UnicodeDecodeError) as exc:
        return _fail(f"could not read request file: {exc}", code=2)
    except json.JSONDecodeError as exc:
        return _fail(f"request file is not valid JSON: {exc}", code=2)
    if not isinstance(payload, dict):
        return _fail("request payload must be a JSON object", code=2)

    allowed_root: Path | None = None
    if args.workspace_dir:
        if payload.get("files") is not None:
            return _fail("--workspace-dir cannot be combined with 'files' in the request")
        workspace = Path(args.workspace_dir)
        try:
            resolved_workspace = workspace.resolve(strict=True)
        except OSError as exc:
            return _fail(f"workspace directory is not accessible: {exc}", code=2)
        if not resolved_workspace.is_dir():
            return _fail("--workspace-dir must be a directory", code=2)
        if workspace.is_symlink():
            return _fail("--workspace-dir must not be a symlink", code=2)
        payload["source_dir"] = str(resolved_workspace)
        allowed_root = resolved_workspace.parent
    if args.allowed_root:
        try:
            allowed_root = Path(args.allowed_root).resolve(strict=True)
        except OSError as exc:
            return _fail(f"allowed root is not accessible: {exc}", code=2)
    elif allowed_root is None:
        source_dir = payload.get("source_dir")
        if isinstance(source_dir, str) and source_dir and "\x00" not in source_dir:
            try:
                candidate = Path(source_dir).resolve(strict=True)
                allowed_root = candidate.parent
            except OSError:
                allowed_root = None
    if args.timeout is not None:
        if not math.isfinite(args.timeout):
            return _fail("--timeout must be finite", code=2)
        payload["timeout"] = args.timeout

    runtime = PodmanRuntime(podman=args.podman, image=args.image)
    service = ReviewRunnerService(runtime=runtime, allowed_source_root=allowed_root)
    try:
        result = service.analyze(payload)
    except ValidationError as exc:
        return _fail(str(exc), code=2)
    except (RuntimeUnavailable, RuntimeValidationError) as exc:
        return _fail(str(exc), code=3, error="runtime_unavailable")
    except ContextualNoteError as exc:
        return _fail(str(exc), code=3, error="context_error")
    print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
