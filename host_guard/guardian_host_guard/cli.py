"""Command line interface for guardian_host_guard."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .errors import HostGuardError
from .hostguard import HostGuard, HostGuardConfig
from .identity import SubordinateIdAllocator


def _default_state_dir() -> str:
    configured = os.environ.get("GUARDIAN_HOST_GUARD_STATE_DIR")
    if configured:
        return configured
    return str(Path.home() / ".local" / "state" / "guardian-host-guard")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--state-dir", default=_default_state_dir())
    common.add_argument("--host-user", default=None)
    common.add_argument("--subuid-file", default="/etc/subuid")
    common.add_argument("--subgid-file", default="/etc/subgid")
    common.add_argument("--range-size", type=int, default=65536)
    common.add_argument("--backend", choices=("auto", "systemd", "cgroup"), default="auto")
    common.add_argument("--systemd-run", default="/usr/bin/systemd-run")
    common.add_argument("--systemctl", default="/usr/bin/systemctl")
    common.add_argument("--cgroup-root", default=None)
    common.add_argument("--cgroup-mount", default="/sys/fs/cgroup")

    parser = argparse.ArgumentParser(
        prog="python -m guardian_host_guard",
        description="Rootless per-workspace host identity and cgroup guard.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    status = subparsers.add_parser("status", parents=[common], help="Show guard status.")
    status.add_argument("--public-id", default=None)

    allocate = subparsers.add_parser(
        "allocate", parents=[common], help="Allocate a subordinate UID/GID identity."
    )
    allocate.add_argument("--public-id", required=True)

    release = subparsers.add_parser(
        "release", parents=[common], help="Release identity and clean up workspace scope."
    )
    release.add_argument("--public-id", required=True)

    prepare = subparsers.add_parser(
        "prepare", parents=[common], help="Prepare identity and cgroup/systemd scope."
    )
    prepare.add_argument("--public-id", required=True)
    prepare.add_argument("--cpu-cores", type=int, default=2)
    prepare.add_argument("--memory-mb", type=int, default=4096)
    prepare.add_argument("--pids", type=int, default=256)
    prepare.add_argument("--runtime-sec", type=int, default=None)
    prepare.add_argument("--session-minutes", type=int, default=None)
    return parser


def _config_from_args(args: argparse.Namespace) -> HostGuardConfig:
    return HostGuardConfig(
        state_dir=Path(args.state_dir),
        host_user=args.host_user,
        subuid_path=Path(args.subuid_file),
        subgid_path=Path(args.subgid_file),
        range_size=args.range_size,
        backend=args.backend,
        systemd_run_path=Path(args.systemd_run),
        systemctl_path=Path(args.systemctl),
        cgroup_root=Path(args.cgroup_root) if args.cgroup_root else None,
        cgroup_mount=Path(args.cgroup_mount),
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "allocate":
            allocator = SubordinateIdAllocator(
                args.state_dir,
                host_user=args.host_user,
                subuid_path=args.subuid_file,
                subgid_path=args.subgid_file,
                default_range_size=args.range_size,
            )
            payload = allocator.allocate(args.public_id).to_dict()
        elif args.command == "status":
            payload = HostGuard(_config_from_args(args)).status(args.public_id)
        elif args.command == "release":
            payload = HostGuard(_config_from_args(args)).cleanup(args.public_id)
        elif args.command == "prepare":
            quotas: dict[str, object] = {
                "cpu_cores": args.cpu_cores,
                "memory_mb": args.memory_mb,
                "pids": args.pids,
            }
            if args.runtime_sec is not None:
                quotas["runtime_sec"] = args.runtime_sec
            if args.session_minutes is not None:
                quotas["session_minutes"] = args.session_minutes
            payload = HostGuard(_config_from_args(args)).prepare(
                args.public_id, quotas
            )
        else:  # pragma: no cover - argparse enforces choices
            raise HostGuardError(f"Unknown command: {args.command}")
    except (HostGuardError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(payload, sort_keys=True, indent=2))
    return 0
