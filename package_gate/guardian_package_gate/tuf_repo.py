"""Small CLI/helper to generate a signed local TUF repository fixture.

Usage::

    python -m guardian_package_gate.tuf_repo \
        --directory /tmp/tuf-repo \
        --target advisories.json=fixtures/advisories.json \
        --expires-days 365

The generated repository uses fresh Ed25519 keys. This helper is intended for
tests, demos and operator bootstrapping; production deployments should
provision their trusted root out-of-band and keep signing keys offline.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .errors import GateError
from .tuf import write_tuf_repository


def generate_repository(
    directory: Path,
    target_files: dict[str, Path],
    *,
    expires_days: int = 365,
    consistent_snapshot: bool = False,
) -> dict:
    targets: dict[str, bytes] = {}
    for name, path in target_files.items():
        targets[name] = Path(path).read_bytes()
    result = write_tuf_repository(
        directory,
        targets,
        expires_days=expires_days,
        consistent_snapshot=consistent_snapshot,
    )
    return {
        "directory": str(result["directory"]),
        "targets": sorted(targets),
        "root_keyids": [key.keyid for key in result["keys"]["root"]],
        "timestamp_keyids": [key.keyid for key in result["keys"]["timestamp"]],
        "snapshot_keyids": [key.keyid for key in result["keys"]["snapshot"]],
        "targets_keyids": [key.keyid for key in result["keys"]["targets"]],
        "versions": {
            "root": result["root_version"],
            "metadata": result["metadata_version"],
        },
        "consistent_snapshot": consistent_snapshot,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardian-package-gate-tuf-repo",
        description="Generate a signed local TUF repository fixture (Ed25519).",
    )
    parser.add_argument("--directory", required=True)
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        metavar="NAME=PATH",
        help="target name (e.g. advisories.json) and local file path",
    )
    parser.add_argument("--expires-days", type=int, default=365)
    parser.add_argument("--consistent-snapshot", action="store_true")
    args = parser.parse_args(argv)
    target_files: dict[str, Path] = {}
    try:
        for item in args.target:
            if "=" not in item:
                raise GateError("--target must be NAME=PATH")
            name, raw_path = item.split("=", 1)
            if not name or not raw_path:
                raise GateError("--target must be NAME=PATH")
            target_files[name] = Path(raw_path)
        result = generate_repository(
            Path(args.directory),
            target_files,
            expires_days=args.expires_days,
            consistent_snapshot=args.consistent_snapshot,
        )
    except (GateError, OSError) as exc:
        print(json.dumps({"success": False, "message": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps({"success": True, **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
