"""CLI entry point: ``python -m guardian_registry_mirror --config file.json``."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

from .config import load_config
from .errors import ConfigError
from .mirror import RegistryMirror
from .server import MirrorService, VERSION


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardian-registry-mirror",
        description="Guardian pull-through OCI/Docker registry mirror (loopback)",
    )
    parser.add_argument("--config", required=True, help="path to mirror config JSON")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    try:
        config = load_config(Path(args.config))
        mirror = RegistryMirror(config)
    except ConfigError as exc:
        print(f"configuration error: {exc.message}", file=sys.stderr)
        return 2
    service = MirrorService(mirror).start()
    print(f"Guardian registry mirror listening on {service.url}", flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        while not stop.wait(1.0):
            pass
    finally:
        service.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
