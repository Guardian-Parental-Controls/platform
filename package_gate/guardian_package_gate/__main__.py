"""Local demo entry point. Real feeds/scanners are injected via the Python API;
the optional JSON fixture feed is explicitly simulated."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

from .config import DEFAULT_NPM_REGISTRY_URL, DEFAULT_PYPI_SIMPLE_URL, GateConfig
from .gate import Gate
from .scanner import (
    EmptyFeedProvider,
    FailClosedScanner,
    FeedBasedScanner,
    JsonFeedProvider,
)
from .server import PackageGateService


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Guardian package gate (local)")
    parser.add_argument("--data-dir", required=True, help="state/cache directory")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--pypi-simple-url", default=DEFAULT_PYPI_SIMPLE_URL)
    parser.add_argument("--npm-registry-url", default=DEFAULT_NPM_REGISTRY_URL)
    parser.add_argument("--fixture-feed", help="explicit local simulated JSON feed")
    parser.add_argument("--allow-private-upstreams", action="store_true")
    parser.add_argument("--no-unscanned", action="store_true")
    args = parser.parse_args(argv)

    feed_provider = EmptyFeedProvider()
    scanner = FailClosedScanner()
    if args.fixture_feed:
        feed_provider = JsonFeedProvider(Path(args.fixture_feed))
        scanner = FeedBasedScanner()

    config = GateConfig(
        data_dir=Path(args.data_dir),
        pypi_simple_url=args.pypi_simple_url,
        npm_registry_url=args.npm_registry_url,
        allow_private_upstreams=args.allow_private_upstreams,
        allow_unscanned=not args.no_unscanned,
        host=args.host,
        port=args.port,
    )
    gate = Gate(config, feed_provider=feed_provider, scanner=scanner)
    service = PackageGateService(gate).start()
    print(f"Guardian package gate listening on {service.url}", flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        stop.wait()
    finally:
        service.stop()
        gate.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
