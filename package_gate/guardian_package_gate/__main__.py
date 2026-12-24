"""Local demo entry point. Real feeds/scanners are injected via the Python API
or the explicit adapter flags below; the optional JSON fixture feed and
FeedBasedScanner are clearly simulated. Without a configured scanner the gate
still fails closed with FailClosedScanner."""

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
from .scanners import ClamAVScanner, CompositeScanner, YaraScanner
from .server import PackageGateService
from .tuf import TufFeedProvider, TufRepository


def _parse_release_hashes(values) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in values or []:
        if "=" not in item:
            raise ValueError("--apt-release-sha256 must be KEY=HEX")
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError("--apt-release-sha256 must be KEY=HEX")
        result[key] = value.strip()
    return result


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
    parser.add_argument(
        "--tuf-repo",
        help="TUF repository directory or allowlisted http(s) base URL",
    )
    parser.add_argument("--tuf-target", default="advisories.json")
    parser.add_argument("--tuf-trusted-root", help="path to trusted root.json")
    parser.add_argument("--tuf-state", help="path for persistent TUF rollback state")
    parser.add_argument("--tuf-allow-private-http", action="store_true")
    parser.add_argument("--clamd-socket", help="clamd Unix socket path")
    parser.add_argument("--clamd-host", help="clamd TCP host")
    parser.add_argument("--clamd-port", type=int, help="clamd TCP port")
    parser.add_argument("--clamd-timeout", type=float, default=30.0)
    parser.add_argument("--yara-rules", help="trusted YARA rule file path")
    parser.add_argument("--yara-executable", default="yara")
    parser.add_argument("--yara-timeout", type=float, default=30.0)
    parser.add_argument("--apt-upstream-url", help="Debian-style apt repository base URL")
    parser.add_argument("--apt-distribution", action="append", default=[])
    parser.add_argument("--apt-architecture", action="append", default=[])
    parser.add_argument("--apt-component", action="append", default=[])
    parser.add_argument(
        "--apt-release-sha256",
        action="append",
        default=[],
        metavar="SUITE[/Release|/InRelease]=HEX",
        help="operator-provisioned trusted Release/InRelease sha256",
    )
    parser.add_argument("--apt-require-trusted-release", action="store_true")
    args = parser.parse_args(argv)

    if args.fixture_feed and args.tuf_repo:
        parser.error("--fixture-feed and --tuf-repo are mutually exclusive")

    feed_provider = EmptyFeedProvider()
    if args.tuf_repo:
        repository = TufRepository(
            args.tuf_repo,
            trusted_root=Path(args.tuf_trusted_root) if args.tuf_trusted_root else None,
            state_path=Path(args.tuf_state) if args.tuf_state else None,
            allow_private_http=args.tuf_allow_private_http or args.allow_private_upstreams,
        )
        feed_provider = TufFeedProvider(repository, args.tuf_target)
    elif args.fixture_feed:
        feed_provider = JsonFeedProvider(Path(args.fixture_feed))

    configured_scanners = []
    if args.clamd_socket or args.clamd_host or args.clamd_port is not None:
        if args.clamd_socket:
            configured_scanners.append(
                ClamAVScanner(
                    unix_socket=args.clamd_socket,
                    timeout=args.clamd_timeout,
                )
            )
        else:
            configured_scanners.append(
                ClamAVScanner(
                    host=args.clamd_host,
                    port=args.clamd_port,
                    timeout=args.clamd_timeout,
                )
            )
    if args.yara_rules:
        configured_scanners.append(
            YaraScanner(
                rules_path=args.yara_rules,
                executable=args.yara_executable,
                timeout=args.yara_timeout,
            )
        )
    if len(configured_scanners) > 1:
        scanner = CompositeScanner(configured_scanners)
    elif configured_scanners:
        scanner = configured_scanners[0]
    elif args.fixture_feed:
        scanner = FeedBasedScanner()
    else:
        scanner = FailClosedScanner()

    try:
        trusted_release_hashes = _parse_release_hashes(args.apt_release_sha256)
    except ValueError as exc:
        parser.error(str(exc))

    config = GateConfig(
        data_dir=Path(args.data_dir),
        pypi_simple_url=args.pypi_simple_url,
        npm_registry_url=args.npm_registry_url,
        allow_private_upstreams=args.allow_private_upstreams,
        allow_unscanned=not args.no_unscanned,
        host=args.host,
        port=args.port,
        apt_upstream_url=args.apt_upstream_url,
        apt_distributions=tuple(args.apt_distribution or ()),
        apt_architectures=tuple(args.apt_architecture or ("amd64",)),
        apt_components=tuple(args.apt_component or ("main",)),
        apt_trusted_release_sha256=trusted_release_hashes,
        apt_require_trusted_release=args.apt_require_trusted_release,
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
