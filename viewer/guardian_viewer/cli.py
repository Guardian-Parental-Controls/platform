"""Command line entry point for the Guardian child viewer."""

from __future__ import annotations

import argparse
import sys

from .config import DISPLAY_PORT_ENV, ViewerConfig
from .errors import ViewerConfigError
from .server import ViewerServer


def build_parser():
    parser = argparse.ArgumentParser(
        prog='guardian-viewer',
        description='Run the narrow loopback child viewer for one Guardian Workspace.',
    )
    parser.add_argument('--supervisor-url', required=True, help='Guardian control-plane base URL')
    parser.add_argument('--workspace', required=True, help='Workspace public id (ws_...)')
    parser.add_argument('--token-file', required=True, help='Mode-600 file containing the workspace supervisor token')
    parser.add_argument('--bind', default='127.0.0.1', help='Loopback bind address (default 127.0.0.1; ::1 also allowed)')
    parser.add_argument('--port', type=int, default=5180, help='Loopback port (default 5180; 0 chooses a free port)')
    parser.add_argument('--timeout', type=float, default=15.0, help='Upstream timeout in seconds (1-120)')
    parser.add_argument(
        '--display-port',
        type=int,
        default=None,
        help=f'Loopback TCP port (1-65535) of the workspace RFB/VNC display endpoint; may also be set with {DISPLAY_PORT_ENV}',
    )
    parser.add_argument(
        '--display-idle-timeout',
        type=float,
        default=None,
        help='Close idle display connections after this many seconds (default 300)',
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        config = ViewerConfig.from_values(
            supervisor_url=args.supervisor_url,
            workspace=args.workspace,
            token_file=args.token_file,
            bind=args.bind,
            port=args.port,
            timeout=args.timeout,
            display_port=args.display_port,
            display_idle_timeout_seconds=args.display_idle_timeout,
        )
        server = ViewerServer(config)
    except ViewerConfigError as exc:
        print(f'guardian-viewer: {exc}', file=sys.stderr)
        return 2
    except OSError as exc:
        print(f'guardian-viewer: cannot bind loopback address: {exc}', file=sys.stderr)
        return 2
    print(f'Guardian viewer ready: {server.launch_url()}', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.httpd.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
