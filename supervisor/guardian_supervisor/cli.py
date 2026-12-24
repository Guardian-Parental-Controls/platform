"""Command line entry point for the Guardian workspace supervisor."""

from __future__ import annotations

import argparse
import fcntl
import json
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from .config import SupervisorConfig
from .errors import ConfigError
from .supervisor import WorkspaceSupervisor


class ProcessLock:
    """Hold one supervisor instance per state directory."""

    def __init__(self, state_dir):
        self.path = Path(state_dir) / 'supervisor.lock'
        self._fd = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise ConfigError('Supervisor lock file must not be a symlink.')
        self._fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(self._fd)
            self._fd = None
            raise ConfigError('Another supervisor instance already holds this state directory lock.') from exc
        os.ftruncate(self._fd, 0)
        os.write(self._fd, f'{os.getpid()}\n'.encode('ascii'))
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None
        return False


def build_parser():
    parser = argparse.ArgumentParser(
        prog='guardian-workspace-supervisor',
        description='Rootless local supervisor for a Guardian child workspace.',
    )
    parser.add_argument('--server-url', help='Guardian control-plane URL (or GUARDIAN_SUPERVISOR_SERVER_URL).')
    parser.add_argument('--workspace', help='Workspace public id ws_... (or GUARDIAN_WORKSPACE_ID).')
    parser.add_argument('--token-file', help='Path to mode-0600 workspace token file.')
    parser.add_argument('--state-dir', help='Private supervisor state directory.')
    parser.add_argument('--workspaces-root', help='Root directory for workspace volumes.')
    parser.add_argument('--images-file', help='Signed local image catalogue JSON.')
    parser.add_argument('--image-trusted-keys', help='Trusted Ed25519 catalogue key map JSON.')
    parser.add_argument('--control-trusted-keys', help='Trusted control-plane Ed25519 bootstrap signing keys JSON.')
    parser.add_argument('--gateway-admin-url', help='Loopback workspace gateway admin URL.')
    parser.add_argument('--gateway-admin-token-file', help='Path to mode-0600 gateway admin token file.')
    parser.add_argument('--podman', help='Absolute path to Podman.')
    parser.add_argument('--poll-interval', help='Poll interval in seconds.')
    parser.add_argument('--supervisor-id', help='Supervisor host identifier.')
    parser.add_argument('--log-level', help='DEBUG, INFO, WARNING or ERROR.')
    parser.add_argument('--once', action='store_true', help='Run one reconciliation cycle and exit.')
    parser.add_argument('--preflight', action='store_true', help='Check host prerequisites, permissions, catalogue and gateway, print JSON and exit.')
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = SupervisorConfig.from_values(
            server_url=args.server_url,
            workspace_public_id=args.workspace,
            token_file=args.token_file,
            state_dir=args.state_dir,
            workspaces_root=args.workspaces_root,
            images_file=args.images_file,
            image_trusted_keys_file=args.image_trusted_keys,
            control_trusted_keys_file=args.control_trusted_keys,
            gateway_admin_url=args.gateway_admin_url,
            gateway_admin_token_file=args.gateway_admin_token_file,
            env=dict(os.environ, **{
                key: value for key, value in {
                    'GUARDIAN_SUPERVISOR_PODMAN': args.podman,
                    'GUARDIAN_SUPERVISOR_POLL_INTERVAL': args.poll_interval,
                    'GUARDIAN_SUPERVISOR_ID': args.supervisor_id,
                    'GUARDIAN_SUPERVISOR_LOG_LEVEL': args.log_level,
                }.items() if value is not None
            }),
        )
    except ConfigError as exc:
        print(f'Configuration error: {exc}', file=sys.stderr)
        return 2
    if args.preflight:
        from .preflight import run_preflight
        report = run_preflight(config)
        print(json.dumps(report, sort_keys=True))
        return 0 if report['ready'] else 1
    logging.basicConfig(
        level=getattr(logging, config.log_level),
        format='%(asctime)s %(levelname)s %(name)s: %(message)s',
    )
    logger = logging.getLogger('guardian_supervisor')
    try:
        with ProcessLock(config.state_dir):
            supervisor = WorkspaceSupervisor(config)
            if args.once:
                result = supervisor.tick()
                print(json.dumps(result, sort_keys=True))
                return 0
            stop_event = threading.Event()

            def request_stop(signum, frame):
                stop_event.set()

            signal.signal(signal.SIGTERM, request_stop)
            signal.signal(signal.SIGINT, request_stop)
            logger.info('Supervisor started for %s', config.workspace_public_id)
            supervisor.run_forever(stop_event=stop_event)
            logger.info('Supervisor stopped')
            return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        logger.error('Supervisor failed: %s', exc)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
