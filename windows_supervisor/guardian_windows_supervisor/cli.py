"""Command line entry point for the Guardian Windows workspace supervisor."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading

from .config import BACKENDS, WindowsSupervisorConfig
from .errors import ConfigError
from .pathutil import local_path_or_none
from .supervisor import WorkspaceSupervisor


class ProcessLock:
    """Hold one supervisor instance per state directory using portable locking."""

    def __init__(self, state_dir):
        local = local_path_or_none(state_dir)
        if local is None:
            raise ConfigError('state_dir must be a local host path to acquire the supervisor lock.')
        self.path = local / 'supervisor.lock'
        self._fd = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise ConfigError('Supervisor lock file must not be a symlink.')
        self._fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if os.name == 'nt':
                import msvcrt  # noqa: PLC0415 - Windows-only import kept lazy
                if os.fstat(self._fd).st_size == 0:
                    os.write(self._fd, b'\0')
                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl  # noqa: PLC0415 - POSIX-only import kept lazy
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError) as exc:
            try:
                os.close(self._fd)
            finally:
                self._fd = None
            raise ConfigError('Another supervisor instance already holds this state directory lock.') from exc
        os.ftruncate(self._fd, 0)
        os.write(self._fd, f'{os.getpid()}\n'.encode('ascii'))
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fd is not None:
            try:
                if os.name == 'nt':
                    import msvcrt  # noqa: PLC0415
                    os.lseek(self._fd, 0, os.SEEK_SET)
                    try:
                        msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                else:
                    import fcntl  # noqa: PLC0415
                    try:
                        fcntl.flock(self._fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
            finally:
                os.close(self._fd)
                self._fd = None
        return False


def build_parser():
    parser = argparse.ArgumentParser(
        prog='guardian-windows-supervisor',
        description='Windows local supervisor for a Guardian child workspace using Hyper-V or hardened WSL2.',
    )
    parser.add_argument('--server-url', help='Guardian control-plane URL (or GUARDIAN_WINDOWS_SUPERVISOR_SERVER_URL).')
    parser.add_argument('--workspace', help='Workspace public id ws_... (or GUARDIAN_WINDOWS_SUPERVISOR_WORKSPACE).')
    parser.add_argument('--token-file', help='Path to mode-0600 workspace token file.')
    parser.add_argument('--state-dir', help='Private supervisor state directory.')
    parser.add_argument('--workspaces-root', help='Root directory for managed workspace volumes.')
    parser.add_argument('--backend', choices=BACKENDS, help='Workspace backend: hyperv or wsl2.')
    parser.add_argument('--wsl-distro', help='WSL2 distribution name (required for wsl2).')
    parser.add_argument('--vm-image', help='Base .vhdx image path (required for hyperv).')
    parser.add_argument(
        '--hyperv-switch',
        help='Must be empty; the fixed Hyper-V boundary never connects a network switch.',
    )
    parser.add_argument('--images-file', help='Signed local image catalogue JSON for WSL2.')
    parser.add_argument('--image-trusted-keys', help='Trusted Ed25519 catalogue key map JSON.')
    parser.add_argument('--control-trusted-keys', help='Trusted control-plane Ed25519 bootstrap signing keys JSON.')
    parser.add_argument('--wsl-podman', help='Absolute Podman path inside the WSL2 distribution.')
    parser.add_argument('--poll-interval', help='Poll interval in seconds.')
    parser.add_argument('--supervisor-id', help='Supervisor host identifier.')
    parser.add_argument('--log-level', help='DEBUG, INFO, WARNING or ERROR.')
    parser.add_argument('--once', action='store_true', help='Run one reconciliation cycle, print JSON and exit.')
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = WindowsSupervisorConfig.from_values(
            server_url=args.server_url,
            workspace=args.workspace,
            token_file=args.token_file,
            state_dir=args.state_dir,
            workspaces_root=args.workspaces_root,
            backend=args.backend,
            wsl_distro=args.wsl_distro,
            hyperv_switch=args.hyperv_switch,
            vm_image_path=args.vm_image,
            images_file=args.images_file,
            image_trusted_keys_file=args.image_trusted_keys,
            control_trusted_keys_file=args.control_trusted_keys,
            wsl_podman_path=args.wsl_podman,
            poll_interval=args.poll_interval,
            supervisor_id=args.supervisor_id,
            log_level=args.log_level,
        )
    except ConfigError as exc:
        print(f'Configuration error: {exc}', file=sys.stderr)
        return 2
    logging.basicConfig(
        level=getattr(logging, config.log_level),
        format='%(asctime)s %(levelname)s %(name)s: %(message)s',
    )
    logger = logging.getLogger('guardian_windows_supervisor')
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
            logger.info('Windows supervisor started for %s using %s', config.workspace_public_id, config.backend)
            supervisor.run_forever(stop_event=stop_event)
            logger.info('Windows supervisor stopped')
            return 0
    except KeyboardInterrupt:
        return 0
    except ConfigError as exc:
        logger.error('Supervisor failed: %s', exc)
        return 1
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        logger.error('Supervisor failed: %s', exc)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
