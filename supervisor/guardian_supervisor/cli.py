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
    parser.add_argument('--vm-images-file', help='Signed local VM base-image catalogue JSON.')
    parser.add_argument('--vm-image-trusted-keys', help='Trusted Ed25519 VM catalogue key map JSON.')
    parser.add_argument('--qemu', help='Absolute path to qemu-system-x86_64.')
    parser.add_argument('--qemu-img', help='Absolute path to qemu-img.')
    parser.add_argument('--vm-display-port', type=int, help='Optional loopback VNC display port (1-65535).')
    parser.add_argument('--net-enforce', action='store_true', default=None,
                        help='Enable rootless per-workspace network namespace/nftables/pasta enforcement.')
    parser.add_argument('--net-gateway-ports', help='Comma-separated allowed gateway TCP ports when network enforcement is enabled.')
    parser.add_argument('--net-gateway-host', help='Gateway IPv4 address inside the workspace namespace (default 10.0.2.2).')
    parser.add_argument('--net-dns-servers', help='Comma-separated IPv4 DNS servers allowed in the workspace namespace.')
    parser.add_argument('--net-enforce-state-dir', help='Private directory for network namespace state (default state_dir/net_enforce).')
    parser.add_argument('--host-guard', action='store_true', default=None,
                        help='Enable per-workspace subordinate identity and cgroup/systemd limits (GUARDIAN_SUPERVISOR_HOST_GUARD).')
    parser.add_argument('--host-guard-state-dir', help='Private directory for host guard state (default state_dir/host_guard).')
    parser.add_argument('--host-guard-range-size', type=int, default=None,
                        help='Subordinate UID/GID range size per workspace (default 65536).')
    parser.add_argument('--host-guard-cgroup-backend', help="Host guard cgroup backend: auto, systemd or cgroup (default auto).")
    parser.add_argument('--host-guard-identity-mapping', action='store_true', default=None,
                        help='Map each workspace subordinate UID/GID range into its rootless Podman container user namespace (requires --host-guard).')
    parser.add_argument('--companion-interval', type=int, help='Minimum seconds between optional companion service runs (5-3600, default 30).')
    parser.add_argument('--package-reporting', action='store_true', default=None,
                        help='Enable optional local package-gate decision reporting companion (GUARDIAN_SUPERVISOR_PACKAGE_REPORTING).')
    parser.add_argument('--package-gate-data-dir', help='Existing local package gate data directory containing gate.sqlite3.')
    parser.add_argument('--package-gate-workspace', help='Package gate workspace id to sync (default: default).')
    parser.add_argument('--review-worker', action='store_true', default=None,
                        help='Enable optional dynamic review-analysis companion (GUARDIAN_SUPERVISOR_REVIEW_WORKER).')
    parser.add_argument('--review-worker-command', help="Analysis argv as a plain string, e.g. 'python3 main.py' (no shell).")
    parser.add_argument('--review-worker-timeout', type=int, help='Review analysis timeout in seconds (1-300).')
    parser.add_argument('--review-worker-age-profile', choices=('under8', 'eight12', 'teen'),
                        help='Advisory age profile passed to the review worker (default eight12).')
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
            vm_images_file=args.vm_images_file,
            vm_image_trusted_keys_file=args.vm_image_trusted_keys,
            qemu_path=args.qemu,
            qemu_img_path=args.qemu_img,
            vm_display_port=args.vm_display_port,
            net_enforce_enabled=args.net_enforce,
            net_gateway_ports=args.net_gateway_ports,
            net_gateway_host=args.net_gateway_host,
            net_dns_servers=args.net_dns_servers,
            net_enforce_state_dir=args.net_enforce_state_dir,
            host_guard_enabled=args.host_guard,
            host_guard_state_dir=args.host_guard_state_dir,
            host_guard_range_size=args.host_guard_range_size,
            host_guard_cgroup_backend=args.host_guard_cgroup_backend,
            host_guard_identity_mapping=args.host_guard_identity_mapping,
            companion_interval_seconds=args.companion_interval,
            package_reporting_enabled=args.package_reporting,
            package_gate_data_dir=args.package_gate_data_dir,
            package_gate_workspace_id=args.package_gate_workspace,
            review_worker_enabled=args.review_worker,
            review_worker_command=args.review_worker_command,
            review_worker_timeout_seconds=args.review_worker_timeout,
            review_worker_age_profile=args.review_worker_age_profile,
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
