"""Small command line entry point: ``python -m guardian_vm_runtime selftest``."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from .qemu import run_qemu_img, sanitized_env
from .runtime import VMRuntime
from .spec import VMSpec

SELFTEST_ID = 'ws_selftestruntime0001'


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _selftest(args):
    if os.geteuid() == 0:
        raise SystemExit('Refusing to run as root; run as a non-root user.')
    state_root = Path(os.path.abspath(args.state_dir))
    state_root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='guardian-vm-selftest-', dir=state_root))
    try:
        project = work / 'project'
        env = work / 'env'
        project.mkdir(mode=0o700)
        env.mkdir(mode=0o700)
        base = work / 'base.qcow2'
        created = run_qemu_img(
            args.qemu_img_path,
            ['create', '-f', 'qcow2', str(base), '64M'],
            command_timeout=args.timeout,
        )
        if created.returncode != 0:
            detail = (created.stderr or created.stdout or '').strip()
            raise SystemExit(f'qemu-img create failed: {detail}')
        spec = VMSpec(
            public_id=SELFTEST_ID,
            image_path=base,
            project_dir=project,
            env_dir=env,
            cpu_cores=1,
            memory_mb=512,
            base_sha256=_sha256(base),
        )
        runtime = VMRuntime(
            qemu_path=args.qemu_path,
            qemu_img_path=args.qemu_img_path,
            state_dir=work / 'state',
            kvm_device=args.kvm_device,
            command_timeout=args.timeout,
            require_kvm=not args.no_kvm,
        )
        result = {}
        try:
            result['launched'] = runtime.launch(spec)
            result['running'] = runtime.status(SELFTEST_ID)
            runtime.pause(SELFTEST_ID)
            result['paused'] = runtime.status(SELFTEST_ID)
            runtime.unpause(SELFTEST_ID)
            result['resumed'] = runtime.status(SELFTEST_ID)
            runtime.stop(SELFTEST_ID)
            result['stopped'] = runtime.status(SELFTEST_ID)
            result['removed'] = runtime.remove(SELFTEST_ID)
            result['absent'] = runtime.status(SELFTEST_ID)
        finally:
            try:
                runtime.remove(SELFTEST_ID, missing_ok=True)
            except Exception:
                pass
        print(json.dumps(result, sort_keys=True))
        return 0
    finally:
        # ``work`` is always a fresh directory created directly inside state_root.
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='guardian-vm-runtime')
    subparsers = parser.add_subparsers(dest='command', required=True)
    selftest = subparsers.add_parser('selftest', help='run a real blank-disk QEMU/KVM lifecycle check')
    selftest.add_argument('--state-dir', required=True)
    selftest.add_argument('--qemu-path', default='/usr/bin/qemu-system-x86_64')
    selftest.add_argument('--qemu-img-path', default='/usr/bin/qemu-img')
    selftest.add_argument('--kvm-device', default='/dev/kvm')
    selftest.add_argument('--timeout', type=float, default=30.0)
    selftest.add_argument('--no-kvm', action='store_true',
                          help='skip the /dev/kvm r/w preflight (QEMU still uses -enable-kvm)')
    args = parser.parse_args(argv)
    if args.command == 'selftest':
        try:
            return _selftest(args)
        except Exception as exc:
            print(f'selftest failed: {exc}', file=sys.stderr)
            return 1
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
