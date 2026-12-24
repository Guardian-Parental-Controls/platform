"""Shared test helpers."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
from pathlib import Path

QEMU_IMG = shutil.which('qemu-img')
QEMU_SYSTEM = shutil.which('qemu-system-x86_64')
KVM_DEVICE = Path('/dev/kvm')

WS_ID = 'ws_abcdefghijklmnop'


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def create_qcow2(path, *, size='64M', qemu_img=None):
    tool = qemu_img or QEMU_IMG
    if not tool:
        raise RuntimeError('qemu-img is not available')
    path = Path(path)
    result = subprocess.run(
        [tool, 'create', '-f', 'qcow2', str(path), size],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f'qemu-img create failed: {result.stderr or result.stdout}')
    return path


def make_workspace_dirs(tmp_path):
    project = tmp_path / 'project'
    env = tmp_path / 'env'
    project.mkdir(mode=0o700, exist_ok=True)
    env.mkdir(mode=0o700, exist_ok=True)
    return project, env


def make_spec(tmp_path, *, base_sha256=None, **overrides):
    from guardian_vm_runtime import VMSpec

    project, env = make_workspace_dirs(tmp_path)
    base = tmp_path / 'base.qcow2'
    if not base.exists():
        create_qcow2(base)
    values = {
        'public_id': WS_ID,
        'image_path': base,
        'project_dir': project,
        'env_dir': env,
        'cpu_cores': 2,
        'memory_mb': 1024,
        'base_sha256': base_sha256,
    }
    values.update(overrides)
    return VMSpec(**values)


def mode_of(path):
    return stat.S_IMODE(os.stat(path).st_mode)
