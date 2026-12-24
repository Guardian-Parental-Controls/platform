import json
import os
import sys

import pytest

from guardian_supervisor.errors import BoundaryError, RuntimeFailure
from guardian_supervisor.runtime import PodmanRuntime, WorkspaceSpec
from guardian_supervisor.storage import WorkspacePaths, quota_bytes

WS_ID = 'ws_abcdefghijklmnop'
IMAGE = 'sha256:' + 'b' * 64


def test_storage_layout_resets_and_delete_preserve_scope(tmp_path):
    paths = WorkspacePaths(tmp_path / 'ws-root')
    layout = paths.layout(WS_ID)
    (layout['project'] / 'main.py').write_text('print(1)')
    (layout['env'] / 'tool.txt').write_text('tool')
    assert paths.workspace_exists(WS_ID)
    assert paths.usage_bytes(WS_ID) > 0

    paths.reset_tools(WS_ID)
    layout = paths.layout(WS_ID)
    assert (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'tool.txt').exists()

    paths.reset_clean(WS_ID)
    layout = paths.layout(WS_ID)
    assert not (layout['project'] / 'main.py').exists()
    assert not (layout['env'] / 'tool.txt').exists()
    assert paths.delete_workspace(WS_ID) is True
    assert not (tmp_path / 'ws-root' / WS_ID).exists()


def test_storage_rejects_invalid_ids_and_symlinks(tmp_path):
    root = tmp_path / 'ws-root'
    paths = WorkspacePaths(root)
    with pytest.raises(BoundaryError):
        paths.layout('../escape')
    outside = tmp_path / 'outside'
    outside.mkdir()
    root.mkdir()
    os.symlink(outside, root / WS_ID)
    with pytest.raises(BoundaryError):
        paths.layout(WS_ID)
    (root / WS_ID).unlink()
    paths.layout(WS_ID)
    project = root / WS_ID / 'project'
    import shutil
    shutil.rmtree(project)
    os.symlink(outside, project)
    with pytest.raises(BoundaryError):
        paths.layout(WS_ID)


def test_quota_bytes_reads_policy():
    assert quota_bytes({'quotas': {'disk_mb': 512}}) == 512 * 1024 * 1024
    with pytest.raises(Exception):
        quota_bytes({'quotas': {'disk_mb': 1}})


def make_fake_podman(tmp_path):
    state = tmp_path / 'podman-state.json'
    log = tmp_path / 'podman-args.jsonl'
    script = tmp_path / 'podman'
    script.write_text(f'''#!{sys.executable}
import json, sys
from pathlib import Path
state = Path({str(state)!r})
log = Path({str(log)!r})
args = sys.argv[1:]
with log.open('a') as handle:
    handle.write(json.dumps(args) + '\\n')
if args[:2] == ['container', 'exists']:
    sys.exit(0 if state.exists() else 1)
if args[:1] == ['inspect']:
    if not state.exists():
        sys.exit(1)
    print(json.loads(state.read_text())['status'])
    sys.exit(0)
if args[:1] == ['run']:
    if state.exists():
        print('container exists', file=sys.stderr)
        sys.exit(125)
    state.write_text(json.dumps({{'status': 'running'}}))
    print('fake-container-id')
    sys.exit(0)
if args[:1] == ['pause']:
    state.write_text(json.dumps({{'status': 'paused'}}))
    sys.exit(0)
if args[:1] == ['unpause']:
    state.write_text(json.dumps({{'status': 'running'}}))
    sys.exit(0)
if args[:1] == ['stop']:
    state.write_text(json.dumps({{'status': 'exited'}}))
    sys.exit(0)
if args[:1] == ['rm']:
    if not state.exists():
        print('no such container', file=sys.stderr)
        sys.exit(1)
    state.unlink()
    sys.exit(0)
print('unsupported command', file=sys.stderr)
sys.exit(2)
''')
    script.chmod(0o700)
    return script, state, log


def test_podman_runtime_builds_fixed_hardened_arguments(tmp_path):
    runtime = PodmanRuntime('/usr/bin/podman')
    spec = WorkspaceSpec(
        public_id=WS_ID,
        image_id=IMAGE,
        project_dir=str(tmp_path / 'project'),
        env_dir=str(tmp_path / 'env'),
        cpu_cores=2,
        memory_mb=4096,
    )
    args = runtime.build_run_args(spec)
    assert args[0:2] == ['run', '--detach']
    assert '--pull=never' in args
    assert '--restart=no' in args
    assert '--read-only' in args
    assert '--network=none' in args
    assert '--cap-drop=ALL' in args
    assert '--security-opt=no-new-privileges' in args
    assert '--security-opt=seccomp=default' in args
    assert '--privileged' not in args
    assert '--device' not in args
    assert '--volume' in args and '--volume' in args[args.index('--volume') + 1:]
    assert args[-1] == IMAGE
    assert args.count('--volume') == 2
    assert f'{tmp_path / "project"}:/workspace/project:rw,Z' in args
    assert f'{tmp_path / "env"}:/workspace/env:rw,Z' in args
    assert '--memory' in args and '4096m' in args
    assert '--cpus' in args and '2' in args
    assert '--pids-limit' in args
    assert not any('docker.sock' in value or 'podman.sock' in value for value in args)
    with pytest.raises(BoundaryError):
        WorkspaceSpec(WS_ID, IMAGE, '/tmp/a:b', '/tmp/env', 1, 512)
    with pytest.raises(BoundaryError):
        WorkspaceSpec(WS_ID, 'docker.io/library/python:latest', '/tmp/a', '/tmp/b', 1, 512)


def test_podman_runtime_drives_a_rootless_lifecycle(tmp_path):
    script, state, log = make_fake_podman(tmp_path)
    runtime = PodmanRuntime(str(script), runtime_root=tmp_path / 'podman-runtime')
    spec = WorkspaceSpec(
        public_id=WS_ID,
        image_id=IMAGE,
        project_dir=str(tmp_path / 'project'),
        env_dir=str(tmp_path / 'env'),
        cpu_cores=2,
        memory_mb=4096,
    )
    assert runtime.status(WS_ID) is None
    runtime.launch(spec)
    assert runtime.status(WS_ID) == 'running'
    runtime.pause(WS_ID)
    assert runtime.status(WS_ID) == 'paused'
    runtime.unpause(WS_ID)
    assert runtime.status(WS_ID) == 'running'
    runtime.stop(WS_ID)
    assert runtime.status(WS_ID) == 'stopped'
    runtime.remove(WS_ID)
    assert runtime.status(WS_ID) is None

    lines = [json.loads(line) for line in log.read_text().splitlines()]
    assert lines[0] == ['container', 'exists', f'guardian-ws-{WS_ID}']
    assert lines[1][0] == 'rm' and lines[1][1:2] == ['--force']
    assert lines[2][0] == 'run'
    assert ['pause', f'guardian-ws-{WS_ID}'] in lines
    assert ['unpause', f'guardian-ws-{WS_ID}'] in lines
    assert any(line[:2] == ['stop', '--time'] for line in lines)


def test_podman_runtime_fails_closed_when_podman_is_missing(tmp_path):
    runtime = PodmanRuntime(str(tmp_path / 'no-podman'))
    with pytest.raises(RuntimeFailure):
        runtime.launch(WorkspaceSpec(WS_ID, IMAGE, str(tmp_path / 'p'), str(tmp_path / 'e'), 1, 512))
