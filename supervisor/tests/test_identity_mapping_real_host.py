"""Real-host verification for subordinate UID/GID-mapped workspace containers.

This test allocates a real range from /etc/subuid and /etc/subgid via
``guardian_host_guard``, launches a rootless Podman container through
``PodmanRuntime`` with the allocated subordinate identity, verifies the
host-visible workspace process UID/GID differs from the supervisor and lies
inside the allocated range, and verifies project/env bind mounts stay writable
for both the container and the supervisor (POSIX ACLs) and clean up safely.

It skips when Linux rootless Podman, newuidmap/newgidmap, subordinate ranges,
or a local Python image are unavailable.  It never falls back to a uid map
that does not equal the allocated range.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from guardian_host_guard import (
    IdentityCollisionError,
    SubordinateIdAllocator,
    parse_owner_ranges,
    verify_process_identity,
)
from guardian_supervisor.runtime import PodmanRuntime, WorkspaceSpec
from guardian_supervisor.storage import WorkspacePaths

PODMAN = '/usr/bin/podman'
SAFE_ENV_KEYS = {
    'HOME', 'USER', 'LOGNAME', 'PATH', 'LANG', 'LC_ALL', 'TMPDIR',
    'XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME',
    'DBUS_SESSION_BUS_ADDRESS', 'SYSTEMD_USER_UNIT',
}
PYTHON_BASE_CANDIDATES = (
    'docker.io/library/python:3.11-slim',
    'docker.io/library/python:3.12-slim',
)

PROBE_SCRIPT = """import json
import os
import time

result = {"uid": os.getuid(), "gid": os.getgid()}
try:
    result["host_file"] = open("/workspace/project/host.txt").read().strip()
    open("/workspace/project/container.txt", "w").write("from-container")
    os.makedirs("/workspace/project/container-dir", exist_ok=True)
    open("/workspace/project/container-dir/nested.txt", "w").write("nested")
    result["project_write"] = True
except Exception as exc:
    result["project_error"] = repr(exc)
try:
    open("/workspace/env/env.txt", "w").write("env-from-container")
    result["env_write"] = True
except Exception as exc:
    result["env_error"] = repr(exc)
tmp = "/workspace/project/probe-result.tmp"
with open(tmp, "w") as handle:
    json.dump(result, handle)
    handle.flush()
    os.fsync(handle.fileno())
os.replace(tmp, "/workspace/project/probe-result.json")
time.sleep(120)
"""


def _safe_env():
    return {key: value for key, value in os.environ.items() if key in SAFE_ENV_KEYS}


def _run(argv, *, timeout=30, env=None):
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout, check=False,
        env=env, shell=False,
    )


def _prerequisites():
    if os.geteuid() == 0:
        return False, 'real-host identity mapping test must run as a non-root user'
    for tool in (
        PODMAN,
        '/usr/bin/newuidmap',
        '/usr/bin/newgidmap',
        '/usr/bin/setfacl',
    ):
        if not Path(tool).is_file() or not os.access(tool, os.X_OK):
            return False, f'required host tool missing: {tool}'
    try:
        info = _run(
            [PODMAN, 'info', '--format', '{{.Host.Security.Rootless}}'],
            timeout=15, env=_safe_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f'rootless Podman probe failed: {exc}'
    if info.returncode != 0 or info.stdout.strip().lower() != 'true':
        return False, 'rootless Podman is unavailable'
    return True, ''


def _find_local_python_image():
    env = _safe_env()
    for candidate in PYTHON_BASE_CANDIDATES:
        result = _run(
            [PODMAN, 'image', 'inspect', candidate, '--format', '{{.Id}}'],
            timeout=15, env=env,
        )
        if result.returncode == 0 and result.stdout.strip():
            return candidate
    return None


def _build_probe_image(tmp_path, base_ref):
    script = PROBE_SCRIPT
    script_path = tmp_path / 'probe.py'
    script_path.write_text(script, encoding='utf-8')
    token = uuid.uuid4().hex[:12]
    tag = f'localhost/guardian-idmap-probe:{token}'
    tmp_name = f'guardian-idmap-probe-build-{os.getpid()}-{token}'
    env = _safe_env()

    def run(args, *, timeout=60):
        completed = _run(args, timeout=timeout, env=env)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or '').strip()
            raise AssertionError(f'podman image setup failed: {" ".join(args)}: {detail}')
        return completed

    _run([PODMAN, 'rm', '-f', tmp_name], timeout=30, env=env)
    try:
        run([
            PODMAN, 'create', '--pull=never', '--name', tmp_name,
            '--entrypoint', '/usr/local/bin/python3',
            '--label', 'guardian.test=identity-probe',
            base_ref, '/probe.py',
        ])
        run([PODMAN, 'cp', str(script_path), f'{tmp_name}:/probe.py'])
        run([PODMAN, 'commit', '--quiet', tmp_name, tag])
        image_id = 'sha256:' + run(
            [PODMAN, 'image', 'inspect', tag, '--format', '{{.Id}}'],
        ).stdout.strip()
    finally:
        _run([PODMAN, 'rm', '-f', tmp_name], timeout=30, env=env)
    return tag, image_id


def _cleanup_probe_image(tag):
    try:
        _run([PODMAN, 'rmi', '-f', tag], timeout=30, env=_safe_env())
    except (OSError, subprocess.TimeoutExpired):
        pass


@pytest.fixture
def real_host_identity_note():
    ok, reason = _prerequisites()
    if not ok:
        pytest.skip(reason)
    return ''


def test_real_host_identity_mapped_workspace_process_and_mounts(
    tmp_path, real_host_identity_note,
):
    del real_host_identity_note
    base_ref = _find_local_python_image()
    if base_ref is None:
        pytest.skip('no local python base image available for identity mapping probe')

    subuid = Path('/etc/subuid')
    subgid = Path('/etc/subgid')
    if not subuid.is_file() or not subgid.is_file():
        pytest.skip('/etc/subuid or /etc/subgid is missing')
    username = os.environ.get('USER') or Path.home().name
    try:
        uid_ranges = parse_owner_ranges(subuid, username)
        gid_ranges = parse_owner_ranges(subgid, username)
    except IdentityCollisionError as exc:
        pytest.skip(f'host subordinate ID files have collisions: {exc}')
    if not uid_ranges or not gid_ranges:
        pytest.skip(f'no subordinate UID/GID ranges configured for {username}')
    range_size = min(
        1024,
        max(item.count for item in uid_ranges),
        max(item.count for item in gid_ranges),
    )
    allocator = SubordinateIdAllocator(
        tmp_path / 'guard-state',
        host_user=username,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=range_size,
    )
    public_id = f'ws_realmap_{uuid.uuid4().hex[:10]}'
    identity = allocator.allocate(public_id)

    paths = WorkspacePaths(tmp_path / 'workspaces')
    layout = paths.layout(public_id)
    (layout['project'] / 'host.txt').write_text('supervisor-owned', encoding='utf-8')
    tag = None
    runtime = PodmanRuntime(PODMAN, runtime_root=tmp_path / 'podman_runtime')
    try:
        tag, image_id = _build_probe_image(tmp_path, base_ref)
        spec = WorkspaceSpec(
            public_id=public_id,
            image_id=image_id,
            project_dir=str(layout['project']),
            env_dir=str(layout['env']),
            cpu_cores=1,
            memory_mb=512,
            subuid_start=identity.subuid_start,
            subuid_count=identity.subuid_count,
            subgid_start=identity.subgid_start,
            subgid_count=identity.subgid_count,
        )
        container_id = runtime.launch(spec)
        assert container_id
        result_path = layout['project'] / 'probe-result.json'
        deadline = time.monotonic() + 30.0
        result = None
        while time.monotonic() < deadline:
            if result_path.exists():
                try:
                    result = json.loads(result_path.read_text(encoding='utf-8'))
                    break
                except (OSError, ValueError):
                    pass
            if runtime.status(public_id) == 'stopped' and not result_path.exists():
                break
            time.sleep(0.1)
        assert result is not None, 'identity-mapped workspace probe produced no result'
        assert runtime.status(public_id) == 'running'
        assert 'project_error' not in result, result
        assert 'env_error' not in result, result
        assert result['uid'] == 0 and result['gid'] == 0
        assert result['host_file'] == 'supervisor-owned'
        assert result['project_write'] is True
        assert result['env_write'] is True

        pid = runtime.pid(public_id)
        assert isinstance(pid, int) and pid > 1
        observed = verify_process_identity(
            pid, identity, host_uid=os.geteuid(), host_gid=os.getegid(),
        )
        assert observed.effective_uid == identity.subuid_start
        assert observed.effective_gid == identity.subgid_start
        assert observed.effective_uid != os.geteuid()
        assert observed.effective_gid != os.getegid()
        assert all(
            identity.subuid_start <= uid < identity.subuid_end
            for uid in observed.uids
        )
        assert all(
            identity.subgid_start <= gid < identity.subgid_end
            for gid in observed.gids
        )

        container_file = layout['project'] / 'container.txt'
        container_info = container_file.lstat()
        assert container_info.st_uid == identity.subuid_start
        assert container_info.st_gid == identity.subgid_start
        assert container_file.read_text(encoding='utf-8') == 'from-container'
        # The supervisor can still write container-created files/dirs through
        # the mount ACLs while the container is running.
        container_file.write_text('updated-by-supervisor', encoding='utf-8')
        assert container_file.read_text(encoding='utf-8') == 'updated-by-supervisor'
        container_dir = layout['project'] / 'container-dir'
        (container_dir / 'from-host.txt').write_text('ok', encoding='utf-8')
        assert (container_dir / 'nested.txt').read_text(encoding='utf-8') == 'nested'
        env_file = layout['env'] / 'env.txt'
        env_info = env_file.lstat()
        assert env_info.st_uid == identity.subuid_start
        assert env_info.st_gid == identity.subgid_start
        assert env_file.read_text(encoding='utf-8') == 'env-from-container'

        runtime.stop(public_id)
        assert runtime.status(public_id) == 'stopped'
        runtime.remove(public_id)
        assert runtime.status(public_id) is None
        assert paths.delete_workspace(public_id) is True
        assert not paths.workspace_exists(public_id)
    finally:
        try:
            runtime.remove(public_id, missing_ok=True)
        except Exception:
            pass
        allocator.release(public_id)
        if tag is not None:
            _cleanup_probe_image(tag)


def test_real_host_identity_mapping_inside_enforced_network_namespace(
    tmp_path, real_host_identity_note,
):
    del real_host_identity_note
    platform_root = Path(__file__).resolve().parents[2]
    net_enforce_root = platform_root / 'net_enforce'
    if str(net_enforce_root) not in sys.path:
        sys.path.insert(0, str(net_enforce_root))
    from guardian_net_enforce import NetEnforceConfig, NetworkEnforcer
    from test_network_enforcement_real_host import _host_tools_available

    tools_ok, tools_reason = _host_tools_available()
    if not tools_ok:
        pytest.skip(tools_reason)
    base_ref = _find_local_python_image()
    if base_ref is None:
        pytest.skip('no local python base image available for identity mapping probe')

    subuid = Path('/etc/subuid')
    subgid = Path('/etc/subgid')
    if not subuid.is_file() or not subgid.is_file():
        pytest.skip('/etc/subuid or /etc/subgid is missing')
    username = os.environ.get('USER') or Path.home().name
    try:
        uid_ranges = parse_owner_ranges(subuid, username)
        gid_ranges = parse_owner_ranges(subgid, username)
    except IdentityCollisionError as exc:
        pytest.skip(f'host subordinate ID files have collisions: {exc}')
    if not uid_ranges or not gid_ranges:
        pytest.skip(f'no subordinate UID/GID ranges configured for {username}')
    range_size = min(
        1024,
        max(item.count for item in uid_ranges),
        max(item.count for item in gid_ranges),
    )
    allocator = SubordinateIdAllocator(
        tmp_path / 'guard-state',
        host_user=username,
        subuid_path=subuid,
        subgid_path=subgid,
        default_range_size=range_size,
    )
    public_id = f'ws_realmapnet_{uuid.uuid4().hex[:10]}'
    identity = allocator.allocate(public_id)
    paths = WorkspacePaths(tmp_path / 'workspaces')
    layout = paths.layout(public_id)
    (layout['project'] / 'host.txt').write_text('supervisor-owned', encoding='utf-8')
    tag = None
    enforcer = None
    runtime = PodmanRuntime(PODMAN, runtime_root=tmp_path / 'podman_runtime')
    try:
        tag, image_id = _build_probe_image(tmp_path, base_ref)
        config = NetEnforceConfig(
            state_dir=tmp_path / 'net_enforce',
            gateway_ports=(80,),
            gateway_host='10.0.2.2',
            dns_servers=(),
            allow_icmp=False,
            command_timeout=10.0,
        )
        enforcer = NetworkEnforcer(config)
        prepared = enforcer.prepare(public_id)
        holder_pid = prepared['holder_pid']
        spec = WorkspaceSpec(
            public_id=public_id,
            image_id=image_id,
            project_dir=str(layout['project']),
            env_dir=str(layout['env']),
            cpu_cores=1,
            memory_mb=512,
            network_namespace=prepared['namespace_path'],
            subuid_start=identity.subuid_start,
            subuid_count=identity.subuid_count,
            subgid_start=identity.subgid_start,
            subgid_count=identity.subgid_count,
        )
        runtime.launch(spec)
        result_path = layout['project'] / 'probe-result.json'
        deadline = time.monotonic() + 30.0
        result = None
        while time.monotonic() < deadline:
            if result_path.exists():
                try:
                    result = json.loads(result_path.read_text(encoding='utf-8'))
                    break
                except (OSError, ValueError):
                    pass
            if runtime.status(public_id) == 'stopped' and not result_path.exists():
                break
            time.sleep(0.1)
        assert result is not None, 'mapped namespaced workspace probe produced no result'
        assert runtime.status(public_id) == 'running'
        assert 'project_error' not in result, result
        assert 'env_error' not in result, result
        assert result['uid'] == 0 and result['gid'] == 0
        assert result['project_write'] is True and result['env_write'] is True

        pid = runtime.pid(public_id)
        assert isinstance(pid, int) and pid > 1
        observed = verify_process_identity(
            pid, identity, host_uid=os.geteuid(), host_gid=os.getegid(),
        )
        assert observed.effective_uid == identity.subuid_start
        assert observed.effective_gid == identity.subgid_start
        assert observed.effective_uid != os.geteuid()
        assert observed.effective_gid != os.getegid()
        assert os.readlink(f'/proc/{pid}/ns/net') == os.readlink(f'/proc/{holder_pid}/ns/net')
        assert os.readlink(f'/proc/{pid}/ns/net') != os.readlink('/proc/self/ns/net')

        runtime.stop(public_id)
        assert runtime.status(public_id) == 'stopped'
        runtime.remove(public_id)
        assert runtime.status(public_id) is None
        assert paths.delete_workspace(public_id) is True
    finally:
        try:
            runtime.remove(public_id, missing_ok=True)
        except Exception:
            pass
        if enforcer is not None:
            try:
                enforcer.cleanup(public_id)
            except Exception:
                pass
        allocator.release(public_id)
        if tag is not None:
            _cleanup_probe_image(tag)
