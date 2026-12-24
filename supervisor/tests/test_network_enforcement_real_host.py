"""Real-host end-to-end test for supervised rootless Podman network enforcement.

This test launches a real container through ``PodmanRuntime`` inside the
workspace user+network namespace prepared by ``NetworkEnforcer``. It verifies:

* the container process shares the holder network namespace (not the host's),
* default-deny nftables rules and pasta are present in that namespace,
* an allowed host-loopback gateway port is reachable via ``10.0.2.2``,
* a non-allowed port with a real host listener is dropped, and
* direct external ``1.1.1.1:443`` egress is dropped,
* the fixed bind mount is writable by the container.

The test skips only when the host lacks rootless Podman, user namespaces,
nftables usable in a rootless network namespace, or a local Python base image.
It never falls back to host networking.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import subprocess
import threading
import time
import uuid
from pathlib import Path

import pytest

from guardian_supervisor.runtime import PodmanRuntime, WorkspaceSpec

PODMAN = "/usr/bin/podman"
NSENTER = "/usr/bin/nsenter"
UNSHARE = "/usr/bin/unshare"
NFT = "/usr/bin/nft"
PASTA = "/usr/bin/pasta"
IP = "/usr/bin/ip"
SLEEP = "/usr/bin/sleep"
PUBLIC_ID = "ws_realnet_000001"
PYTHON_BASE_CANDIDATES = (
    "docker.io/library/python:3.11-slim",
    "docker.io/library/python:3.12-slim",
    "docker.io/library/python:3.12-alpine",
    "docker.io/library/python:3.11-alpine",
)
SAFE_ENV_KEYS = {
    "HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "TMPDIR",
    "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
    "DBUS_SESSION_BUS_ADDRESS", "SYSTEMD_USER_UNIT",
}

PROBE_SCRIPT = """import json
import os
import socket
import time

def probe(host, port, timeout):
    try:
        sock = socket.create_connection((host, port), timeout)
        sock.settimeout(1.0)
        sock.sendall(b"ping\\n")
        data = sock.recv(64).decode("utf-8", "replace")
        sock.close()
        return {"connected": True, "data": data}
    except OSError as exc:
        return {"connected": False, "error": type(exc).__name__}

result = {"uid": os.getuid()}
try:
    result["project_read"] = open("/workspace/project/hello.txt").read().strip()
    open("/workspace/project/written-by-container.txt", "w").write("written-by-container")
    result["project_write"] = True
except Exception as exc:
    result["project_error"] = repr(exc)
result["allowed"] = probe("10.0.2.2", __ALLOWED_PORT__, 2.0)
result["denied"] = probe("10.0.2.2", __DENIED_PORT__, 1.0)
result["external"] = probe("1.1.1.1", 443, 1.0)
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


def _run(argv, *, timeout=30, env=None, text=True):
    return subprocess.run(
        argv,
        capture_output=True,
        text=text,
        timeout=timeout,
        check=False,
        env=env,
        shell=False,
    )


def _host_tools_available():
    for tool in (PODMAN, NSENTER, UNSHARE, NFT, PASTA, IP, SLEEP):
        if not Path(tool).is_file() or not os.access(tool, os.X_OK):
            return False, f"required host tool missing: {tool}"
    if os.geteuid() == 0:
        return False, "real-host network test must run as a non-root user"
    try:
        info = _run([PODMAN, "info", "--format", "{{.Host.Security.Rootless}}"], timeout=15, env=_safe_env())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"rootless Podman probe failed: {exc}"
    if info.returncode != 0 or info.stdout.strip().lower() != "true":
        detail = (info.stderr or info.stdout or "").strip()
        return False, f"rootless Podman is unavailable: {detail or 'not rootless'}"
    try:
        probe = _run(
            [UNSHARE, "--user", "--map-root-user", "--map-auto", "--net", NFT, "list", "ruleset"],
            timeout=10,
            env=_safe_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"rootless nftables probe failed: {exc}"
    if probe.returncode != 0:
        detail = (probe.stderr or probe.stdout or "").strip()
        return False, f"nftables is not usable in a rootless user+net namespace: {detail}"
    return True, ""


def _find_local_python_image():
    env = _safe_env()
    for candidate in PYTHON_BASE_CANDIDATES:
        result = _run(
            [PODMAN, "image", "inspect", candidate, "--format", "{{.Id}}"],
            timeout=15,
            env=env,
        )
        if result.returncode == 0 and result.stdout.strip():
            return candidate
    return None


class _OkServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _OkHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(1.0)
            self.request.recv(64)
            self.request.sendall(b"GUARDIAN-OK\n")
        except OSError:
            pass


def _pick_distinct_ports():
    ports = []
    for preferred in (0, 0):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", preferred))
            port = sock.getsockname()[1]
        finally:
            sock.close()
        while port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            finally:
                sock.close()
        ports.append(port)
    return ports[0], ports[1]


def _start_server(port):
    server = _OkServer(("127.0.0.1", port), _OkHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _build_probe_image(tmp_path, base_ref, allowed_port, denied_port):
    script = PROBE_SCRIPT.replace("__ALLOWED_PORT__", str(allowed_port)).replace(
        "__DENIED_PORT__", str(denied_port),
    )
    script_path = tmp_path / "probe.py"
    script_path.write_text(script, encoding="utf-8")
    token = uuid.uuid4().hex[:12]
    tag = f"localhost/guardian-net-probe:{token}"
    tmp_name = f"guardian-net-probe-build-{os.getpid()}-{token}"
    env = _safe_env()

    def run(args, *, timeout=60):
        completed = _run(args, timeout=timeout, env=env)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            raise AssertionError(f"podman image setup failed: {' '.join(args)}: {detail}")
        return completed

    _run([PODMAN, "rm", "-f", tmp_name], timeout=30, env=env)
    try:
        run([
            PODMAN, "create", "--pull=never", "--name", tmp_name,
            "--entrypoint", "/usr/local/bin/python3",
            "--label", "guardian.test=net-probe",
            base_ref, "/probe.py",
        ])
        run([PODMAN, "cp", str(script_path), f"{tmp_name}:/probe.py"])
        run([PODMAN, "commit", "--quiet", tmp_name, tag])
        image_id = "sha256:" + run(
            [PODMAN, "image", "inspect", tag, "--format", "{{.Id}}"],
        ).stdout.strip()
    finally:
        _run([PODMAN, "rm", "-f", tmp_name], timeout=30, env=env)
    return tag, image_id


def _cleanup_probe_image(tag):
    try:
        _run([PODMAN, "rmi", "-f", tag], timeout=30, env=_safe_env())
    except (OSError, subprocess.TimeoutExpired):
        pass


def test_real_host_rootless_container_uses_enforced_network_namespace(tmp_path, real_host_note):
    del real_host_note
    # Import siblings the same way the supervisor does at runtime.
    import sys
    platform_root = Path(__file__).resolve().parents[2]
    net_enforce_root = platform_root / "net_enforce"
    if str(net_enforce_root) not in sys.path:
        sys.path.insert(0, str(net_enforce_root))
    from guardian_net_enforce import NetEnforceConfig, NetworkEnforcer

    base_ref = _find_local_python_image()
    if base_ref is None:
        pytest.skip("no local python base image available for the real-host container probe")
    allowed_port, denied_port = _pick_distinct_ports()
    allowed_server = _start_server(allowed_port)
    denied_server = _start_server(denied_port)
    project = tmp_path / "project"
    env_dir = tmp_path / "env"
    project.mkdir()
    env_dir.mkdir()
    (project / "hello.txt").write_text("real-host-project", encoding="utf-8")
    tag = None
    enforcer = None
    runtime = PodmanRuntime(PODMAN, runtime_root=tmp_path / "podman_runtime")
    try:
        tag, image_id = _build_probe_image(tmp_path, base_ref, allowed_port, denied_port)
        config = NetEnforceConfig(
            state_dir=tmp_path / "net_enforce",
            gateway_ports=(allowed_port,),
            gateway_host="10.0.2.2",
            dns_servers=(),
            allow_icmp=False,
            command_timeout=10.0,
        )
        enforcer = NetworkEnforcer(config)
        prepared = enforcer.prepare(PUBLIC_ID)
        holder_pid = prepared["holder_pid"]
        assert prepared["namespace_path"] == f"/proc/{holder_pid}/ns/net"
        spec = WorkspaceSpec(
            PUBLIC_ID,
            image_id,
            str(project),
            str(env_dir),
            1,
            512,
            network_namespace=prepared["namespace_path"],
        )
        container_id = runtime.launch(spec)
        assert container_id
        name = f"guardian-ws-{PUBLIC_ID}"
        result_path = project / "probe-result.json"
        deadline = time.monotonic() + 30.0
        result = None
        while time.monotonic() < deadline:
            if result_path.exists():
                try:
                    result = json.loads(result_path.read_text(encoding="utf-8"))
                    break
                except (OSError, ValueError):
                    pass
            if runtime.status(PUBLIC_ID) == "stopped" and not result_path.exists():
                break
            time.sleep(0.1)
        assert result is not None, "container probe did not produce a result file in time"
        assert runtime.status(PUBLIC_ID) == "running"
        assert result.get("uid") == os.getuid()
        assert result.get("project_read") == "real-host-project"
        assert result.get("project_write") is True
        assert (project / "written-by-container.txt").read_text(encoding="utf-8") == "written-by-container"
        assert result["allowed"]["connected"] is True, result
        assert "GUARDIAN-OK" in result["allowed"]["data"]
        assert result["denied"]["connected"] is False, result
        assert result["external"]["connected"] is False, result

        status = enforcer.status(PUBLIC_ID)
        assert status is not None and status["active"] is True
        assert status["pasta_alive"] is True
        assert status["pasta_started"] is True
        assert status["holder_alive"] is True

        # Verify the nftables policy in the holder namespace.
        listed = _run(
            [
                NSENTER, "--target", str(holder_pid), "--user", "--net",
                "--preserve-credentials", NFT, "list", "ruleset",
            ],
            timeout=10,
            env=_safe_env(),
        )
        assert listed.returncode == 0, listed.stderr
        ruleset = listed.stdout
        assert "table inet guardian_net" in ruleset
        assert ruleset.count("policy drop") >= 3
        assert "10.0.2.2" in ruleset
        assert f"tcp dport {allowed_port} accept" in ruleset
        assert "udp dport 53 accept" in ruleset
        assert "tcp dport 53 accept" in ruleset
        assert 'oifname "lo" accept' in ruleset

        # The real container process must be in the holder's netns, not the host's.
        inspect_env = runtime._environment(PUBLIC_ID)
        inspected = _run(
            [PODMAN, "inspect", "--format", "{{.State.Pid}}", name],
            timeout=15,
            env=inspect_env,
        )
        assert inspected.returncode == 0, inspected.stderr
        container_pid = int(inspected.stdout.strip())
        holder_netns = os.readlink(f"/proc/{holder_pid}/ns/net")
        container_netns = os.readlink(f"/proc/{container_pid}/ns/net")
        host_netns = os.readlink("/proc/self/ns/net")
        assert container_netns == holder_netns
        assert container_netns != host_netns

        # Lifecycle operations from the host side keep working with the
        # per-workspace Podman runtime state.
        runtime.stop(PUBLIC_ID)
        assert runtime.status(PUBLIC_ID) == "stopped"
        runtime.remove(PUBLIC_ID)
        assert runtime.status(PUBLIC_ID) is None
    finally:
        try:
            runtime.remove(PUBLIC_ID, missing_ok=True)
        finally:
            if enforcer is not None:
                enforcer.cleanup(PUBLIC_ID)
            allowed_server.shutdown()
            allowed_server.server_close()
            denied_server.shutdown()
            denied_server.server_close()
            if tag is not None:
                _cleanup_probe_image(tag)


@pytest.fixture
def real_host_note():
    ok, reason = _host_tools_available()
    if not ok:
        pytest.skip(reason)
    return ""
