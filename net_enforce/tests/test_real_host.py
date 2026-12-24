"""Real-host tests: rootless user+net namespace, nftables default-deny, and pasta gateway mapping."""

from __future__ import annotations

import os
import shutil
import socket
import socketserver
import subprocess
import threading
import time
from pathlib import Path

import pytest

from guardian_net_enforce import NetEnforceConfig, NetworkEnforcer, NetworkEnforceError
from guardian_net_enforce.proc import read_proc_state

UNSHARE = "/usr/bin/unshare"
NSENTER = "/usr/bin/nsenter"
NFT = "/usr/bin/nft"
PASTA = "/usr/bin/pasta"
IP = "/usr/bin/ip"
PYTHON = "/usr/bin/python3"


def _real_tools_available() -> tuple[bool, str]:
    for tool in (UNSHARE, NSENTER, NFT, PASTA, IP, PYTHON):
        if not Path(tool).is_file() or not os.access(tool, os.X_OK):
            return False, f"required host tool missing: {tool}"
    return True, ""


@pytest.fixture(scope="module")
def real_host_probe() -> None:
    ok, reason = _real_tools_available()
    if not ok:
        pytest.skip(reason)
    sleep = "/usr/bin/sleep" if Path("/usr/bin/sleep").exists() else "/bin/sleep"
    probe = subprocess.Popen(
        [UNSHARE, "--user", "--map-root-user", "--net", sleep, "5"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
        shell=False,
    )
    try:
        host_netns = os.readlink("/proc/self/ns/net")
        host_userns = os.readlink("/proc/self/ns/user")
        deadline = time.monotonic() + 3.0
        ready = False
        while time.monotonic() < deadline:
            if probe.poll() is not None:
                break
            try:
                if (
                    os.readlink(f"/proc/{probe.pid}/ns/net") != host_netns
                    and os.readlink(f"/proc/{probe.pid}/ns/user") != host_userns
                ):
                    ready = True
                    break
            except OSError:
                pass
            time.sleep(0.01)
        if not ready:
            stderr = (probe.stderr.read() if probe.stderr else b"").decode("utf-8", "replace")
            pytest.skip(f"kernel unprivileged user+net namespace unavailable: {stderr.strip()}")
        result = subprocess.run(
            [
                NSENTER,
                "--target",
                str(probe.pid),
                "--user",
                "--net",
                "--preserve-credentials",
                NFT,
                "list",
                "ruleset",
            ],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"kernel namespace/nftables unavailable: {exc}")
    finally:
        probe.terminate()
        try:
            probe.wait(timeout=2)
        except subprocess.TimeoutExpired:
            probe.kill()
            probe.wait(timeout=2)
        if probe.stderr:
            probe.stderr.close()
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or b"").decode("utf-8", "replace").strip()
        pytest.skip(f"nftables is not usable in a rootless netns: {detail}")


def _process_running(pid: int) -> bool:
    state = read_proc_state(pid)
    return state is not None and state not in {"Z", "X", "x"}


def _pick_port(preferred: int, avoid: set[int]) -> int:
    if preferred not in avoid:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
        finally:
            probe.close()
    while True:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        finally:
            probe.close()
        if port not in avoid:
            return port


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


def _start_server(port: int) -> tuple[_OkServer, threading.Thread]:
    server = _OkServer(("127.0.0.1", port), _OkHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _nsenter_python(holder_pid: int, script: str, timeout: float = 8.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            NSENTER,
            "--target",
            str(holder_pid),
            "--user",
            "--net",
            "--preserve-credentials",
            PYTHON,
            "-c",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _connect_script(host: str, port: int, timeout: float) -> str:
    return (
        "import socket\n"
        "try:\n"
        f"    s = socket.create_connection(({host!r}, {port}), {timeout!r})\n"
        "    s.settimeout(1.0)\n"
        "    s.sendall(b'ping\\n')\n"
        "    print('CONNECTED', s.recv(64).decode())\n"
        "    s.close()\n"
        "except OSError as exc:\n"
        "    print('FAILED', type(exc).__name__, str(exc))\n"
    )


def test_real_namespace_gateway_only_enforcement(tmp_path: Path, real_host_probe):
    del real_host_probe
    allowed_port = _pick_port(18080, set())
    denied_port = _pick_port(18081, {allowed_port})
    allowed_server, _ = _start_server(allowed_port)
    denied_server, _ = _start_server(denied_port)
    config = NetEnforceConfig(
        state_dir=tmp_path / "state",
        gateway_ports=(allowed_port,),
        gateway_host="10.0.2.2",
        dns_servers=(),
        allow_icmp=False,
        command_timeout=10.0,
    )
    enforcer = NetworkEnforcer(config)
    public_id = "ws_realhost_0001"
    holder_pid = None
    pasta_pid = None
    try:
        result = enforcer.prepare(public_id)
        holder_pid = result["holder_pid"]
        status = enforcer.status(public_id)
        assert status is not None
        pasta_pid = status["pasta_pid"]
        assert result == {
            "public_id": public_id,
            "namespace_path": f"/proc/{holder_pid}/ns/net",
            "holder_pid": holder_pid,
            "gateway_host": "10.0.2.2",
            "gateway_ports": [allowed_port],
            "mode": "gateway-only",
            "rules_installed": True,
            "pasta_started": True,
        }
        assert Path(f"/proc/{holder_pid}/ns/net").exists()
        assert enforcer.namespace_for(public_id) == f"/proc/{holder_pid}/ns/net"
        assert status["active"] is True
        assert status["holder_alive"] is True
        assert status["pasta_alive"] is True

        listed = subprocess.run(
            [
                NSENTER,
                "--target",
                str(holder_pid),
                "--user",
                "--net",
                "--preserve-credentials",
                NFT,
                "list",
                "ruleset",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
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
        assert "ct state established,related accept" in ruleset

        allowed = _nsenter_python(holder_pid, _connect_script("10.0.2.2", allowed_port, 2.0))
        assert allowed.returncode == 0, allowed.stderr
        assert "CONNECTED GUARDIAN-OK" in allowed.stdout, allowed.stdout + allowed.stderr

        # A host loopback listener exists on denied_port, but nftables drops it.
        denied = _nsenter_python(holder_pid, _connect_script("10.0.2.2", denied_port, 1.0))
        assert denied.returncode == 0, denied.stderr
        assert "CONNECTED" not in denied.stdout, denied.stdout
        assert "FAILED" in denied.stdout, denied.stdout

        # Direct external egress is dropped by the default-deny output policy
        # (the SYN never reaches pasta's NAT because nftables drops it first).
        external = _nsenter_python(holder_pid, _connect_script("1.1.1.1", 443, 0.8))
        assert external.returncode == 0, external.stderr
        assert "CONNECTED" not in external.stdout, external.stdout
        assert "FAILED" in external.stdout, external.stdout

        # Reuse returns the same live holder/pasta and re-verifies rules.
        second = enforcer.prepare(public_id)
        assert second == result
        assert enforcer.status(public_id)["pasta_alive"] is True
    finally:
        try:
            cleaned = enforcer.cleanup(public_id)
        finally:
            allowed_server.shutdown()
            allowed_server.server_close()
            denied_server.shutdown()
            denied_server.server_close()
    assert cleaned is True
    assert enforcer.cleanup(public_id) is False
    assert enforcer.namespace_for(public_id) is None
    assert not (config.state_dir / "net" / public_id).exists()
    assert holder_pid is not None and not _process_running(holder_pid)
    assert pasta_pid is not None and not _process_running(pasta_pid)
    assert not Path(f"/proc/{holder_pid}/ns/net").exists()
