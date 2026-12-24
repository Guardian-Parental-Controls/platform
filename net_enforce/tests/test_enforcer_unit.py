from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from guardian_net_enforce import (
    NetEnforceConfig,
    NetworkEnforceError,
    NetworkEnforcer,
    network_rules,
)
from guardian_net_enforce.proc import read_proc_state, read_starttime
from conftest import FakeTools, read_events

PUBLIC_ID = "ws_unit_fixed_0001"
SLEEP = "/usr/bin/sleep" if Path("/usr/bin/sleep").exists() else "/bin/sleep"


def _make_config(tmp_path: Path, tools: FakeTools, **overrides) -> NetEnforceConfig:
    kwargs = {
        "state_dir": tmp_path / "state",
        "gateway_ports": (18080,),
        "gateway_host": "10.0.2.2",
        "unshare_path": tools.unshare,
        "pasta_path": tools.pasta,
        "nft_path": tools.nft,
        "nsenter_path": tools.nsenter,
        "command_timeout": 5.0,
    }
    kwargs.update(overrides)
    return NetEnforceConfig(**kwargs)


def _process_running(pid: int) -> bool:
    state = read_proc_state(pid)
    return state is not None and state not in {"Z", "X", "x"}


def _nsenter_command(event: dict) -> list[str]:
    argv = event["argv"]
    index = argv.index("--preserve-credentials")
    return argv[index + 1 :]


def _arg_value(argv: list[str], option: str) -> str:
    index = argv.index(option)
    return argv[index + 1]


def _event_argvs(events: list[dict], prog: str) -> list[list[str]]:
    return [event["argv"] for event in events if event["prog"] == prog]


def _write_stale_workspace(
    state_dir: Path,
    public_id: str,
    *,
    bystander_pid: int,
    starttime: int,
    include_metadata: bool = True,
) -> Path:
    net_root = state_dir / "net"
    net_root.mkdir(mode=0o700, exist_ok=True)
    net_root.chmod(0o700)
    ws_dir = net_root / public_id
    ws_dir.mkdir(mode=0o700, exist_ok=True)
    ws_dir.chmod(0o700)
    (ws_dir / "holder.pid").write_text(f"{bystander_pid}\n")
    (ws_dir / "holder.starttime").write_text(f"{starttime}\n")
    if include_metadata:
        metadata = {
            "public_id": public_id,
            "namespace_path": f"/proc/{bystander_pid}/ns/net",
            "holder_pid": bystander_pid,
            "holder_starttime": starttime,
            "holder_argv": [SLEEP, "30"],
            "unshare_argv": ["/usr/bin/unshare"],
            "netns_link": "net:[1]",
            "userns_link": "user:[1]",
            "mode": "gateway-only",
            "gateway_host": "10.0.2.2",
            "gateway_ports": [18080],
            "rules_installed": True,
            "pasta_started": False,
            "pasta_pid": None,
            "pasta_starttime": None,
            "pasta_argv": None,
            "pasta_cmdline": None,
        }
        (ws_dir / "metadata.json").write_text(json.dumps(metadata))
    return ws_dir


def _start_bystander() -> subprocess.Popen:
    return subprocess.Popen(
        [SLEEP, "30"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        shell=False,
    )


def test_prepare_fixed_argv_rules_pasta_reuse_and_cleanup(
    tmp_path: Path, fake_tools: FakeTools, real_unshare_available
):
    del real_unshare_available
    config = _make_config(tmp_path, fake_tools)
    enforcer = NetworkEnforcer(config)
    result = enforcer.prepare(PUBLIC_ID)
    holder_pid = result["holder_pid"]
    status = enforcer.status(PUBLIC_ID)
    assert status is not None
    pasta_pid = status["pasta_pid"]
    try:
        assert set(result) == {
            "public_id",
            "namespace_path",
            "holder_pid",
            "gateway_host",
            "gateway_ports",
            "mode",
            "rules_installed",
            "pasta_started",
        }
        assert result["public_id"] == PUBLIC_ID
        assert result["namespace_path"] == f"/proc/{holder_pid}/ns/net"
        assert result["gateway_host"] == "10.0.2.2"
        assert result["gateway_ports"] == [18080]
        assert result["mode"] == "gateway-only"
        assert result["rules_installed"] is True
        assert result["pasta_started"] is True
        assert _process_running(holder_pid)
        assert _process_running(pasta_pid)
        assert enforcer.namespace_for(PUBLIC_ID) == f"/proc/{holder_pid}/ns/net"
        assert status["active"] is True
        assert status["holder_alive"] is True
        assert status["pasta_alive"] is True

        ws_dir = config.state_dir / "net" / PUBLIC_ID
        assert (ws_dir / "holder.pid").read_text().strip() == str(holder_pid)
        assert (ws_dir / "holder.starttime").read_text().strip() == str(read_starttime(holder_pid))
        assert (ws_dir / "pasta.pid").read_text().strip() == str(pasta_pid)
        metadata = json.loads((ws_dir / "metadata.json").read_text())
        assert metadata["public_id"] == PUBLIC_ID
        assert metadata["rules_installed"] is True
        assert metadata["pasta_started"] is True
        assert metadata["netns_link"].startswith("net:[")
        assert metadata["userns_link"].startswith("user:[")

        events = read_events(fake_tools.log)
        unshare_argvs = _event_argvs(events, "unshare")
        assert len(unshare_argvs) == 1
        unshare_argv = unshare_argvs[0]
        assert unshare_argv[0] == str(fake_tools.unshare)
        assert unshare_argv[1:] == [
            "--user",
            "--map-root-user",
            "--map-auto",
            "--net",
            SLEEP,
            "infinity",
        ]
        assert "shell" not in " ".join(unshare_argv)

        nsenter_events = [e for e in events if e["prog"] == "nsenter"]
        assert nsenter_events
        commands = []
        for event in nsenter_events:
            argv = event["argv"]
            assert argv[0] == str(fake_tools.nsenter)
            assert argv[1:6] == [
                "--target",
                str(holder_pid),
                "--user",
                "--net",
                "--preserve-credentials",
            ]
            commands.append(_nsenter_command(event))

        ip_commands = [cmd for cmd in commands if os.path.basename(cmd[0]) == "ip"]
        assert ip_commands == [[str(enforcer._ip_path), "link", "set", "lo", "up"]]
        nft_commands = [cmd for cmd in commands if cmd[0] == str(fake_tools.nft)]
        assert [str(fake_tools.nft), "-c", "-f", "-"] in nft_commands
        assert [str(fake_tools.nft), "-f", "-"] in nft_commands
        assert [str(fake_tools.nft), "list", "table", "inet", "guardian_net"] in nft_commands
        # Both checks precede their apply/list steps.
        assert commands.index([str(fake_tools.nft), "-c", "-f", "-"]) < commands.index(
            [str(fake_tools.nft), "-f", "-"]
        )
        assert commands.index([str(fake_tools.nft), "-f", "-"]) < commands.index(
            [str(fake_tools.nft), "list", "table", "inet", "guardian_net"]
        )

        expected_rules = network_rules("10.0.2.2", (18080,), (), False)
        nft_events = [e for e in events if e["prog"] == "nft"]
        check_events = [e for e in nft_events if "-c" in e["argv"]]
        apply_events = [e for e in nft_events if "-f" in e["argv"] and "-c" not in e["argv"]]
        assert len(check_events) == 1 and len(apply_events) == 1
        assert check_events[0]["argv"] == [str(fake_tools.nft), "-c", "-f", "-"]
        assert apply_events[0]["argv"] == [str(fake_tools.nft), "-f", "-"]
        assert check_events[0]["stdin"] == expected_rules
        assert apply_events[0]["stdin"] == expected_rules
        assert fake_tools.last_rules.read_text() == expected_rules
        assert (ws_dir / "rules.nft").read_text() == expected_rules

        pasta_argvs = _event_argvs(events, "pasta")
        assert len(pasta_argvs) == 1
        pasta_argv = pasta_argvs[0]
        assert pasta_argv[0] == str(fake_tools.pasta)
        assert "--foreground" in pasta_argv
        assert "--quiet" in pasta_argv
        assert "--no-netns-quit" in pasta_argv
        assert "--config-net" in pasta_argv
        assert "-4" in pasta_argv
        assert _arg_value(pasta_argv, "--address") == "10.0.2.15/24"
        assert _arg_value(pasta_argv, "--gateway") == "10.0.2.2"
        assert _arg_value(pasta_argv, "--map-host-loopback") == "10.0.2.2"
        assert _arg_value(pasta_argv, "--dns-forward") == "10.0.2.2"
        assert _arg_value(pasta_argv, "--pid") == str(ws_dir / "pasta.ready")
        assert pasta_argv[-1] == str(holder_pid)
        assert "shell" not in " ".join(pasta_argv)

        # Second prepare reuses the live holder and pasta, but reasserts rules.
        second = enforcer.prepare(PUBLIC_ID)
        assert second == result
        events_after = read_events(fake_tools.log)
        assert len(_event_argvs(events_after, "unshare")) == 1
        assert len(_event_argvs(events_after, "pasta")) == 1
        assert enforcer.namespace_for(PUBLIC_ID) == f"/proc/{holder_pid}/ns/net"
    finally:
        try:
            cleaned = enforcer.cleanup(PUBLIC_ID)
        finally:
            pass
    assert cleaned is True
    assert enforcer.cleanup(PUBLIC_ID) is False
    assert enforcer.namespace_for(PUBLIC_ID) is None
    assert enforcer.status(PUBLIC_ID) is None
    assert not (config.state_dir / "net" / PUBLIC_ID).exists()
    assert not _process_running(holder_pid)
    assert not _process_running(pasta_pid)


def test_prepare_rejects_injection_and_invalid_overrides_before_process(
    tmp_path: Path, fake_tools: FakeTools
):
    config = _make_config(tmp_path, fake_tools)
    enforcer = NetworkEnforcer(config)
    with pytest.raises(NetworkEnforceError):
        enforcer.prepare("../escape")
    with pytest.raises(NetworkEnforceError):
        enforcer.prepare("ws_ok_1234567890", gateway_host="example.com")
    with pytest.raises(NetworkEnforceError):
        enforcer.prepare("ws_ok_1234567890", gateway_ports=())
    with pytest.raises(NetworkEnforceError):
        enforcer.prepare("ws_ok_1234567890", gateway_ports=(70000,))
    assert read_events(fake_tools.log) == []
    assert enforcer.status("ws_missing_12345678") is None
    assert enforcer.namespace_for("ws_missing_12345678") is None


@pytest.mark.parametrize("marker", ["check_fail", "apply_fail", "list_fail"])
def test_fail_closed_on_nft_failure_stops_holder(
    tmp_path: Path, fake_tools: FakeTools, real_unshare_available, marker: str
):
    del real_unshare_available
    (fake_tools.control / marker).write_text("1")
    config = _make_config(tmp_path, fake_tools)
    enforcer = NetworkEnforcer(config)
    with pytest.raises(NetworkEnforceError):
        enforcer.prepare(PUBLIC_ID)
    ws_dir = config.state_dir / "net" / PUBLIC_ID
    assert not ws_dir.exists()
    events = read_events(fake_tools.log)
    nsenter_events = [e for e in events if e["prog"] == "nsenter"]
    assert nsenter_events
    holder_pid = int(nsenter_events[0]["argv"][2])
    assert not _process_running(holder_pid)
    assert not Path(f"/proc/{holder_pid}/ns/net").exists()
    assert not _event_argvs(events, "pasta")


def test_fail_closed_on_pasta_startup_failure_stops_holder(
    tmp_path: Path, fake_tools: FakeTools, real_unshare_available
):
    del real_unshare_available
    (fake_tools.control / "pasta_fail").write_text("1")
    config = _make_config(tmp_path, fake_tools)
    enforcer = NetworkEnforcer(config)
    with pytest.raises(NetworkEnforceError, match="pasta exited during startup"):
        enforcer.prepare(PUBLIC_ID)
    ws_dir = config.state_dir / "net" / PUBLIC_ID
    assert not ws_dir.exists()
    events = read_events(fake_tools.log)
    nsenter_events = [e for e in events if e["prog"] == "nsenter"]
    holder_pid = int(nsenter_events[0]["argv"][2])
    assert not _process_running(holder_pid)
    pasta_events = [e for e in events if e["prog"] == "pasta"]
    assert len(pasta_events) == 1
    assert not _process_running(pasta_events[0]["pid"])


def test_cleanup_with_stale_pid_does_not_kill_unrelated(
    tmp_path: Path, fake_tools: FakeTools
):
    bystander = _start_bystander()
    try:
        config = _make_config(tmp_path, fake_tools)
        enforcer = NetworkEnforcer(config)
        stale = "ws_stale_1234567890"
        _write_stale_workspace(
            config.state_dir,
            stale,
            bystander_pid=bystander.pid,
            starttime=1,
        )
        assert enforcer.cleanup(stale) is True
        assert bystander.poll() is None
        assert enforcer.cleanup(stale) is False
        assert not (config.state_dir / "net" / stale).exists()

        # Missing metadata means we cannot verify ownership; never kill.
        stale_no_meta = "ws_stale_nometa_123"
        _write_stale_workspace(
            config.state_dir,
            stale_no_meta,
            bystander_pid=bystander.pid,
            starttime=1,
            include_metadata=False,
        )
        assert enforcer.cleanup(stale_no_meta) is True
        assert bystander.poll() is None
    finally:
        bystander.terminate()
        try:
            bystander.wait(timeout=2)
        except subprocess.TimeoutExpired:
            bystander.kill()
            bystander.wait(timeout=2)


def test_prepare_replaces_stale_pid_without_killing_unrelated(
    tmp_path: Path, fake_tools: FakeTools, real_unshare_available
):
    del real_unshare_available
    bystander = _start_bystander()
    config = _make_config(tmp_path, fake_tools)
    enforcer = NetworkEnforcer(config)
    stale = "ws_stale_prepare_123"
    try:
        _write_stale_workspace(
            config.state_dir,
            stale,
            bystander_pid=bystander.pid,
            starttime=1,
        )
        result = enforcer.prepare(stale)
        try:
            assert result["holder_pid"] != bystander.pid
            assert bystander.poll() is None
            assert enforcer.namespace_for(stale) == f"/proc/{result['holder_pid']}/ns/net"
        finally:
            enforcer.cleanup(stale)
        assert bystander.poll() is None
    finally:
        bystander.terminate()
        try:
            bystander.wait(timeout=2)
        except subprocess.TimeoutExpired:
            bystander.kill()
            bystander.wait(timeout=2)


def test_cleanup_verifies_starttime_and_only_kills_recorded_pids(
    tmp_path: Path, fake_tools: FakeTools, real_unshare_available
):
    del real_unshare_available
    config = _make_config(tmp_path, fake_tools)
    enforcer = NetworkEnforcer(config)
    result = enforcer.prepare(PUBLIC_ID)
    holder_pid = result["holder_pid"]
    status = enforcer.status(PUBLIC_ID)
    pasta_pid = status["pasta_pid"]
    ws_dir = config.state_dir / "net" / PUBLIC_ID
    metadata_path = ws_dir / "metadata.json"
    metadata = json.loads(metadata_path.read_text())
    # Simulate PID reuse: recorded starttime no longer matches the live holder.
    metadata["holder_starttime"] = int(metadata["holder_starttime"]) + 1
    metadata_path.write_text(json.dumps(metadata))

    bystander = _start_bystander()
    holder_handle = enforcer._children.get(holder_pid)
    try:
        assert enforcer.cleanup(PUBLIC_ID) is True
        assert bystander.poll() is None
        assert not _process_running(pasta_pid)
        # The holder did not match the tampered record so it must survive cleanup.
        assert _process_running(holder_pid)
    finally:
        bystander.terminate()
        bystander.wait(timeout=2)
        if _process_running(holder_pid):
            try:
                os.kill(holder_pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            if holder_handle is not None:
                try:
                    holder_handle.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.kill(holder_pid, signal.SIGKILL)
                    holder_handle.wait(timeout=2)


def test_status_on_corrupt_state_and_cleanup_removes_it(tmp_path: Path, fake_tools: FakeTools):
    config = _make_config(tmp_path, fake_tools)
    enforcer = NetworkEnforcer(config)
    public_id = "ws_corrupt_12345678"
    net_root = config.state_dir / "net"
    net_root.mkdir(mode=0o700)
    net_root.chmod(0o700)
    ws_dir = net_root / public_id
    ws_dir.mkdir(mode=0o700)
    ws_dir.chmod(0o700)
    (ws_dir / "metadata.json").write_text("{not json")
    status = enforcer.status(public_id)
    assert status is not None
    assert status["active"] is False
    assert status["namespace_path"] is None
    assert enforcer.namespace_for(public_id) is None
    assert enforcer.cleanup(public_id) is True
    assert not ws_dir.exists()
