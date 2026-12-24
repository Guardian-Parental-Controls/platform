from __future__ import annotations

import hashlib
import os
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

from guardian_package_gate import (
    ArtifactInfo,
    ChainedScanner,
    ClamAVScanner,
    CompositeScanner,
    ConfigError,
    ExternalYaraScanner,
    FeedSnapshot,
    MaliciousFinding,
    ScanReport,
    ScannerUnavailable,
    VulnerabilityFinding,
    YaraScanner,
)


def _artifact(tmp_path: Path, data: bytes = b"payload-bytes") -> ArtifactInfo:
    path = tmp_path / "artifact.bin"
    path.write_bytes(data)
    return ArtifactInfo(
        path=path,
        ecosystem="pypi",
        name="demo",
        version="1.0.0",
        filename="demo-1.0.0-py3-none-any.whl",
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        upstream_identity="pypi:test",
        source_verified=True,
    )


FEED = FeedSnapshot(advisory_version="a", malicious_version="m")


def _recv_exact(conn: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise ConnectionError("peer closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class FakeClamd:
    """Minimal zINSTREAM server over TCP or Unix socket for tests."""

    def __init__(self, mode: str = "ok", *, unix_path: str | None = None, delay: float = 0.0):
        self.mode = mode
        self.delay = delay
        self.received = bytearray()
        self.chunks: list[int] = []
        self._stop = threading.Event()
        if unix_path is not None:
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                os.unlink(unix_path)
            except FileNotFoundError:
                pass
            self._sock.bind(unix_path)
            self.address = unix_path
        else:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind(("127.0.0.1", 0))
            self._sock.listen(1)
            self.address = None
            self.port = self._sock.getsockname()[1]
        self._sock.listen(1)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(2.0)
                    self._handle(conn)
                except (OSError, ConnectionError):
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
                break
        finally:
            pass

    def _handle(self, conn: socket.socket) -> None:
        command = bytearray()
        while not command.endswith(b"\x00"):
            chunk = conn.recv(1)
            if not chunk:
                return
            command.extend(chunk)
            if len(command) > 64:
                return
        if bytes(command) != b"zINSTREAM\x00":
            return
        while True:
            raw_len = _recv_exact(conn, 4)
            length = struct.unpack("!I", raw_len)[0]
            if length == 0:
                break
            self.chunks.append(length)
            data = _recv_exact(conn, length)
            self.received.extend(data)
        if self.mode == "hang":
            time.sleep(self.delay or 0.6)
            return
        if self.mode == "ok":
            conn.sendall(b"stream: OK\x00")
        elif self.mode == "found":
            conn.sendall(b"stream: Test.Signature.1 FOUND\x00")
        elif self.mode == "error":
            conn.sendall(b"stream: Can't allocate memory ERROR\x00")
        elif self.mode == "garbage":
            conn.sendall(b"unexpected response\x00")
        elif self.mode == "no-nul":
            conn.sendall(b"stream: OK")
        elif self.mode == "oversize":
            conn.sendall(b"stream: " + b"A" * 5000)
        elif self.mode == "close":
            return

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        if getattr(self, "address", None):
            try:
                os.unlink(self.address)
            except FileNotFoundError:
                pass


def test_clamav_scanner_streams_chunked_bytes_over_tcp_ok(tmp_path):
    payload = bytes(range(256)) * 8 + b"tail"
    artifact = _artifact(tmp_path, payload)
    server = FakeClamd("ok")
    try:
        scanner = ClamAVScanner(
            host="127.0.0.1", port=server.port, timeout=2.0, max_chunk=100
        )
        report = scanner.scan(artifact, FEED)
        assert report.status == "completed"
        assert report.malicious_findings == ()
        assert report.engine == "clamav-clamd"
        assert bytes(server.received) == payload
        assert server.chunks
        assert max(server.chunks) <= 100
        # Adapter never modifies or executes the quarantined artifact.
        assert artifact.path.read_bytes() == payload
    finally:
        server.stop()


def test_clamav_scanner_found_maps_signature_to_malicious(tmp_path):
    artifact = _artifact(tmp_path)
    server = FakeClamd("found")
    try:
        scanner = ClamAVScanner(host="127.0.0.1", port=server.port, timeout=2.0)
        report = scanner.scan(artifact, FEED)
        assert report.status == "completed"
        assert len(report.malicious_findings) == 1
        finding = report.malicious_findings[0]
        assert finding.id == "clamav:Test.Signature.1"
        assert "Test.Signature.1" in finding.summary
        assert "clean" not in finding.summary.lower()
    finally:
        server.stop()


def test_clamav_scanner_unix_socket_ok_and_found(tmp_path):
    art = _artifact(tmp_path)
    sock_path = str(tmp_path / "clamd.sock")
    server = FakeClamd("found", unix_path=sock_path)
    try:
        scanner = ClamAVScanner(unix_socket=sock_path, timeout=2.0)
        report = scanner.scan(art, FEED)
        assert report.malicious_findings[0].id == "clamav:Test.Signature.1"
        assert bytes(server.received) == b"payload-bytes"
    finally:
        server.stop()


@pytest.mark.parametrize(
    "mode", ["error", "garbage", "no-nul", "oversize", "close", "hang"]
)
def test_clamav_scanner_failures_raise_unavailable(tmp_path, mode):
    artifact = _artifact(tmp_path)
    server = FakeClamd(mode, delay=0.5)
    try:
        scanner = ClamAVScanner(
            host="127.0.0.1",
            port=server.port,
            timeout=0.2,
            max_response_bytes=256,
        )
        with pytest.raises(ScannerUnavailable):
            scanner.scan(artifact, FEED)
    finally:
        server.stop()


def test_clamav_scanner_connection_refused_and_missing_artifact_raise_unavailable(tmp_path):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    scanner = ClamAVScanner(host="127.0.0.1", port=port, timeout=0.5)
    artifact = _artifact(tmp_path)
    with pytest.raises(ScannerUnavailable):
        scanner.scan(artifact, FEED)
    server = FakeClamd("ok")
    try:
        scanner = ClamAVScanner(host="127.0.0.1", port=server.port, timeout=1.0)
        artifact.path.unlink()
        with pytest.raises(ScannerUnavailable):
            scanner.scan(artifact, FEED)
    finally:
        server.stop()


def test_clamav_scanner_config_validation():
    with pytest.raises(ConfigError):
        ClamAVScanner()
    with pytest.raises(ConfigError):
        ClamAVScanner(host="127.0.0.1")
    with pytest.raises(ConfigError):
        ClamAVScanner(unix_socket="/tmp/x.sock", host="127.0.0.1", port=3310)
    with pytest.raises(ConfigError):
        ClamAVScanner(host="127.0.0.1", port=0)
    with pytest.raises(ConfigError):
        ClamAVScanner(host="127.0.0.1", port=70000)
    with pytest.raises(ConfigError):
        ClamAVScanner(host="bad host", port=3310)
    with pytest.raises(ConfigError):
        ClamAVScanner(unix_socket="/tmp/x.sock", timeout=0)
    with pytest.raises(ConfigError):
        ClamAVScanner(unix_socket="/tmp/x.sock", max_chunk=0)
    with pytest.raises(ConfigError):
        ClamAVScanner(unix_socket="/tmp/x.sock", max_response_bytes=10)
    assert ClamAVScanner(socket_path="/tmp/x.sock").unix_socket == "/tmp/x.sock"
    with pytest.raises(ConfigError):
        ClamAVScanner(unix_socket="/tmp/x.sock", socket_path="/tmp/y.sock")


def _make_fake_yara(tmp_path: Path, body: str) -> Path:
    script = tmp_path / "fake-yara.sh"
    script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    script.chmod(0o755)
    return script


def _rules(tmp_path: Path) -> Path:
    rules = tmp_path / "rules.yar"
    rules.write_text("rule rule_evil { condition: false }\n", encoding="utf-8")
    return rules


def test_yara_scanner_matches_clean_and_fixed_argv(tmp_path):
    log = tmp_path / "argv.log"
    script = _make_fake_yara(
        tmp_path,
        f'printf "%s\\n" "$@" > "{log}"\n'
        'target=""\n'
        'for arg in "$@"; do target="$arg"; done\n'
        'if grep -q MALWARE "$target" 2>/dev/null; then\n'
        '  printf "rule_evil [tag1] %s\\n" "$target"\n'
        '  printf "rule_evil %s\\n" "$target"\n'
        '  printf "rule_second %s\\n" "$target"\n'
        "fi\n",
    )
    rules = _rules(tmp_path)
    scanner = YaraScanner(rules_path=rules, executable=script, timeout=2.0)
    bad = _artifact(tmp_path, b"MALWARE")
    report = scanner.scan(bad, FEED)
    assert report.status == "completed"
    assert report.engine == "yara-external"
    ids = [item.id for item in report.malicious_findings]
    assert ids == ["yara:rule_evil", "yara:rule_second"]
    assert "rule_evil" in report.malicious_findings[0].summary
    argv = log.read_text().splitlines()
    assert argv[:3] == ["-w", "-f", str(rules.resolve())]
    assert argv[3] == str(bad.path.resolve())
    assert len(argv) == 4

    clean_path = tmp_path / "clean.bin"
    clean_path.write_bytes(b"ordinary bytes")
    clean_artifact = ArtifactInfo(
        path=clean_path,
        ecosystem="pypi",
        name="clean",
        version="1.0.0",
        filename="clean-1.0.0-py3-none-any.whl",
        size=13,
        sha256=hashlib.sha256(b"ordinary bytes").hexdigest(),
        upstream_identity="pypi:test",
        source_verified=True,
    )
    clean_report = scanner.scan(clean_artifact, FEED)
    assert clean_report.status == "completed"
    assert clean_report.malicious_findings == ()


def test_yara_scanner_exit_error_timeout_output_cap_and_missing_exec(tmp_path):
    rules = _rules(tmp_path)
    artifact = _artifact(tmp_path)
    error_script = _make_fake_yara(tmp_path, 'echo "bad rules" >&2\nexit 2\n')
    scanner = YaraScanner(rules_path=rules, executable=error_script, timeout=1.0)
    with pytest.raises(ScannerUnavailable):
        scanner.scan(artifact, FEED)

    slow_script = _make_fake_yara(tmp_path, "sleep 2\n")
    scanner = YaraScanner(rules_path=rules, executable=slow_script, timeout=0.2)
    with pytest.raises(ScannerUnavailable):
        scanner.scan(artifact, FEED)

    flood_script = _make_fake_yara(
        tmp_path,
        'i=0\nwhile [ $i -lt 200 ]; do printf "rule_%s /tmp/file\\n" "$i"; i=$((i+1)); done\n',
    )
    scanner = YaraScanner(
        rules_path=rules, executable=flood_script, timeout=2.0, max_output_bytes=256
    )
    with pytest.raises(ScannerUnavailable):
        scanner.scan(artifact, FEED)

    gone_script = _make_fake_yara(tmp_path, "exit 0\n")
    scanner = YaraScanner(rules_path=rules, executable=gone_script, timeout=1.0)
    gone_script.unlink()
    with pytest.raises(ScannerUnavailable):
        scanner.scan(artifact, FEED)


def test_yara_scanner_config_validation(tmp_path):
    rules = _rules(tmp_path)
    script = _make_fake_yara(tmp_path, "exit 0\n")
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=tmp_path / "missing.yar", executable=script)
    directory_rules = tmp_path / "dir.yar"
    directory_rules.mkdir()
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=directory_rules, executable=script)
    link = tmp_path / "link.yar"
    os.symlink(rules, link)
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=link, executable=script)
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=rules, executable=tmp_path / "no-such-yara")
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=rules, executable=script, timeout=0)
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=rules, executable=script, max_output_bytes=10)
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=rules, executable=script, engine_name="")
    assert YaraScanner(rules_file=rules, executable=script).rules_path == rules.resolve()
    with pytest.raises(ConfigError):
        YaraScanner(rules_path=rules, rules=rules, executable=script)
    assert ExternalYaraScanner is YaraScanner


class _StaticScanner:
    def __init__(self, name="a", *, malicious=(), vulns=(), status="completed", raises=False):
        self.engine_name = name
        self.malicious = tuple(malicious)
        self.vulns = tuple(vulns)
        self.status = status
        self.raises = raises

    def scan(self, artifact, feed):
        if self.raises:
            raise ScannerUnavailable(f"{self.engine_name} offline")
        return ScanReport(
            status=self.status,
            malicious_findings=self.malicious,
            vulnerabilities=self.vulns,
            engine=self.engine_name,
        )


def test_composite_scanner_aggregates_and_fails_closed(tmp_path):
    artifact = _artifact(tmp_path)
    malicious = MaliciousFinding("m1", "malware")
    vuln = VulnerabilityFinding("CVE-1", "bad", "high", ("1.0.1",))
    composite = CompositeScanner(
        [
            _StaticScanner("clamav", malicious=(malicious,)),
            _StaticScanner("yara", vulns=(vuln,)),
            _StaticScanner("feed"),
        ]
    )
    assert composite.engine_name == "clamav+yara+feed"
    report = composite.scan(artifact, FEED)
    assert report.status == "completed"
    assert report.engine == "clamav+yara+feed"
    assert report.malicious_findings == (malicious,)
    assert report.vulnerabilities == (vuln,)

    with pytest.raises(ScannerUnavailable):
        CompositeScanner(
            [_StaticScanner("a"), _StaticScanner("b", raises=True)]
        ).scan(artifact, FEED)
    with pytest.raises(ScannerUnavailable):
        CompositeScanner(
            [_StaticScanner("a"), _StaticScanner("b", status="failed")]
        ).scan(artifact, FEED)
    with pytest.raises(ConfigError):
        CompositeScanner([])
    with pytest.raises(ConfigError):
        CompositeScanner([object()])
    assert ChainedScanner is CompositeScanner
    explicit = CompositeScanner([_StaticScanner("a")], engine_name="custom-engine")
    assert explicit.scan(artifact, FEED).engine == "custom-engine"
