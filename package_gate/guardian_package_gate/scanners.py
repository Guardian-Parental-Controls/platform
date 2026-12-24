"""Real scanner adapters for the package gate.

These adapters inspect a quarantined artifact without installing or executing
it. They are intentionally thin and fail closed: connection errors, timeouts,
malformed tool output and policy violations raise ``ScannerUnavailable`` (or
``ConfigError`` during construction), never a clean result.

``FeedBasedScanner`` in :mod:`guardian_package_gate.scanner` remains a local
fixture lookup only. Deployments should use one of the adapters here (or their
own sandboxed scanner implementing the ``Scanner`` protocol).
"""

from __future__ import annotations

import os
import shutil
import socket
import stat
import struct
import subprocess
import threading
import time
from pathlib import Path

from .errors import ConfigError, ScannerUnavailable
from .models import ArtifactInfo, FeedSnapshot, MaliciousFinding, ScanReport


def _scanner_engine_name(scanner) -> str:
    for attribute in ("engine_name", "name"):
        value = getattr(scanner, attribute, None)
        if isinstance(value, str) and value:
            return value
    return type(scanner).__name__


class ClamAVScanner:
    """clamd INSTREAM adapter over a Unix socket or TCP host/port.

    The artifact is streamed from its quarantine path using the clamd
    ``zINSTREAM`` protocol (command, length-prefixed chunks, zero-length
    terminator). Nothing is written to disk by this adapter and no artifact
    bytes are ever executed.

    Responses are parsed strictly:
      * ``stream: OK`` -> clean (wording is "clean", never "safe");
      * ``stream: <signature> FOUND`` -> malicious finding with signature name;
      * anything else / timeout / connection failure -> ScannerUnavailable.
    """

    def __init__(
        self,
        *,
        unix_socket: str | os.PathLike | None = None,
        socket_path: str | os.PathLike | None = None,
        host: str | None = None,
        port: int | None = None,
        timeout: float = 30.0,
        max_chunk: int = 64 * 1024,
        max_response_bytes: int = 4096,
        engine_name: str = "clamav-clamd",
    ):
        if unix_socket is not None and socket_path is not None:
            raise ConfigError("configure only one of unix_socket and socket_path")
        if unix_socket is None and socket_path is not None:
            unix_socket = socket_path
        if unix_socket is not None:
            if host is not None or port is not None:
                raise ConfigError("configure either unix_socket or host/port, not both")
            if isinstance(unix_socket, (bytes, bytearray)):
                raise ConfigError("unix_socket must be a path")
            socket_path = os.fspath(unix_socket)
            if not isinstance(socket_path, str) or not socket_path or "\x00" in socket_path:
                raise ConfigError("unix_socket must be a non-empty path")
            self.unix_socket: str | None = socket_path
            self.host: str | None = None
            self.port: int | None = None
        else:
            if host is None or port is None:
                raise ConfigError("clamd requires unix_socket or both host and port")
            if not isinstance(host, str) or not host or "\x00" in host or any(ch.isspace() for ch in host):
                raise ConfigError("invalid clamd host")
            if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
                raise ConfigError("clamd port must be between 1 and 65535")
            self.unix_socket = None
            self.host = host
            self.port = port
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not (0 < timeout <= 3600)
        ):
            raise ConfigError("clamd timeout must be between 0 and 3600 seconds")
        if isinstance(max_chunk, bool) or not isinstance(max_chunk, int) or not (1 <= max_chunk <= 1024 * 1024):
            raise ConfigError("max_chunk must be between 1 byte and 1 MiB")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not (64 <= max_response_bytes <= 1024 * 1024)
        ):
            raise ConfigError("max_response_bytes must be between 64 bytes and 1 MiB")
        if not isinstance(engine_name, str) or not engine_name or len(engine_name) > 120:
            raise ConfigError("invalid scanner engine_name")
        self.timeout = float(timeout)
        self.max_chunk = max_chunk
        self.max_response_bytes = max_response_bytes
        self.engine_name = engine_name
        self.name = engine_name

    def _connect(self) -> socket.socket:
        if self.unix_socket is not None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            try:
                sock.connect(self.unix_socket)
            except Exception:
                sock.close()
                raise
            return sock
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        return sock

    def _read_response(self, sock: socket.socket) -> str:
        chunks: list[bytes] = []
        total = 0
        while True:
            data = sock.recv(min(4096, self.max_response_bytes + 1 - total))
            if not data:
                break
            total += len(data)
            if total > self.max_response_bytes:
                raise ScannerUnavailable("clamd response exceeded the size limit")
            chunks.append(data)
            if b"\x00" in data:
                break
        raw = b"".join(chunks)
        if b"\x00" not in raw:
            raise ScannerUnavailable("clamd response was not NUL-terminated")
        payload = raw.split(b"\x00", 1)[0]
        if not payload:
            raise ScannerUnavailable("clamd returned an empty response")
        try:
            text = payload.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ScannerUnavailable("clamd returned a non-ASCII response") from exc
        text = text.strip()
        if len(text) > self.max_response_bytes:
            raise ScannerUnavailable("clamd response was too large")
        return text

    def scan(self, artifact: ArtifactInfo, feed: FeedSnapshot) -> ScanReport:
        del feed  # ClamAV scans content independently of advisory feeds.
        path = Path(artifact.path)
        try:
            if path.is_symlink() or not path.is_file():
                raise ScannerUnavailable("quarantined artifact path is unavailable")
            handle = open(path, "rb")
        except ScannerUnavailable:
            raise
        except OSError as exc:
            raise ScannerUnavailable("quarantined artifact could not be read") from exc

        try:
            with handle:
                try:
                    sock = self._connect()
                except (OSError, TimeoutError, socket.timeout) as exc:
                    raise ScannerUnavailable("clamd connection failed or timed out") from exc
                try:
                    try:
                        sock.sendall(b"zINSTREAM\x00")
                        while True:
                            chunk = handle.read(self.max_chunk)
                            if not chunk:
                                break
                            sock.sendall(struct.pack("!I", len(chunk)) + chunk)
                        sock.sendall(struct.pack("!I", 0))
                        response = self._read_response(sock)
                    except ScannerUnavailable:
                        raise
                    except (OSError, TimeoutError, socket.timeout) as exc:
                        raise ScannerUnavailable("clamd communication failed or timed out") from exc
                finally:
                    try:
                        sock.close()
                    except OSError:
                        pass
        finally:
            pass

        if response == "stream: OK":
            return ScanReport(status="completed", engine=self.engine_name)
        prefix = "stream: "
        if response.startswith(prefix) and response.endswith(" FOUND"):
            signature = response[len(prefix) : -len(" FOUND")].strip()
            if not signature:
                raise ScannerUnavailable("clamd reported a finding without a signature")
            clean_signature = "".join(
                ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in signature
            )[:160]
            return ScanReport(
                status="completed",
                malicious_findings=(
                    MaliciousFinding(
                        id=f"clamav:{clean_signature}",
                        summary=f"ClamAV signature {clean_signature} matched the artifact",
                    ),
                ),
                engine=self.engine_name,
            )
        if response.endswith(" ERROR"):
            detail = "".join(
                ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in response
            )[:160]
            raise ScannerUnavailable(f"clamd error: {detail}")
        raise ScannerUnavailable("clamd returned an unrecognized response")


def _read_pipe_bounded(stream, cap: int, sink: list[bytes], state: dict, key: str) -> None:
    seen = 0
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            seen += len(chunk)
            if seen > cap:
                state[key] = True
                # Keep draining without storing so the child cannot block on a
                # full pipe while the parent terminates it.
                continue
            sink.append(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


class YaraScanner:
    """External ``yara`` command adapter using argv-only subprocesses.

    Configuration validation happens eagerly: the executable must exist (or
    resolve via PATH at construction), the rule file must be a real regular
    file (symlinks are rejected), and timeout/output limits are required.
    ``subprocess`` is always called with ``shell=False`` and fixed argument
    order; no caller input is forwarded as flags.
    """

    MAX_MATCHES = 1000

    def __init__(
        self,
        *,
        rules_path: str | os.PathLike | None = None,
        rules_file: str | os.PathLike | None = None,
        rules: str | os.PathLike | None = None,
        executable: str | os.PathLike = "yara",
        timeout: float = 30.0,
        max_output_bytes: int = 1024 * 1024,
        engine_name: str = "yara-external",
    ):
        provided = [
            value
            for value in (rules_path, rules_file, rules)
            if value is not None
        ]
        if len(provided) > 1:
            raise ConfigError("configure only one of rules_path, rules_file and rules")
        if provided:
            rules_path = provided[0]
        if rules_path is None:
            raise ConfigError("yara rules_path is required")
        try:
            rules = Path(os.fspath(rules_path))
        except TypeError as exc:
            raise ConfigError("yara rules_path must be a path") from exc
        if not str(rules) or "\x00" in str(rules):
            raise ConfigError("invalid yara rules_path")
        try:
            info = rules.lstat()
        except OSError as exc:
            raise ConfigError("yara rules file does not exist") from exc
        if stat.S_ISLNK(info.st_mode):
            raise ConfigError("yara rules file must not be a symlink")
        if not stat.S_ISREG(info.st_mode):
            raise ConfigError("yara rules path must be a regular file")
        resolved_rules = rules.resolve(strict=True)
        if not resolved_rules.is_file():
            raise ConfigError("yara rules path is not a file")
        self.rules_path = resolved_rules

        try:
            exe_text = os.fspath(executable)
        except TypeError as exc:
            raise ConfigError("yara executable must be a path or command name") from exc
        if not isinstance(exe_text, str) or not exe_text or "\x00" in exe_text or len(exe_text) > 1024:
            raise ConfigError("invalid yara executable")
        if os.sep in exe_text or (os.altsep and os.altsep in exe_text):
            candidate = Path(exe_text)
            try:
                exe_info = candidate.stat()
            except OSError as exc:
                raise ConfigError("yara executable does not exist") from exc
            if not stat.S_ISREG(exe_info.st_mode) or not os.access(candidate, os.X_OK):
                raise ConfigError("yara executable is not an executable file")
            resolved_exe = str(candidate.resolve())
        else:
            found = shutil.which(exe_text)
            if not found:
                raise ConfigError("yara executable was not found on PATH")
            resolved_exe = found
        self.executable = resolved_exe

        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not (0 < timeout <= 3600)
        ):
            raise ConfigError("yara timeout must be between 0 and 3600 seconds")
        if (
            isinstance(max_output_bytes, bool)
            or not isinstance(max_output_bytes, int)
            or not (256 <= max_output_bytes <= 16 * 1024 * 1024)
        ):
            raise ConfigError("max_output_bytes must be between 256 bytes and 16 MiB")
        if not isinstance(engine_name, str) or not engine_name or len(engine_name) > 120:
            raise ConfigError("invalid scanner engine_name")
        self.timeout = float(timeout)
        self.max_output_bytes = max_output_bytes
        self.engine_name = engine_name
        self.name = engine_name

    def _run(self, artifact_path: Path) -> tuple[int, bytes, bytes]:
        argv = [
            self.executable,
            "-w",  # suppress warnings in rule files
            "-f",  # fast mode: stop after first match per string
            str(self.rules_path),
            str(artifact_path),
        ]
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                close_fds=True,
                cwd=str(artifact_path.parent),
            )
        except (OSError, ValueError) as exc:
            raise ScannerUnavailable("yara could not be started") from exc

        stdout_parts: list[bytes] = []
        stderr_parts: list[bytes] = []
        state = {"stdout_overflow": False, "stderr_overflow": False}
        threads = [
            threading.Thread(
                target=_read_pipe_bounded,
                args=(proc.stdout, self.max_output_bytes, stdout_parts, state, "stdout_overflow"),
                daemon=True,
            ),
            threading.Thread(
                target=_read_pipe_bounded,
                args=(proc.stderr, self.max_output_bytes, stderr_parts, state, "stderr_overflow"),
                daemon=True,
            ),
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + self.timeout
        timed_out = False
        overflow = False
        try:
            while True:
                returncode = proc.poll()
                if returncode is not None:
                    break
                if state["stdout_overflow"] or state["stderr_overflow"]:
                    overflow = True
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                time.sleep(0.01)
            if timed_out or overflow:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                proc.wait()
            for thread in threads:
                thread.join(timeout=1.0)
            if state["stdout_overflow"] or state["stderr_overflow"]:
                overflow = True
        finally:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
        if overflow:
            raise ScannerUnavailable("yara output exceeded the configured size limit")
        if timed_out:
            raise ScannerUnavailable("yara timed out")
        returncode = proc.returncode if proc.returncode is not None else -1
        return returncode, b"".join(stdout_parts), b"".join(stderr_parts)

    def scan(self, artifact: ArtifactInfo, feed: FeedSnapshot) -> ScanReport:
        del feed  # YARA rules are configured locally; no feed needed.
        path = Path(artifact.path)
        try:
            if path.is_symlink() or not path.is_file():
                raise ScannerUnavailable("quarantined artifact path is unavailable")
            resolved_path = path.resolve(strict=True)
        except ScannerUnavailable:
            raise
        except OSError as exc:
            raise ScannerUnavailable("quarantined artifact path is unavailable") from exc
        returncode, stdout_bytes, stderr_bytes = self._run(resolved_path)
        if returncode != 0:
            detail = stderr_bytes.decode("utf-8", errors="replace").strip()
            detail = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in detail)[:160]
            raise ScannerUnavailable(
                f"yara exited with status {returncode}" + (f": {detail}" if detail else "")
            )
        try:
            text = stdout_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ScannerUnavailable("yara returned non-UTF-8 output") from exc
        findings: list[MaliciousFinding] = []
        seen: set[str] = set()
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if len(findings) >= self.MAX_MATCHES:
                raise ScannerUnavailable("yara returned too many matches")
            rule = line.split(None, 1)[0]
            rule = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in rule)[:120]
            if not rule:
                continue
            finding_id = f"yara:{rule}"
            if finding_id in seen:
                continue
            seen.add(finding_id)
            snippet = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in line)[:200]
            findings.append(
                MaliciousFinding(
                    id=finding_id,
                    summary=f"YARA rule {rule} matched: {snippet}",
                )
            )
        return ScanReport(
            status="completed",
            malicious_findings=tuple(findings),
            engine=self.engine_name,
        )


# Common alternative name used by integrations.
ExternalYaraScanner = YaraScanner


class CompositeScanner:
    """Run multiple Scanner adapters as one fail-closed scanner.

    Semantics:
      * any malicious finding from any child makes the composite report it;
      * vulnerability findings accumulate across children;
      * any ScannerUnavailable (or non-completed child report) raises
        ScannerUnavailable, so the gate holds the artifact;
      * engine name is deterministic: explicit ``engine_name`` or child names
        joined in configured order with ``+``.
    """

    def __init__(self, scanners, *, engine_name: str | None = None):
        scanners = tuple(scanners)
        if not scanners:
            raise ConfigError("CompositeScanner requires at least one scanner")
        for item in scanners:
            if not hasattr(item, "scan"):
                raise ConfigError("CompositeScanner children must implement scan()")
        self.scanners = scanners
        if engine_name is not None:
            if not isinstance(engine_name, str) or not engine_name or len(engine_name) > 120:
                raise ConfigError("invalid composite engine_name")
            self.engine_name = engine_name
        else:
            self.engine_name = "+".join(_scanner_engine_name(s) for s in scanners)[:120]
        self.name = self.engine_name

    def scan(self, artifact: ArtifactInfo, feed: FeedSnapshot) -> ScanReport:
        malicious: list[MaliciousFinding] = []
        vulnerabilities = []
        seen_malicious: set[tuple[str, str]] = set()
        seen_vulnerabilities: set[tuple[str, str, str, tuple[str, ...]]] = set()
        for scanner in self.scanners:
            name = _scanner_engine_name(scanner)
            try:
                report = scanner.scan(artifact, feed)
            except ScannerUnavailable:
                raise
            except Exception as exc:
                raise ScannerUnavailable(f"scanner {name} failed") from exc
            if not isinstance(report, ScanReport) or report.status != "completed":
                raise ScannerUnavailable(f"scanner {name} did not complete")
            for finding in report.malicious_findings:
                key = (finding.id, finding.summary)
                if key not in seen_malicious:
                    seen_malicious.add(key)
                    malicious.append(finding)
            for finding in report.vulnerabilities:
                key = (
                    finding.id,
                    finding.summary,
                    finding.severity,
                    tuple(finding.fixed_versions),
                )
                if key not in seen_vulnerabilities:
                    seen_vulnerabilities.add(key)
                    vulnerabilities.append(finding)
        return ScanReport(
            status="completed",
            malicious_findings=tuple(malicious),
            vulnerabilities=tuple(vulnerabilities),
            engine=self.engine_name,
        )


# Alternative name used by integrations.
ChainedScanner = CompositeScanner
