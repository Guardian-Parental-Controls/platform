"""Rootless per-workspace network enforcement using user+net namespaces, nft, and pasta."""

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Iterable

from .config import (
    NetEnforceConfig,
    validate_ipv4,
    validate_ports,
    validate_public_id,
)
from .errors import NetworkEnforceError
from .fs import atomic_write_private, ensure_private_dir
from .proc import (
    process_matches,
    read_cmdline,
    read_ns_link,
    read_starttime,
    terminate_verified_process,
)
from .rules import TABLE_NAME, network_rules

_CHILD_ENV = {
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
}
_METADATA_NAME = "metadata.json"
_HOLDER_PID_NAME = "holder.pid"
_HOLDER_START_NAME = "holder.starttime"
_PASTA_PID_NAME = "pasta.pid"
_PASTA_START_NAME = "pasta.starttime"
_PASTA_READY_NAME = "pasta.ready"
_RULES_NAME = "rules.nft"
_LOCK_NAME = "lock"


def _tail(path: Path, limit: int = 1000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", "replace").strip()


class NetworkEnforcer:
    """Manage per-workspace gateway-only network namespaces."""

    def __init__(self, config: NetEnforceConfig):
        if not isinstance(config, NetEnforceConfig):
            raise NetworkEnforceError("config must be a NetEnforceConfig instance.")
        self.config = config
        # Validate the shared tools that are not part of the public config.
        self._ip_path = self._resolve_system_tool("ip")
        self._sleep_path = self._resolve_system_tool("sleep")
        self._children: dict[int, subprocess.Popen] = {}
        self._self_netns = os.readlink("/proc/self/ns/net")
        self._self_userns = os.readlink("/proc/self/ns/user")

    # ------------------------------------------------------------------ tools

    @staticmethod
    def _resolve_system_tool(name: str) -> Path:
        candidates = [Path("/usr/bin") / name, Path("/bin") / name]
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
        for candidate in candidates:
            try:
                if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
                    return candidate
            except OSError:
                continue
        raise NetworkEnforceError(f"Required host tool not found or not executable: {name}")

    @property
    def _net_root(self) -> Path:
        return self.config.state_dir / "net"

    def _workspace_dir(self, public_id: str) -> Path:
        return self._net_root / public_id

    @contextlib.contextmanager
    def _workspace_lock(self, ws_dir: Path):
        lock_path = ws_dir / _LOCK_NAME
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise NetworkEnforceError(f"Could not open workspace lock {lock_path}: {exc}") from exc
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError as exc:
                raise NetworkEnforceError(f"Could not lock workspace state: {exc}") from exc
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    # -------------------------------------------------------------- metadata

    def _metadata_path(self, ws_dir: Path) -> Path:
        return ws_dir / _METADATA_NAME

    def _read_metadata(self, ws_dir: Path, public_id: str) -> dict | None:
        path = self._metadata_path(ws_dir)
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError:
            return None
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return None
        if not isinstance(data, dict):
            return None
        if data.get("public_id") != public_id:
            return None
        holder_pid = data.get("holder_pid")
        holder_start = data.get("holder_starttime")
        holder_argv = data.get("holder_argv")
        netns_link = data.get("netns_link")
        userns_link = data.get("userns_link")
        if (
            isinstance(holder_pid, bool)
            or not isinstance(holder_pid, int)
            or holder_pid <= 1
        ):
            return None
        if (
            isinstance(holder_start, bool)
            or not isinstance(holder_start, int)
            or holder_start < 0
        ):
            return None
        if (
            not isinstance(holder_argv, list)
            or not holder_argv
            or not all(isinstance(part, str) for part in holder_argv)
        ):
            return None
        if not isinstance(netns_link, str) or not netns_link.startswith("net:["):
            return None
        if not isinstance(userns_link, str) or not userns_link.startswith("user:["):
            return None
        return data

    def _write_metadata(self, ws_dir: Path, metadata: dict) -> None:
        atomic_write_private(
            self._metadata_path(ws_dir),
            json.dumps(metadata, sort_keys=True, indent=2) + "\n",
        )

    def _write_holder_files(self, ws_dir: Path, metadata: dict) -> None:
        atomic_write_private(ws_dir / _HOLDER_PID_NAME, f"{metadata['holder_pid']}\n")
        atomic_write_private(ws_dir / _HOLDER_START_NAME, f"{metadata['holder_starttime']}\n")

    def _write_pasta_files(self, ws_dir: Path, metadata: dict) -> None:
        pid = metadata.get("pasta_pid")
        start = metadata.get("pasta_starttime")
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 1 and isinstance(start, int):
            atomic_write_private(ws_dir / _PASTA_PID_NAME, f"{pid}\n")
            atomic_write_private(ws_dir / _PASTA_START_NAME, f"{start}\n")
        else:
            for name in (_PASTA_PID_NAME, _PASTA_START_NAME):
                try:
                    (ws_dir / name).unlink()
                except FileNotFoundError:
                    pass

    def _clear_stale_files(self, ws_dir: Path) -> None:
        for name in (
            _METADATA_NAME,
            _HOLDER_PID_NAME,
            _HOLDER_START_NAME,
            _PASTA_PID_NAME,
            _PASTA_START_NAME,
            _PASTA_READY_NAME,
            _RULES_NAME,
        ):
            try:
                (ws_dir / name).unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise NetworkEnforceError(f"Could not remove stale state file {name}: {exc}") from exc

    # --------------------------------------------------------- holder process

    def _holder_valid(self, metadata: dict, public_id: str) -> bool:
        if metadata.get("public_id") != public_id:
            return False
        pid = metadata.get("holder_pid")
        start = metadata.get("holder_starttime")
        argv = metadata.get("holder_argv")
        net_link = metadata.get("netns_link")
        user_link = metadata.get("userns_link")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            return False
        if not isinstance(start, int) or isinstance(start, bool):
            return False
        if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
            return False
        if metadata.get("namespace_path") not in (None, f"/proc/{pid}/ns/net"):
            return False
        if not isinstance(net_link, str) or net_link == self._self_netns:
            return False
        if not isinstance(user_link, str):
            return False
        return process_matches(
            pid,
            start,
            argv,
            netns_link=net_link,
            userns_link=user_link,
        )

    def _create_holder(self, ws_dir: Path, public_id: str) -> dict:
        holder_argv = [str(self._sleep_path), "infinity"]
        argv = [
            str(self.config.unshare_path),
            "--user",
            "--map-root-user",
            "--map-auto",
            "--net",
            str(self._sleep_path),
            "infinity",
        ]
        log_path = ws_dir / "holder.log"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            log_fd = os.open(log_path, flags, 0o600)
        except OSError as exc:
            raise NetworkEnforceError(f"Could not open holder log: {exc}") from exc
        proc: subprocess.Popen | None = None
        try:
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=log_fd,
                    start_new_session=True,
                    close_fds=True,
                    env=_CHILD_ENV,
                    shell=False,
                )
            except OSError as exc:
                raise NetworkEnforceError(f"Could not start namespace holder: {exc}") from exc
        finally:
            try:
                os.close(log_fd)
            except OSError:
                pass
        if proc is None:
            raise NetworkEnforceError("Could not start namespace holder.")
        pid = proc.pid
        self._children[pid] = proc

        try:
            deadline = time.monotonic() + max(0.5, min(self.config.command_timeout, 30.0))
            starttime: int | None = None
            net_link: str | None = None
            user_link: str | None = None
            while True:
                if proc.poll() is not None:
                    raise NetworkEnforceError(
                        f"Namespace holder exited during startup (rc={proc.returncode}): {_tail(log_path)}"
                    )
                if time.monotonic() >= deadline:
                    raise NetworkEnforceError("Timed out waiting for workspace namespace holder.")
                candidate_start = read_starttime(pid)
                candidate_cmd = read_cmdline(pid)
                candidate_net = read_ns_link(pid, "net")
                candidate_user = read_ns_link(pid, "user")
                if (
                    candidate_start is not None
                    and candidate_cmd == holder_argv
                    and candidate_net is not None
                    and candidate_user is not None
                    and candidate_net != self._self_netns
                    and candidate_user != self._self_userns
                ):
                    starttime = candidate_start
                    net_link = candidate_net
                    user_link = candidate_user
                    break
                time.sleep(0.01)

            metadata = {
                "public_id": public_id,
                "namespace_path": f"/proc/{pid}/ns/net",
                "holder_pid": pid,
                "holder_starttime": starttime,
                "holder_argv": holder_argv,
                "unshare_argv": argv,
                "netns_link": net_link,
                "userns_link": user_link,
                "mode": "gateway-only",
                "gateway_host": None,
                "gateway_ports": [],
                "rules_installed": False,
                "pasta_started": False,
                "pasta_pid": None,
                "pasta_starttime": None,
                "pasta_argv": None,
                "pasta_cmdline": None,
            }
            # Write metadata before pid files so failure cleanup can verify exact PIDs.
            self._write_metadata(ws_dir, metadata)
            self._write_holder_files(ws_dir, metadata)
            return metadata
        except Exception:
            self._stop_own_child(pid, proc)
            raise

    def _stop_own_child(self, pid: int, proc: subprocess.Popen, timeout: float = 1.0) -> None:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        pass
        except OSError:
            pass
        finally:
            self._children.pop(pid, None)

    # ------------------------------------------------------------- namespace

    def _run_nsenter(
        self,
        holder_pid: int,
        argv: list[str],
        *,
        input_data: bytes | None = None,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess:
        command = [
            str(self.config.nsenter_path),
            "--target",
            str(holder_pid),
            "--user",
            "--net",
            "--preserve-credentials",
            *argv,
        ]
        try:
            return subprocess.run(
                command,
                input=input_data,
                capture_output=True,
                timeout=float(timeout if timeout is not None else self.config.command_timeout),
                check=False,
                shell=False,
                env=_CHILD_ENV,
            )
        except subprocess.TimeoutExpired as exc:
            raise NetworkEnforceError(f"Command in workspace namespace timed out: {argv[0]}") from exc
        except OSError as exc:
            raise NetworkEnforceError(f"Could not execute in workspace namespace: {exc}") from exc

    @staticmethod
    def _detail(completed: subprocess.CompletedProcess, limit: int = 500) -> str:
        raw = b""
        if completed.stderr:
            raw = completed.stderr
        elif completed.stdout:
            raw = completed.stdout
        text = raw.decode("utf-8", "replace").strip()
        return text[-limit:] if len(text) > limit else text

    def _setup_loopback(self, holder_pid: int) -> None:
        completed = self._run_nsenter(holder_pid, [str(self._ip_path), "link", "set", "lo", "up"])
        if completed.returncode != 0:
            raise NetworkEnforceError(
                f"Could not bring up loopback in workspace namespace: {self._detail(completed)}"
            )

    def _check_rules(self, holder_pid: int, rules: str) -> None:
        completed = self._run_nsenter(
            holder_pid,
            [str(self.config.nft_path), "-c", "-f", "-"],
            input_data=rules.encode("utf-8"),
        )
        if completed.returncode != 0:
            raise NetworkEnforceError(
                f"nftables syntax check failed in workspace namespace: {self._detail(completed)}"
            )

    def _apply_rules(self, holder_pid: int, rules: str) -> None:
        completed = self._run_nsenter(
            holder_pid,
            [str(self.config.nft_path), "-f", "-"],
            input_data=rules.encode("utf-8"),
        )
        if completed.returncode != 0:
            raise NetworkEnforceError(
                f"nftables apply failed in workspace namespace: {self._detail(completed)}"
            )

    def _verify_rules(self, holder_pid: int, gateway_host: str, gateway_ports: Iterable[int]) -> None:
        completed = self._run_nsenter(
            holder_pid,
            [str(self.config.nft_path), "list", "table", "inet", TABLE_NAME],
        )
        if completed.returncode != 0:
            raise NetworkEnforceError(
                f"Could not verify nftables rules in workspace namespace: {self._detail(completed)}"
            )
        text = (completed.stdout or b"").decode("utf-8", "replace")
        required = ["policy drop", gateway_host, "dport 53"]
        if "table inet " + TABLE_NAME not in text:
            raise NetworkEnforceError("Installed nftables table is missing from workspace namespace.")
        for token in required:
            if token not in text:
                raise NetworkEnforceError(
                    f"Installed nftables ruleset failed verification (missing {token!r})."
                )
        for port in gateway_ports:
            if str(port) not in text:
                raise NetworkEnforceError(
                    f"Installed nftables ruleset failed verification (missing port {port})."
                )

    # ----------------------------------------------------------------- pasta

    @staticmethod
    def _guest_address(gateway_host: str) -> str:
        gateway = ipaddress.IPv4Address(gateway_host)
        network = ipaddress.IPv4Network(f"{gateway}/24", strict=False)
        if gateway in (network.network_address, network.broadcast_address):
            raise NetworkEnforceError(
                "gateway_host must be a usable host address within its /24 for pasta."
            )
        for offset in (15, 2, 3, 4, 5, 10, 20):
            candidate = ipaddress.IPv4Address(int(network.network_address) + offset)
            if candidate != gateway and candidate not in (
                network.network_address,
                network.broadcast_address,
            ):
                return str(candidate)
        for candidate in network.hosts():
            if candidate != gateway:
                return str(candidate)
        raise NetworkEnforceError("Could not derive a guest address from gateway_host.")

    @staticmethod
    def _read_host_dns_server() -> str | None:
        try:
            text = Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        ipv6_fallback: str | None = None
        for line in text.splitlines():
            stripped = line.split("#", 1)[0].strip()
            if not stripped:
                continue
            parts = stripped.split()
            if len(parts) < 2 or parts[0] != "nameserver":
                continue
            try:
                address = ipaddress.ip_address(parts[1])
            except ValueError:
                continue
            if isinstance(address, ipaddress.IPv4Address):
                return str(address)
            if ipv6_fallback is None:
                ipv6_fallback = str(address)
        return ipv6_fallback

    def _pasta_expected_argv(
        self,
        gateway_host: str,
        dns_servers: tuple[str, ...],
        holder_pid: int,
        ready_path: Path,
    ) -> list[str]:
        guest = self._guest_address(gateway_host)
        argv = [
            str(self.config.pasta_path),
            "--foreground",
            "--quiet",
            "--no-netns-quit",
            "--config-net",
            "-4",
            "--address",
            f"{guest}/24",
            "--gateway",
            gateway_host,
            "--map-host-loopback",
            gateway_host,
            "--dns",
            gateway_host,
        ]
        for server in dns_servers:
            if server != gateway_host:
                argv.extend(["--dns", server])
        argv.extend(["--dns-forward", gateway_host])
        host_dns = self._read_host_dns_server()
        if host_dns:
            argv.extend(["--dns-host", host_dns])
        argv.extend(["--pid", str(ready_path), str(holder_pid)])
        return argv

    def _pasta_valid(self, metadata: dict) -> bool:
        pid = metadata.get("pasta_pid")
        start = metadata.get("pasta_starttime")
        cmdline = metadata.get("pasta_cmdline") or metadata.get("pasta_argv")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            return False
        if not isinstance(start, int) or isinstance(start, bool):
            return False
        if not isinstance(cmdline, list) or not cmdline or not all(isinstance(x, str) for x in cmdline):
            return False
        target = metadata.get("holder_pid")
        if str(target) not in cmdline:
            return False
        return process_matches(pid, start, cmdline)

    def _start_pasta(
        self,
        ws_dir: Path,
        metadata: dict,
        gateway_host: str,
        dns_servers: tuple[str, ...],
    ) -> dict:
        holder_pid = metadata["holder_pid"]
        ready_path = ws_dir / _PASTA_READY_NAME
        try:
            ready_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise NetworkEnforceError(f"Could not remove stale pasta ready file: {exc}") from exc

        argv = self._pasta_expected_argv(gateway_host, dns_servers, holder_pid, ready_path)
        log_path = ws_dir / "pasta.log"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            log_fd = os.open(log_path, flags, 0o600)
        except OSError as exc:
            raise NetworkEnforceError(f"Could not open pasta log: {exc}") from exc
        proc: subprocess.Popen | None = None
        try:
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=log_fd,
                    start_new_session=True,
                    close_fds=True,
                    env=_CHILD_ENV,
                    shell=False,
                )
            except OSError as exc:
                raise NetworkEnforceError(f"Could not start pasta: {exc}") from exc
        finally:
            try:
                os.close(log_fd)
            except OSError:
                pass
        if proc is None:
            raise NetworkEnforceError("Could not start pasta.")
        pid = proc.pid
        self._children[pid] = proc
        try:
            deadline = time.monotonic() + max(0.5, min(self.config.command_timeout, 30.0))
            ready = False
            while True:
                if proc.poll() is not None:
                    raise NetworkEnforceError(
                        f"pasta exited during startup (rc={proc.returncode}): {_tail(log_path)}"
                    )
                if time.monotonic() >= deadline:
                    raise NetworkEnforceError("Timed out waiting for pasta to initialise.")
                try:
                    content = ready_path.read_text(encoding="utf-8").strip()
                except OSError:
                    content = ""
                if content:
                    try:
                        ready_pid = int(content)
                    except ValueError:
                        ready_pid = -1
                    if ready_pid == pid:
                        ready = True
                        break
                    raise NetworkEnforceError(
                        f"pasta ready file contains unexpected PID {content!r} (spawned {pid})."
                    )
                time.sleep(0.01)
            if not ready:
                raise NetworkEnforceError("pasta did not signal readiness.")
            starttime = read_starttime(pid)
            cmdline = read_cmdline(pid)
            if starttime is None or not cmdline:
                raise NetworkEnforceError("Could not record pasta process identity.")
            metadata = dict(metadata)
            metadata.update(
                {
                    "pasta_pid": pid,
                    "pasta_starttime": starttime,
                    "pasta_argv": argv,
                    "pasta_cmdline": cmdline,
                    "pasta_started": True,
                }
            )
            self._write_pasta_files(ws_dir, metadata)
            self._write_metadata(ws_dir, metadata)
            try:
                ready_path.unlink()
            except OSError:
                pass
            return metadata
        except Exception:
            self._stop_own_child(pid, proc)
            try:
                ready_path.unlink()
            except OSError:
                pass
            raise

    # ------------------------------------------------------------------- api

    def prepare(
        self,
        public_id: str,
        *,
        gateway_ports: tuple[int, ...] | None = None,
        gateway_host: str | None = None,
    ) -> dict:
        public_id = validate_public_id(public_id)
        effective_ports = (
            self.config.gateway_ports
            if gateway_ports is None
            else validate_ports(gateway_ports)
        )
        effective_host = (
            self.config.gateway_host
            if gateway_host is None
            else validate_ipv4(gateway_host, field="gateway_host")
        )
        self._guest_address(effective_host)  # validate /24 usability before creating state

        ensure_private_dir(self._net_root, create=True, parents=False)
        ws_dir = self._workspace_dir(public_id)
        ensure_private_dir(ws_dir, create=True, parents=False)

        with self._workspace_lock(ws_dir):
            metadata: dict | None = None
            try:
                existing = self._read_metadata(ws_dir, public_id)
                if existing is not None and self._holder_valid(existing, public_id):
                    metadata = existing
                else:
                    self._clear_stale_files(ws_dir)
                    metadata = self._create_holder(ws_dir, public_id)

                holder_pid = metadata["holder_pid"]
                self._setup_loopback(holder_pid)

                rules = network_rules(
                    effective_host,
                    effective_ports,
                    self.config.dns_servers,
                    self.config.allow_icmp,
                )
                self._check_rules(holder_pid, rules)
                self._apply_rules(holder_pid, rules)
                self._verify_rules(holder_pid, effective_host, effective_ports)

                metadata = dict(metadata)
                metadata.update(
                    {
                        "gateway_host": effective_host,
                        "gateway_ports": list(effective_ports),
                        "rules_installed": True,
                    }
                )
                self._write_metadata(ws_dir, metadata)
                atomic_write_private(ws_dir / _RULES_NAME, rules)

                expected_pasta = self._pasta_expected_argv(
                    effective_host,
                    self.config.dns_servers,
                    holder_pid,
                    ws_dir / _PASTA_READY_NAME,
                )
                if self._pasta_valid(metadata) and metadata.get("pasta_argv") == expected_pasta:
                    pass
                else:
                    if self._pasta_valid(metadata):
                        self._terminate_pasta(metadata)
                        metadata = dict(metadata)
                        metadata.update(
                            {
                                "pasta_pid": None,
                                "pasta_starttime": None,
                                "pasta_argv": None,
                                "pasta_cmdline": None,
                                "pasta_started": False,
                            }
                        )
                    else:
                        metadata = dict(metadata)
                        metadata.pop("pasta_pid", None)
                        metadata.pop("pasta_starttime", None)
                        metadata.pop("pasta_argv", None)
                        metadata.pop("pasta_cmdline", None)
                        metadata["pasta_started"] = False
                    metadata = self._start_pasta(
                        ws_dir,
                        metadata,
                        effective_host,
                        self.config.dns_servers,
                    )

                # Re-verify after pasta configured the interface; never return otherwise.
                self._verify_rules(holder_pid, effective_host, effective_ports)
                metadata = dict(metadata)
                metadata.update(
                    {
                        "gateway_host": effective_host,
                        "gateway_ports": list(effective_ports),
                        "rules_installed": True,
                        "mode": "gateway-only",
                    }
                )
                self._write_metadata(ws_dir, metadata)
                self._write_holder_files(ws_dir, metadata)
                self._write_pasta_files(ws_dir, metadata)

                return {
                    "public_id": public_id,
                    "namespace_path": f"/proc/{holder_pid}/ns/net",
                    "holder_pid": holder_pid,
                    "gateway_host": effective_host,
                    "gateway_ports": list(effective_ports),
                    "mode": "gateway-only",
                    "rules_installed": True,
                    "pasta_started": bool(metadata.get("pasta_started")),
                }
            except Exception as exc:
                cleanup_error: Exception | None = None
                try:
                    self._cleanup_locked(ws_dir, metadata)
                except Exception as cleanup_exc:  # pragma: no cover - defensive
                    cleanup_error = cleanup_exc
                if isinstance(exc, NetworkEnforceError):
                    if cleanup_error is not None:
                        raise NetworkEnforceError(f"{exc}; rollback failed: {cleanup_error}") from exc
                    raise
                if cleanup_error is not None:
                    raise NetworkEnforceError(
                        f"Workspace network setup failed: {exc}; rollback failed: {cleanup_error}"
                    ) from exc
                raise NetworkEnforceError(f"Workspace network setup failed: {exc}") from exc

    def namespace_for(self, public_id: str) -> str | None:
        public_id = validate_public_id(public_id)
        ws_dir = self._workspace_dir(public_id)
        if not os.path.lexists(ws_dir):
            return None
        ensure_private_dir(self._net_root, create=False)
        if not ws_dir.is_dir() or ws_dir.is_symlink():
            return None
        metadata = self._read_metadata(ws_dir, public_id)
        if metadata is None:
            return None
        if not self._holder_valid(metadata, public_id):
            return None
        if metadata.get("rules_installed") is not True:
            return None
        return f"/proc/{metadata['holder_pid']}/ns/net"

    def status(self, public_id: str) -> dict | None:
        public_id = validate_public_id(public_id)
        ws_dir = self._workspace_dir(public_id)
        if not os.path.lexists(ws_dir):
            return None
        metadata = self._read_metadata(ws_dir, public_id)
        if metadata is None:
            return {
                "public_id": public_id,
                "active": False,
                "namespace_path": None,
                "holder_pid": None,
                "holder_alive": False,
                "pasta_pid": None,
                "pasta_alive": False,
                "pasta_started": False,
                "gateway_host": None,
                "gateway_ports": [],
                "mode": "gateway-only",
                "rules_installed": False,
            }
        holder_alive = self._holder_valid(metadata, public_id)
        pasta_alive = self._pasta_valid(metadata)
        rules_installed = bool(metadata.get("rules_installed")) and holder_alive
        active = holder_alive and rules_installed
        return {
            "public_id": public_id,
            "active": active,
            "namespace_path": f"/proc/{metadata['holder_pid']}/ns/net" if holder_alive else None,
            "holder_pid": metadata.get("holder_pid"),
            "holder_alive": holder_alive,
            "pasta_pid": metadata.get("pasta_pid"),
            "pasta_alive": pasta_alive,
            "pasta_started": bool(metadata.get("pasta_started")),
            "gateway_host": metadata.get("gateway_host"),
            "gateway_ports": list(metadata.get("gateway_ports") or []),
            "mode": "gateway-only",
            "rules_installed": rules_installed,
        }

    def _terminate_pasta(self, metadata: dict) -> bool:
        pid = metadata.get("pasta_pid")
        start = metadata.get("pasta_starttime")
        cmdline = metadata.get("pasta_cmdline") or metadata.get("pasta_argv")
        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or not isinstance(start, int)
            or isinstance(start, bool)
            or not isinstance(cmdline, list)
            or not all(isinstance(part, str) for part in cmdline)
        ):
            return False
        popen = self._children.get(pid)
        result = terminate_verified_process(
            pid,
            start,
            cmdline,
            timeout=self.config.command_timeout,
            popen=popen,
        )
        if result:
            self._children.pop(pid, None)
        return result

    def _cleanup_locked(self, ws_dir: Path, metadata: dict | None) -> None:
        if metadata is not None:
            self._terminate_pasta(metadata)
            pid = metadata.get("holder_pid")
            start = metadata.get("holder_starttime")
            argv = metadata.get("holder_argv")
            net_link = metadata.get("netns_link")
            user_link = metadata.get("userns_link")
            if (
                isinstance(pid, int)
                and not isinstance(pid, bool)
                and pid > 1
                and isinstance(start, int)
                and not isinstance(start, bool)
                and isinstance(argv, list)
                and all(isinstance(part, str) for part in argv)
                and isinstance(net_link, str)
                and isinstance(user_link, str)
            ):
                popen = self._children.get(pid)
                result = terminate_verified_process(
                    pid,
                    start,
                    argv,
                    timeout=self.config.command_timeout,
                    netns_link=net_link,
                    userns_link=user_link,
                    popen=popen,
                )
                if result:
                    self._children.pop(pid, None)
        if os.path.lexists(ws_dir):
            try:
                if ws_dir.is_symlink() or not ws_dir.is_dir():
                    raise NetworkEnforceError(f"Refusing to remove non-directory workspace state: {ws_dir}")
                shutil.rmtree(ws_dir)
            except OSError as exc:
                raise NetworkEnforceError(f"Could not remove workspace network state: {exc}") from exc

    def cleanup(self, public_id: str) -> bool:
        public_id = validate_public_id(public_id)
        if not os.path.lexists(self._net_root):
            return False
        ensure_private_dir(self._net_root, create=False)
        ws_dir = self._workspace_dir(public_id)
        if not os.path.lexists(ws_dir):
            return False
        ws_dir = ensure_private_dir(ws_dir, create=False)
        with self._workspace_lock(ws_dir):
            metadata = self._read_metadata(ws_dir, public_id)
            self._cleanup_locked(ws_dir, metadata)
        return True
