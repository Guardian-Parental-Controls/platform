from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from fakes import http_request
from guardian_registry_mirror.__main__ import main
from guardian_registry_mirror.config import hash_client_token
from guardian_registry_mirror.server import VERSION


def _write_config(tmp_path: Path) -> Path:
    config = {
        "data_dir": str(tmp_path / "cli-data"),
        "upstreams": [{"url": "http://127.0.0.1:9"}],
        "allowed_repositories": ["library/*"],
        "allow_private_upstreams": True,
        "trusted_keys": [
            {
                "key_id": "cli-builder",
                "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            }
        ],
        "workspace_tokens": [{"workspace": "cli-ws", "sha256": hash_client_token("cli-secret")}],
        "admin_token": "cli-admin-token",
        "host": "127.0.0.1",
        "port": 0,
    }
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def test_cli_version_and_missing_or_invalid_config(tmp_path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert VERSION in capsys.readouterr().out

    assert main(["--config", str(tmp_path / "missing.json")]) == 2
    assert "configuration error" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["--config", str(bad)]) == 2
    bad_schema = tmp_path / "schema.json"
    bad_schema.write_text(json.dumps({"data_dir": "x"}), encoding="utf-8")
    assert main(["--config", str(bad_schema)]) == 2


def test_cli_serves_config_and_stops_on_sigterm(tmp_path):
    config_path = _write_config(tmp_path)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    proc = subprocess.Popen(
        [sys.executable, "-m", "guardian_registry_mirror", "--config", str(config_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    try:
        line = proc.stdout.readline()
        assert "listening on http://127.0.0.1:" in line
        url = line.strip().rsplit(" ", 1)[-1]
        status, _, body = http_request(url, "GET", "/healthz", timeout=5)
        assert status == 200
        assert json.loads(body)["status"] == "ok"
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        assert proc.returncode == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
