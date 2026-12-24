from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from guardian_review_runner.cli import main
from guardian_review_runner.runner import ANALYZER_VERSION


def _read_log(log_path: Path) -> list[list[str]]:
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]


def _fake_podman_exit(tmp_path: Path, write_fake_podman, exit_code: int = 0):
    log_path = tmp_path / "podman.log"
    script = f'''import json, sys
from pathlib import Path
log = Path({json.dumps(str(log_path))})
argv = sys.argv[1:]
with log.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(argv) + "\\n")
if argv and argv[0] == "run":
    for arg in argv:
        if arg.startswith("--volume="):
            spec = arg.split("=", 1)[1]
            host, rest = spec.split(":", 1)
            target = rest.split(":", 1)[0]
            if target == "/workspace":
                Path(host, "scratch.txt").write_text("scratch")
            elif target == "/output":
                Path(host, "report.txt").write_text("report")
    print("fake-ok")
    if {exit_code}:
        sys.exit({exit_code})
sys.exit(0)
'''
    exe = write_fake_podman(script)
    return exe, log_path


def _request_file(tmp_path: Path, payload) -> Path:
    path = tmp_path / "request.json"
    path.write_text(json.dumps(payload))
    return path


def _base_payload():
    return {
        "files": [{"path": "main.py", "content": "print('hello')\n"}],
        "command": ["python3", "main.py"],
        "timeout": 30,
    }


def test_cli_smoke_with_fake_podman(tmp_path: Path, write_fake_podman, capsys):
    exe, log_path = _fake_podman_exit(tmp_path, write_fake_podman)
    req = _request_file(tmp_path, _base_payload())
    code = main(
        [
            "--request-file",
            str(req),
            "--podman",
            str(exe),
            "--image",
            "localhost/guardian-review-cli:latest",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    result = json.loads(captured.out)
    assert result["exit_code"] == 0
    assert result["stdout"].strip() == "fake-ok"
    assert result["analyzer_version"] == ANALYZER_VERSION
    assert [e["path"] for e in result["filesystem_diff"]["workspace"]["created"]] == [
        "scratch.txt"
    ]
    assert [e["path"] for e in result["filesystem_diff"]["output"]["created"]] == [
        "report.txt"
    ]
    calls = _read_log(log_path)
    assert [call[0] for call in calls] == ["run", "stop", "rm"]
    run_argv = calls[0]
    assert "--network=none" in run_argv
    assert "--read-only" in run_argv
    assert "--pull=never" in run_argv
    assert "--userns=keep-id" in run_argv
    assert "localhost/guardian-review-cli:latest" in run_argv
    assert run_argv[-2:] == ["python3", "main.py"]


def test_cli_workspace_dir_and_timeout_override(tmp_path: Path, write_fake_podman, capsys):
    exe, log_path = _fake_podman_exit(tmp_path, write_fake_podman)
    workspace = tmp_path / "myproject"
    workspace.mkdir()
    (workspace / "main.py").write_text("print('from workspace')\n")
    req = _request_file(
        tmp_path, {"command": ["python3", "main.py"], "timeout": 30}
    )
    code = main(
        [
            "--request-file",
            str(req),
            "--workspace-dir",
            str(workspace),
            "--podman",
            str(exe),
            "--image",
            "localhost/test:latest",
            "--timeout",
            "5",
        ]
    )
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["timeout_seconds"] == 5.0
    assert [e["path"] for e in result["source_manifest"]["files"]] == ["main.py"]
    assert (workspace / "main.py").read_text() == "print('from workspace')\n"
    assert not (workspace / "scratch.txt").exists()
    assert _read_log(log_path)[0][0] == "run"


def test_cli_nonzero_container_exit_is_still_a_valid_result(
    tmp_path: Path, write_fake_podman, capsys
):
    exe, _ = _fake_podman_exit(tmp_path, write_fake_podman, exit_code=5)
    req = _request_file(tmp_path, _base_payload())
    code = main(
        ["--request-file", str(req), "--podman", str(exe), "--image", "localhost/test:latest"]
    )
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["exit_code"] == 5
    assert any(obs["kind"] == "nonzero_exit" for obs in result["observations"])


def test_cli_reads_request_from_stdin(
    tmp_path: Path, write_fake_podman, capsys, monkeypatch
):
    exe, _ = _fake_podman_exit(tmp_path, write_fake_podman)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(_base_payload())))
    code = main(
        ["--request-file", "-", "--podman", str(exe), "--image", "localhost/test:latest"]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["exit_code"] == 0


def test_cli_validation_failures_exit_nonzero_without_running_podman(
    tmp_path: Path, write_fake_podman, capsys
):
    exe, log_path = _fake_podman_exit(tmp_path, write_fake_podman)

    bad_timeout = _request_file(tmp_path, {**_base_payload(), "timeout": 1})
    code = main(
        ["--request-file", str(bad_timeout), "--podman", str(exe), "--image", "localhost/test:latest"]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert json.loads(captured.err)["error"] == "validation_error"
    assert captured.out == ""

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json")
    code = main(
        ["--request-file", str(bad_json), "--podman", str(exe), "--image", "localhost/test:latest"]
    )
    assert code == 2
    assert json.loads(capsys.readouterr().err)["error"] == "validation_error"

    list_json = tmp_path / "list.json"
    list_json.write_text("[]")
    code = main(
        ["--request-file", str(list_json), "--podman", str(exe), "--image", "localhost/test:latest"]
    )
    assert code == 2
    capsys.readouterr()

    code = main(
        [
            "--request-file",
            str(tmp_path / "missing.json"),
            "--podman",
            str(exe),
            "--image",
            "localhost/test:latest",
        ]
    )
    assert code == 2
    capsys.readouterr()

    workspace = tmp_path / "ws"
    workspace.mkdir()
    req = _request_file(tmp_path, _base_payload())
    code = main(
        [
            "--request-file",
            str(req),
            "--workspace-dir",
            str(workspace),
            "--podman",
            str(exe),
            "--image",
            "localhost/test:latest",
        ]
    )
    assert code == 2
    assert "workspace-dir" in json.loads(capsys.readouterr().err)["message"]

    req2 = _request_file(
        tmp_path, {"command": ["python3", "main.py"], "timeout": 10}
    )
    code = main(
        [
            "--request-file",
            str(req2),
            "--workspace-dir",
            str(tmp_path / "does-not-exist"),
            "--podman",
            str(exe),
            "--image",
            "localhost/test:latest",
        ]
    )
    assert code == 2
    capsys.readouterr()

    code = main(
        [
            "--request-file",
            str(_request_file(tmp_path, _base_payload())),
            "--podman",
            str(exe),
            "--image",
            "localhost/test:latest",
            "--timeout",
            "nan",
        ]
    )
    assert code == 2
    capsys.readouterr()
    assert _read_log(log_path) == []


def test_cli_runtime_unavailable_exits_3(tmp_path: Path, capsys):
    req = _request_file(tmp_path, _base_payload())
    code = main(
        [
            "--request-file",
            str(req),
            "--podman",
            str(tmp_path / "no-such-podman"),
            "--image",
            "localhost/test:latest",
        ]
    )
    captured = capsys.readouterr()
    assert code == 3
    error = json.loads(captured.err)
    assert error["error"] == "runtime_unavailable"
    assert captured.out == ""
