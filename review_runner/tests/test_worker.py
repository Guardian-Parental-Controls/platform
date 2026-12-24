from __future__ import annotations

import http.server
import io
import json
import os
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

import pytest

from guardian_review_runner.bridge import (
    ALLOWED_ANALYSIS_KEYS,
    ReviewBridgeError,
    SupervisorReviewClient,
    build_analysis_payload,
    build_failed_analysis_payload,
    read_token_file,
    resolve_workspace_token,
)
from guardian_review_runner.runner import ANALYZER_VERSION
from guardian_review_runner.runtime import RuntimeResult, RuntimeValidationError
from guardian_review_runner.worker import ReviewAnalysisWorker, main as worker_main

VALID_TOKEN = "gws_sup_" + "x" * 32
WS_ID = "ws_abcdefghijklmnop"
REVIEW_REF = "req-123"


class FakeResponse:
    def __init__(self, status: int, payload: Any) -> None:
        self.status = status
        self._body = json.dumps(payload).encode("utf-8")

    def read(self, size: int = -1) -> bytes:
        if size is not None and size >= 0:
            return self._body[:size]
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class FakeOpener:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls: list[tuple[urllib.request.Request, float]] = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _review_payload(action_type: str = "export_file", **extra: Any) -> dict[str, Any]:
    review = {
        "id": 7,
        "request_id": REVIEW_REF,
        "action_type": action_type,
        "project_name": "hello",
        "status": "needs_parent_review",
        "outcome": "blocked",
        "findings": [],
        "context": {},
        "dynamic_analysis": None,
    }
    review.update(extra)
    return review


def _runner_result(**overrides: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "analyzer": {
            "name": "guardian-review-runner",
            "version": ANALYZER_VERSION,
            "runtime_kind": "fake-disposable-runtime",
        },
        "analyzer_version": ANALYZER_VERSION,
        "status": "completed",
        "exit_code": 0,
        "timed_out": False,
        "duration_ms": 12,
        "command": ["python3", "main.py"],
        "timeout_seconds": 15.0,
        "stdout": "SECRET STDOUT SHOULD NOT BE SENT\n",
        "stderr": "SECRET STDERR SHOULD NOT BE SENT\n",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "source_manifest": {
            "algorithm": "sha256",
            "file_count": 1,
            "total_bytes": 12,
            "files": [{"path": "main.py", "size": 12, "sha256": "a" * 64}],
            "manifest_sha256": "b" * 64,
        },
        "filesystem_diff": {
            "workspace": {"created": [{"path": "scratch.txt"}], "modified": [], "deleted": []},
            "output": {"created": [], "modified": [], "deleted": []},
            "errors": [],
        },
        "observations": [
            {
                "id": "obs-0001",
                "kind": "network_policy",
                "severity": "info",
                "message": "Network is disabled by construction.",
                "evidence": [],
            }
        ],
        "contextual_notes": [
            {
                "id": "note-1",
                "kind": "dynamic_context",
                "text": "Advisory context only.",
                "citations": [],
                "advisory_only": True,
                "provider": "template",
            }
        ],
        "teaching_matches": [],
        "contextual_provider": "template",
        "disclaimer": "Contextual information only; not a verdict or enforcement decision.",
        "metadata": {
            "runtime_kind": "fake-disposable-runtime",
            "container_name": "fake-container",
            "network": "disabled_by_construction",
            "host_execution": False,
            "isolation": "os_level_rootless_container_prototype_not_vm",
        },
    }
    result.update(overrides)
    return result


def _assert_server_analysis_bounds(payload: dict[str, Any]) -> None:
    """Mirror server attach_review_analysis validation for contract tests."""
    assert set(payload) <= ALLOWED_ANALYSIS_KEYS
    assert isinstance(payload.get("analyzer_version"), str)
    assert 1 <= len(payload["analyzer_version"]) <= 64
    assert payload.get("status") in {"completed", "timed_out", "failed"}

    def bounded(value: Any, depth: int = 0) -> None:
        assert depth <= 8
        if value is None or isinstance(value, (bool, int, float)):
            return
        if isinstance(value, str):
            assert len(value) <= 4000
            return
        if isinstance(value, list):
            assert len(value) <= 50
            for item in value:
                bounded(item, depth + 1)
            return
        if isinstance(value, dict):
            assert len(value) <= 50
            for key, item in value.items():
                assert isinstance(key, str)
                bounded(item, depth + 1)
            return
        raise AssertionError(f"unsupported value type: {type(value)!r}")

    bounded(payload)
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert len(encoded) <= 32768


@contextmanager
def _fake_http_server(
    responder: Callable[[str, str, dict[str, str], bytes], tuple[int, dict[str, Any]]]
):
    calls: list[dict[str, Any]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _handle(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length else b""
            headers = {key.lower(): value for key, value in self.headers.items()}
            calls.append(
                {
                    "method": method,
                    "path": self.path,
                    "headers": headers,
                    "body": body,
                }
            )
            status, payload = responder(method, self.path, headers, body)
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(encoded)
            self.close_connection = True

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, calls
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_token_file_requires_private_regular_file_and_prefix(tmp_path: Path):
    token_file = tmp_path / "token"
    token_file.write_text(VALID_TOKEN + "\n", encoding="utf-8")
    token_file.chmod(0o600)
    assert read_token_file(token_file) == VALID_TOKEN

    token_file.chmod(0o644)
    with pytest.raises(ReviewBridgeError) as captured:
        read_token_file(token_file)
    assert "private" in str(captured.value)

    token_file.chmod(0o600)
    link = tmp_path / "token-link"
    os.symlink(token_file, link)
    with pytest.raises(ReviewBridgeError) as captured:
        read_token_file(link)
    assert "regular file" in str(captured.value)

    directory = tmp_path / "token-dir"
    directory.mkdir(mode=0o700)
    with pytest.raises(ReviewBridgeError):
        read_token_file(directory)

    bad = tmp_path / "bad-token"
    bad.write_text("not-a-workspace-token\n", encoding="utf-8")
    bad.chmod(0o600)
    with pytest.raises(ReviewBridgeError) as captured:
        read_token_file(bad)
    assert "unexpected format" in str(captured.value)
    assert "not-a-workspace-token" not in str(captured.value)


def test_resolve_token_prefers_file_and_accepts_env(tmp_path: Path):
    token_file = tmp_path / "token"
    token_file.write_text(VALID_TOKEN + "\n", encoding="utf-8")
    token_file.chmod(0o600)
    assert resolve_workspace_token(
        token_file=str(token_file),
        env={"GUARDIAN_WORKSPACE_TOKEN": "gws_sup_" + "y" * 32},
    ) == VALID_TOKEN
    env_token = "gws_sup_" + "z" * 32
    assert resolve_workspace_token(
        env={"GUARDIAN_WORKSPACE_TOKEN": env_token}
    ) == env_token
    with pytest.raises(ReviewBridgeError):
        resolve_workspace_token(env={})


def test_client_sends_bearer_and_attaches_bounded_payload():
    opener = FakeOpener(
        FakeResponse(200, {"success": True, "review": _review_payload()})
    )
    client = SupervisorReviewClient(
        "http://127.0.0.1:5000/", WS_ID, VALID_TOKEN, timeout=7, opener=opener
    )
    review = client.get_review("req/1")
    assert review["id"] == 7
    request, timeout = opener.calls[0]
    assert timeout == 7
    assert request.full_url == (
        f"http://127.0.0.1:5000/api/workspaces/supervisor/{WS_ID}/reviews/req%2F1"
    )
    assert request.method == "GET"
    assert request.get_header("Authorization") == f"Bearer {VALID_TOKEN}"

    payload = build_analysis_payload(_runner_result())
    attach_opener = FakeOpener(
        FakeResponse(
            201,
            {
                "success": True,
                "review": _review_payload(dynamic_analysis=payload),
            },
        )
    )
    attach_client = SupervisorReviewClient(
        "https://guardian.example", WS_ID, VALID_TOKEN, opener=attach_opener
    )
    attached = attach_client.attach_analysis(REVIEW_REF, payload)
    assert attached["dynamic_analysis"]["analyzer_version"] == ANALYZER_VERSION
    attach_request, _ = attach_opener.calls[0]
    assert attach_request.full_url == (
        "https://guardian.example/api/workspaces/supervisor/"
        f"{WS_ID}/reviews/{REVIEW_REF}/analysis"
    )
    assert attach_request.method == "POST"
    assert attach_request.get_header("Authorization") == f"Bearer {VALID_TOKEN}"
    assert attach_request.get_header("Content-type") == "application/json"
    assert json.loads(attach_request.data.decode("utf-8")) == payload


def test_client_validation_rejects_bad_url_workspace_token_and_ref():
    with pytest.raises(ReviewBridgeError):
        SupervisorReviewClient("http://example.com", WS_ID, "token", opener=FakeOpener(None))
    with pytest.raises(ReviewBridgeError):
        SupervisorReviewClient("http://0.0.0.0:5000", WS_ID, "token", opener=FakeOpener(None))
    with pytest.raises(ReviewBridgeError):
        SupervisorReviewClient("ftp://127.0.0.1", WS_ID, "token", opener=FakeOpener(None))
    with pytest.raises(ReviewBridgeError):
        SupervisorReviewClient(
            "http://user:pass@127.0.0.1:5000", WS_ID, "token", opener=FakeOpener(None)
        )
    for workspace in ("ws_short", "not-a-workspace", "ws_" + "a" * 33, "ws_bad/../id"):
        with pytest.raises(ReviewBridgeError):
            SupervisorReviewClient(
                "http://127.0.0.1:5000", workspace, "token", opener=FakeOpener(None)
            )
    with pytest.raises(ReviewBridgeError):
        SupervisorReviewClient("http://127.0.0.1:5000", WS_ID, "")
    with pytest.raises(ReviewBridgeError):
        SupervisorReviewClient("http://127.0.0.1:5000", WS_ID, "bad token")
    client = SupervisorReviewClient(
        "http://127.0.0.1:5000", WS_ID, VALID_TOKEN, opener=FakeOpener(None)
    )
    with pytest.raises(ReviewBridgeError):
        client.get_review("bad\nref")
    with pytest.raises(ReviewBridgeError):
        client.attach_analysis(REVIEW_REF, ["not", "an", "object"])  # type: ignore[arg-type]


def test_default_client_opener_disables_proxies_and_redirects():
    client = SupervisorReviewClient("http://127.0.0.1:5000", WS_ID, VALID_TOKEN)
    handlers = client._opener.handlers
    proxy_handlers = [
        handler
        for handler in handlers
        if isinstance(handler, urllib.request.ProxyHandler)
    ]
    # Python 3.15 drops an unused empty ProxyHandler from ``handlers`` while
    # still suppressing the default environment-proxy handler; older versions
    # keep the explicit empty handler. Either way no proxy may remain active.
    assert all(handler.proxies == {} for handler in proxy_handlers)
    assert not any(getattr(handler, "proxies", None) for handler in handlers)
    redirects = [handler for handler in handlers if type(handler).__name__ == "_NoRedirect"]
    assert redirects
    assert redirects[0].redirect_request(
        None, None, 302, "Found", {}, "http://evil.example"
    ) is None
    assert VALID_TOKEN not in repr(client)


def test_client_maps_http_and_network_errors_without_leaking_token():
    def http_error(status: int, code: str, message: str = "failed") -> urllib.error.HTTPError:
        body = io.BytesIO(
            json.dumps(
                {"success": False, "code": code, "message": message}
            ).encode("utf-8")
        )
        return urllib.error.HTTPError(
            "http://127.0.0.1:5000/x", status, "Error", {}, body
        )

    cases = [
        (401, "not_authenticated", False),
        (403, "forbidden", False),
        (409, "review_not_resolvable", False),
        (400, "invalid_review_analysis", False),
        (500, "internal_error", True),
        (429, "rate_limited", True),
    ]
    for status, code, transient in cases:
        client = SupervisorReviewClient(
            "http://127.0.0.1:5000",
            WS_ID,
            VALID_TOKEN,
            opener=FakeOpener(http_error(status, code, f"bad {VALID_TOKEN}")),
        )
        with pytest.raises(ReviewBridgeError) as captured:
            client.get_review(REVIEW_REF)
        error = captured.value
        assert error.status == status
        assert error.code == code
        assert error.transient is transient
        assert VALID_TOKEN not in str(error)
        assert "gws_sup_" not in str(error)

    client = SupervisorReviewClient(
        "http://127.0.0.1:5000",
        WS_ID,
        VALID_TOKEN,
        opener=FakeOpener(urllib.error.URLError("offline")),
    )
    with pytest.raises(ReviewBridgeError) as captured:
        client.get_review(REVIEW_REF)
    assert captured.value.transient is True
    assert captured.value.status is None


def test_payload_projection_is_bounded_and_server_compatible():
    many_observations = [
        {
            "id": f"obs-{index}",
            "kind": "network_indicator",
            "severity": "info",
            "message": "x" * 9000,
            "evidence": [
                {"source": "stdout", "line": index, "excerpt": "y" * 9000}
                for _ in range(80)
            ],
        }
        for index in range(120)
    ]
    deep: dict[str, Any] = {"leaf": "z" * 9000}
    for level in range(12):
        deep = {f"level{level}": deep}
    metadata = {f"k{index}": "v" * 9000 for index in range(80)}
    metadata["deep"] = deep
    result = _runner_result(
        observations=many_observations,
        contextual_notes=[
            {"id": f"n{i}", "text": "n" * 9000} for i in range(100)
        ],
        teaching_matches=[{"term": "t" * 9000} for _ in range(100)],
        filesystem_diff={
            "workspace": {
                "created": [{"path": f"f{i}", "sha256": "a" * 64} for i in range(200)],
                "modified": [{"path": f"m{i}"} for i in range(200)],
                "deleted": [{"path": f"d{i}"} for i in range(200)],
            },
            "output": {"created": [], "modified": [], "deleted": []},
            "errors": ["e" * 9000] * 100,
        },
        metadata=metadata,
    )
    payload = build_analysis_payload(result)
    _assert_server_analysis_bounds(payload)
    assert "stdout" not in payload
    assert "stderr" not in payload
    assert "source_manifest" not in payload
    assert "SECRET" not in json.dumps(payload)
    assert payload["source_manifest_digest"] == "b" * 64
    assert payload["analyzer_version"] == ANALYZER_VERSION
    assert payload["status"] == "completed"
    assert payload["exit_code"] == 0
    assert payload["metadata"]["payload_truncated"] is True
    assert "payload_truncated_fields" in payload["metadata"]


def test_payload_projection_status_mapping_and_failed_payload():
    timed = build_analysis_payload(
        _runner_result(status="timed_out", timed_out=True, exit_code=None)
    )
    assert timed["status"] == "timed_out"
    assert timed["timed_out"] is True
    _assert_server_analysis_bounds(timed)

    contradictory = build_analysis_payload(
        _runner_result(status="completed", timed_out=True)
    )
    assert contradictory["status"] == "timed_out"

    failed = build_failed_analysis_payload(
        f"boom {VALID_TOKEN}\nsecond line " + "x" * 2000,
        error_type="RuntimeValidationError",
        metadata={"runtime_kind": "fake"},
    )
    _assert_server_analysis_bounds(failed)
    assert failed["status"] == "failed"
    assert VALID_TOKEN not in json.dumps(failed)
    assert failed["metadata"]["failure_type"] == "RuntimeValidationError"
    assert failed["metadata"]["runtime_kind"] == "fake"
    observation_message = failed["observations"][0]["message"]
    assert len(observation_message) <= 500
    assert "RuntimeValidationError" in observation_message


class FakeReviewClient:
    def __init__(self, review: dict[str, Any] | None = None) -> None:
        self.review = review or _review_payload()
        self.get_calls: list[Any] = []
        self.attach_calls: list[tuple[Any, dict[str, Any]]] = []
        self.attached_review: dict[str, Any] = {}

    def redact(self, value: Any) -> str:
        return str(value)

    def get_review(self, review_ref: Any) -> dict[str, Any]:
        self.get_calls.append(review_ref)
        return dict(self.review)

    def attach_analysis(self, review_ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        self.attach_calls.append((review_ref, dict(payload)))
        self.attached_review = {
            **_review_payload(),
            "dynamic_analysis": dict(payload),
        }
        return self.attached_review


class FakeService:
    def __init__(self, result: dict[str, Any] | None = None, error: Exception | None = None):
        self.result = result or _runner_result()
        self.error = error
        self.calls: list[dict[str, Any]] = []
        self.runtime_kind = "fake-service-runtime"

    def analyze(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(dict(payload))
        if self.error is not None:
            raise self.error
        return self.result


def test_worker_fetches_analyzes_and_attaches(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("print('ok')\n")
    client = FakeReviewClient()
    service = FakeService()
    worker = ReviewAnalysisWorker(
        client, service=service, allowed_source_root=tmp_path
    )
    result = worker.analyze_review(
        REVIEW_REF,
        project,
        command=("python3", "main.py"),
        timeout=20,
        static_findings=[{"id": "f1", "title": "static"}],
    )
    assert client.get_calls == [REVIEW_REF]
    assert service.calls == [
        {
            "source_dir": str(project),
            "command": ["python3", "main.py"],
            "timeout": 20,
            "static_findings": [{"id": "f1", "title": "static"}],
        }
    ]
    assert len(client.attach_calls) == 1
    attached_ref, payload = client.attach_calls[0]
    assert attached_ref == REVIEW_REF
    _assert_server_analysis_bounds(payload)
    assert result["review"]["dynamic_analysis"] == payload
    assert result["analysis_payload"] == payload
    assert result["runner_result_summary"]["status"] == "completed"
    assert result["runner_result_summary"]["observation_count"] == 1
    assert result["runner_result_summary"]["source_file_count"] == 1
    assert "SECRET" not in json.dumps(result)
    assert "stdout" not in result["runner_result_summary"]


def test_worker_refuses_unsupported_action_without_analyzing():
    client = FakeReviewClient(_review_payload(action_type="delete_workspace"))
    service = FakeService()
    worker = ReviewAnalysisWorker(client, service=service, allowed_source_root=None)
    with pytest.raises(ReviewBridgeError) as captured:
        worker.analyze_review(REVIEW_REF, "/tmp/does-not-matter")
    assert captured.value.code == "unsupported_action"
    assert captured.value.transient is False
    assert service.calls == []
    assert client.attach_calls == []


def test_worker_maps_runner_failure_to_bounded_failed_analysis(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    client = FakeReviewClient()
    secret_error = f"runtime failed with {VALID_TOKEN}\nand newline"
    service = FakeService(error=RuntimeValidationError(secret_error))
    worker = ReviewAnalysisWorker(
        client, service=service, allowed_source_root=tmp_path
    )
    result = worker.analyze_review(REVIEW_REF, project)
    assert len(client.attach_calls) == 1
    _ref, payload = client.attach_calls[0]
    _assert_server_analysis_bounds(payload)
    assert payload["status"] == "failed"
    assert VALID_TOKEN not in json.dumps(payload)
    assert "gws_sup_" not in json.dumps(payload)
    assert "RuntimeValidationError" in payload["observations"][0]["message"]
    assert len(payload["observations"][0]["message"]) <= 500
    assert result["runner_result_summary"]["status"] == "failed"
    assert result["runner_result_summary"]["error_type"] == "RuntimeValidationError"
    assert result["review"]["dynamic_analysis"] == payload


def test_worker_source_dir_outside_allowed_root_fails_bounded(tmp_path: Path):
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    client = FakeReviewClient()
    service = FakeService()
    worker = ReviewAnalysisWorker(
        client, service=service, allowed_source_root=root
    )
    result = worker.analyze_review(REVIEW_REF, outside)
    assert service.calls == []
    _ref, payload = client.attach_calls[0]
    assert payload["status"] == "failed"
    assert "allowed source root" in payload["observations"][0]["message"]
    assert result["runner_result_summary"]["status"] == "failed"


def test_worker_runs_real_service_with_fake_runtime_and_client(
    tmp_path: Path, fake_runtime_factory
):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("print('hello')\n")

    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        return RuntimeResult(
            exit_code=0,
            timed_out=False,
            stdout="fake-ok\n",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
            duration_ms=9,
            container_name="fake-container",
            runtime_kind="fake-disposable-runtime",
        )

    runtime = fake_runtime_factory(behavior)
    client = FakeReviewClient()
    worker = ReviewAnalysisWorker(
        client, runtime=runtime, allowed_source_root=tmp_path
    )
    result = worker.analyze_review(
        REVIEW_REF, project, command=("python3", "main.py"), timeout=10
    )
    assert runtime.run_calls == 1
    payload = result["analysis_payload"]
    _assert_server_analysis_bounds(payload)
    assert payload["status"] == "completed"
    assert payload["exit_code"] == 0
    assert payload["source_manifest_digest"]
    assert "source_manifest" not in payload
    assert "fake-ok" not in json.dumps(payload)
    assert payload["metadata"]["runtime_kind"] == "fake-disposable-runtime"
    assert any(obs["kind"] == "network_policy" for obs in payload["observations"])
    assert result["runner_result_summary"]["status"] == "completed"


def test_worker_derives_default_allowed_root_for_auto_service(
    tmp_path: Path, fake_runtime_factory
):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("print('hello')\n")
    runtime = fake_runtime_factory(
        lambda job, prepared, *, stdout_limit, stderr_limit: RuntimeResult(
            exit_code=0,
            timed_out=False,
            stdout="ok\n",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
            duration_ms=4,
            container_name="fake-container",
            runtime_kind="fake-disposable-runtime",
        )
    )
    client = FakeReviewClient()
    worker = ReviewAnalysisWorker(client, runtime=runtime)
    result = worker.analyze_review(REVIEW_REF, project, timeout=10)
    assert runtime.run_calls == 1
    assert result["analysis_payload"]["status"] == "completed"
    assert result["runner_result_summary"]["status"] == "completed"

    from guardian_review_runner.bridge import ReviewAnalysisWorker as BridgeWorker

    assert BridgeWorker is ReviewAnalysisWorker


def test_client_real_http_server_get_and_attach(tmp_path: Path):
    review = _review_payload()

    def responder(method, path, headers, body):
        if headers.get("authorization") != f"Bearer {VALID_TOKEN}":
            return 401, {
                "success": False,
                "code": "not_authenticated",
                "message": "Supervisor credentials are missing or invalid.",
            }
        if method == "GET" and path.endswith(f"/reviews/{REVIEW_REF}"):
            return 200, {"success": True, "review": review}
        if method == "POST" and path.endswith(f"/reviews/{REVIEW_REF}/analysis"):
            payload = json.loads(body.decode("utf-8"))
            _assert_server_analysis_bounds(payload)
            return 201, {
                "success": True,
                "review": {**review, "dynamic_analysis": payload},
            }
        return 404, {"success": False, "code": "not_found", "message": "not found"}

    with _fake_http_server(responder) as (server, calls):
        port = server.server_address[1]
        client = SupervisorReviewClient(
            f"http://127.0.0.1:{port}", WS_ID, VALID_TOKEN
        )
        fetched = client.get_review(REVIEW_REF)
        assert fetched["id"] == review["id"]
        payload = build_analysis_payload(_runner_result())
        attached = client.attach_analysis(REVIEW_REF, payload)
        assert attached["dynamic_analysis"]["status"] == "completed"
        assert [call["method"] for call in calls] == ["GET", "POST"]
        assert all(
            call["headers"]["authorization"] == f"Bearer {VALID_TOKEN}"
            for call in calls
        )
        assert calls[0]["path"] == (
            f"/api/workspaces/supervisor/{WS_ID}/reviews/{REVIEW_REF}"
        )
        assert calls[1]["path"] == (
            f"/api/workspaces/supervisor/{WS_ID}/reviews/{REVIEW_REF}/analysis"
        )
        assert json.loads(calls[1]["body"].decode("utf-8")) == payload

        wrong = SupervisorReviewClient(
            f"http://127.0.0.1:{port}", WS_ID, "gws_sup_" + "q" * 32
        )
        with pytest.raises(ReviewBridgeError) as captured:
            wrong.get_review(REVIEW_REF)
        assert captured.value.status == 401
        assert captured.value.code == "not_authenticated"
        assert captured.value.transient is False


def test_worker_cli_runs_against_fake_http_server(
    tmp_path: Path, fake_runtime_factory, monkeypatch, capsys
):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("print('hello')\n")
    token_file = tmp_path / "token"
    token_file.write_text(VALID_TOKEN + "\n", encoding="utf-8")
    token_file.chmod(0o600)
    review = _review_payload()

    def responder(method, path, headers, body):
        assert headers.get("authorization") == f"Bearer {VALID_TOKEN}"
        if method == "GET":
            return 200, {"success": True, "review": review}
        assert method == "POST"
        payload = json.loads(body.decode("utf-8"))
        _assert_server_analysis_bounds(payload)
        return 201, {
            "success": True,
            "review": {**review, "dynamic_analysis": payload},
        }

    runtime = fake_runtime_factory(
        lambda job, prepared, *, stdout_limit, stderr_limit: RuntimeResult(
            exit_code=0,
            timed_out=False,
            stdout="ok\n",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
            duration_ms=5,
            container_name="fake-container",
            runtime_kind="fake-disposable-runtime",
        )
    )
    from guardian_review_runner import service as service_module

    real_service = service_module.ReviewRunnerService

    def service_factory(*args, **kwargs):
        return real_service(
            runtime=runtime,
            allowed_source_root=kwargs.get("allowed_source_root"),
        )

    monkeypatch.setattr(service_module, "ReviewRunnerService", service_factory)

    with _fake_http_server(responder) as (server, calls):
        port = server.server_address[1]
        code = worker_main(
            [
                "--server-url",
                f"http://127.0.0.1:{port}",
                "--workspace",
                WS_ID,
                "--token-file",
                str(token_file),
                "--review-id",
                REVIEW_REF,
                "--source-dir",
                str(project),
                "--command",
                "python3 main.py",
                "--timeout",
                "10",
                "--age-profile",
                "eight12",
            ]
        )
        captured = capsys.readouterr()
        assert code == 0
        summary = json.loads(captured.out)
        assert summary["runner_result_summary"]["status"] == "completed"
        assert summary["analysis_payload"]["status"] == "completed"
        assert summary["analysis_payload"]["metadata"]["age_profile"] == "eight12"
        assert VALID_TOKEN not in captured.out
        assert VALID_TOKEN not in captured.err
        assert [call["method"] for call in calls] == ["GET", "POST"]
        assert calls[0]["path"] == (
            f"/api/workspaces/supervisor/{WS_ID}/reviews/{REVIEW_REF}"
        )
        assert calls[1]["path"] == (
            f"/api/workspaces/supervisor/{WS_ID}/reviews/{REVIEW_REF}/analysis"
        )
        assert "stdout" not in json.loads(calls[1]["body"].decode("utf-8"))


def test_worker_cli_reports_config_and_bridge_failures_without_token(
    tmp_path: Path, capsys, monkeypatch
):
    project = tmp_path / "project"
    project.mkdir()
    token_file = tmp_path / "token"
    token_file.write_text(VALID_TOKEN, encoding="utf-8")
    token_file.chmod(0o644)
    code = worker_main(
        [
            "--server-url",
            "http://127.0.0.1:1",
            "--workspace",
            WS_ID,
            "--token-file",
            str(token_file),
            "--review-id",
            REVIEW_REF,
            "--source-dir",
            str(project),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert json.loads(captured.err)["error"] == "invalid_token_file"
    assert VALID_TOKEN not in captured.err

    token_file.chmod(0o600)

    def responder(method, path, headers, body):
        return 401, {
            "success": False,
            "code": "not_authenticated",
            "message": f"bad token {VALID_TOKEN}",
        }

    with _fake_http_server(responder) as (server, calls):
        port = server.server_address[1]
        code = worker_main(
            [
                "--server-url",
                f"http://127.0.0.1:{port}",
                "--workspace",
                WS_ID,
                "--token-file",
                str(token_file),
                "--review-id",
                REVIEW_REF,
                "--source-dir",
                str(project),
            ]
        )
        captured = capsys.readouterr()
        assert code == 1
        bridge_error = json.loads(captured.err)
        assert bridge_error["error"] == "not_authenticated"
        assert bridge_error["status"] == 401
        assert bridge_error["transient"] is False
        assert VALID_TOKEN not in captured.err
        assert captured.out == ""
        assert len(calls) == 1


def test_worker_passes_age_profile_only_when_supplied(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    client = FakeReviewClient()
    service = FakeService()
    worker = ReviewAnalysisWorker(client, service=service, allowed_source_root=tmp_path)
    worker.analyze_review(REVIEW_REF, project)
    assert "age_profile" not in service.calls[0]
    worker.analyze_review(REVIEW_REF, project, age_profile="eight12")
    assert service.calls[1]["age_profile"] == "eight12"


def test_worker_real_service_attaches_age_profile_and_analyzer_observations(
    tmp_path: Path, fake_runtime_factory
):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text(
        "print('go kill yourself')\n"
        "print('send me your password')\n",
        encoding="utf-8",
    )
    secret_value = "AbCd1234EfGh5678IjKl9012"

    def behavior(job, prepared, *, stdout_limit, stderr_limit):
        return RuntimeResult(
            exit_code=0,
            timed_out=False,
            stdout=f"AWS_SECRET_ACCESS_KEY={secret_value}\n",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
            duration_ms=6,
            container_name="fake-container",
            runtime_kind="fake-disposable-runtime",
        )

    runtime = fake_runtime_factory(behavior)
    client = FakeReviewClient()
    worker = ReviewAnalysisWorker(
        client, runtime=runtime, allowed_source_root=tmp_path
    )
    result = worker.analyze_review(
        REVIEW_REF,
        project,
        command=("python3", "main.py"),
        timeout=10,
        age_profile="eight12",
    )
    _ref, payload = client.attach_calls[0]
    _assert_server_analysis_bounds(payload)
    assert payload["metadata"]["age_profile"] == "eight12"
    kinds = {obs["kind"] for obs in payload["observations"]}
    assert {
        "network_policy",
        "self_harm_encouragement",
        "phishing_credential_request",
        "secret_like_output",
    } <= kinds
    assert secret_value not in json.dumps(payload)
    assert any("[redacted]" in obs["evidence"][0]["excerpt"] for obs in payload["observations"] if obs["kind"] == "secret_like_output")
    assert result["runner_result_summary"]["status"] == "completed"
    assert result["runner_result_summary"]["observation_count"] > 1
    assert "stdout" not in payload
    assert "stderr" not in payload


def test_worker_cli_parser_validates_age_profile():
    from guardian_review_runner.worker import build_parser

    parser = build_parser()
    args = parser.parse_args(
        ["--review-id", "1", "--source-dir", "/tmp", "--age-profile", "teen"]
    )
    assert args.age_profile == "teen"
    assert parser.parse_args(
        ["--review-id", "1", "--source-dir", "/tmp"]
    ).age_profile is None
    with pytest.raises(SystemExit):
        parser.parse_args(
            ["--review-id", "1", "--source-dir", "/tmp", "--age-profile", "toddler"]
        )
