from __future__ import annotations

import http.client
import json
import threading
from contextlib import contextmanager
from typing import Any

import pytest

from guardian_review_runner.http_server import (
    create_server,
    resolve_loopback_host,
)
from guardian_review_runner.runtime import RuntimeResult, RuntimeUnavailable
from guardian_review_runner.service import ReviewRunnerService


def _result() -> RuntimeResult:
    return RuntimeResult(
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


@contextmanager
def _running_server(service, **kwargs):
    server = create_server(service, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _request(port: int, method: str, path: str, *, body: bytes | None = None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        return response.status, dict(response.getheaders()), data
    finally:
        conn.close()


def _payload_bytes(content: str = "print('ok')\n") -> bytes:
    return json.dumps(
        {
            "files": [{"path": "main.py", "content": content}],
            "command": ["python3", "main.py"],
            "timeout": 10,
        }
    ).encode("utf-8")


def test_loopback_host_resolution_and_bind_refusal(fake_runtime_factory):
    assert resolve_loopback_host("127.0.0.1") == "127.0.0.1"
    assert resolve_loopback_host("localhost") == "127.0.0.1"
    assert resolve_loopback_host("::1") == "::1"
    for bad in ("0.0.0.0", "::", "10.0.0.1", "example.com", "", " "):
        with pytest.raises(ValueError):
            resolve_loopback_host(bad)
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(runtime=runtime)
    with pytest.raises(ValueError):
        create_server(service, host="0.0.0.0", port=0)
    with pytest.raises(ValueError):
        create_server(service, host="::", port=0)
    with pytest.raises(ValueError):
        create_server(service, host="192.168.1.5", port=0)
    with pytest.raises(ValueError):
        create_server(service, host="127.0.0.1", port=0, token="")
    with pytest.raises(ValueError):
        create_server(service, host="127.0.0.1", port=0, max_body_bytes=0)
    with pytest.raises(TypeError):
        create_server(object(), host="127.0.0.1", port=0)  # type: ignore[arg-type]


def test_healthz_and_auth_token_enforcement(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(runtime=runtime)
    with _running_server(service, host="127.0.0.1", port=0, token="secret-token") as server:
        port = server.server_address[1]
        status, headers, data = _request(port, "GET", "/healthz")
        assert status == 200
        assert headers["Content-Type"].startswith("application/json")
        assert json.loads(data)["status"] == "ok"

        status, _, data = _request(
            port, "POST", "/analyze", body=_payload_bytes(), headers={"Content-Type": "application/json"}
        )
        assert status == 401
        assert json.loads(data)["error"] == "unauthorized"

        status, _, data = _request(
            port,
            "POST",
            "/analyze",
            body=_payload_bytes(),
            headers={
                "Content-Type": "application/json",
                "X-Guardian-Token": "wrong",
            },
        )
        assert status == 401

        status, _, data = _request(
            port,
            "POST",
            "/analyze",
            body=_payload_bytes(),
            headers={
                "Content-Type": "application/json",
                "X-Guardian-Token": "secret-token",
            },
        )
        assert status == 200
        result = json.loads(data)
        assert result["exit_code"] == 0
        assert result["contextual_notes"]
        assert runtime.run_calls == 1


def test_analyze_without_token_when_auth_disabled(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(runtime=runtime)
    with _running_server(service, host="127.0.0.1", port=0, token=None) as server:
        port = server.server_address[1]
        status, _, data = _request(
            port, "POST", "/analyze", body=_payload_bytes(), headers={"Content-Type": "application/json"}
        )
        assert status == 200
        assert json.loads(data)["status"] == "completed"


def test_http_validation_errors_and_unknown_routes(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(runtime=runtime)
    with _running_server(service, host="127.0.0.1", port=0, token="t") as server:
        port = server.server_address[1]
        headers = {"Content-Type": "application/json", "X-Guardian-Token": "t"}

        status, _, data = _request(port, "POST", "/analyze", body=b"{bad json", headers=headers)
        assert status == 400
        assert json.loads(data)["error"] == "invalid_json"

        status, _, data = _request(port, "POST", "/analyze", body=b"[]", headers=headers)
        assert status == 400
        assert json.loads(data)["error"] == "payload_must_be_object"

        status, _, data = _request(
            port, "POST", "/analyze", body=b'{"files": []}', headers=headers
        )
        assert status == 400
        assert json.loads(data)["error"] == "validation_error"
        assert "files" in json.loads(data)["message"]

        status, _, data = _request(
            port, "POST", "/analyze", body=_payload_bytes(), headers={"X-Guardian-Token": "t"}
        )
        assert status == 415

        status, _, data = _request(port, "GET", "/analyze")
        assert status == 405
        assert "POST" in _request(port, "GET", "/analyze")[1]["Allow"]

        status, _, _ = _request(port, "POST", "/healthz", body=b"{}", headers=headers)
        assert status == 405

        status, _, _ = _request(port, "GET", "/nope")
        assert status == 404
        status, _, _ = _request(port, "POST", "/nope", body=b"{}", headers=headers)
        assert status == 404

        status, _, data = _request(port, "DELETE", "/analyze")
        assert status in (404, 405, 501)
        assert runtime.jobs == []


def test_http_body_limits_and_content_length_requirements(fake_runtime_factory):
    runtime = fake_runtime_factory(lambda *a, **k: _result())
    service = ReviewRunnerService(runtime=runtime)
    with _running_server(
        service, host="127.0.0.1", port=0, token="t", max_body_bytes=512
    ) as server:
        port = server.server_address[1]
        headers = {"Content-Type": "application/json", "X-Guardian-Token": "t"}

        # Declared length over the limit is rejected without reading the body.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("POST", "/analyze")
            conn.putheader("X-Guardian-Token", "t")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", "513")
            conn.endheaders()
            response = conn.getresponse()
            data = response.read()
            assert response.status == 413
            assert json.loads(data)["error"] == "payload_too_large"
        finally:
            conn.close()

        # Missing Content-Length is rejected.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("POST", "/analyze")
            conn.putheader("X-Guardian-Token", "t")
            conn.putheader("Content-Type", "application/json")
            conn.endheaders()
            response = conn.getresponse()
            data = response.read()
            assert response.status == 411
            assert json.loads(data)["error"] == "content_length_required"
        finally:
            conn.close()

        # Oversized valid JSON body is rejected by the size cap.
        big = _payload_bytes("x" * 600)
        status, _, data = _request(port, "POST", "/analyze", body=big, headers=headers)
        assert status == 413

        # A small valid body is accepted.
        small = _payload_bytes()
        assert len(small) <= 512
        status, _, _ = _request(port, "POST", "/analyze", body=small, headers=headers)
        assert status == 200
        assert runtime.run_calls == 1


def test_http_maps_runtime_failures_to_503(fake_runtime_factory):
    def failing_prepare(job, project_dir):
        raise RuntimeUnavailable("no podman here")

    runtime = fake_runtime_factory(lambda *a, **k: _result())
    runtime.prepare = failing_prepare
    service = ReviewRunnerService(runtime=runtime)
    with _running_server(service, host="127.0.0.1", port=0, token="t") as server:
        port = server.server_address[1]
        status, _, data = _request(
            port,
            "POST",
            "/analyze",
            body=_payload_bytes(),
            headers={"Content-Type": "application/json", "X-Guardian-Token": "t"},
        )
        assert status == 503
        assert json.loads(data)["error"] == "runtime_unavailable"
