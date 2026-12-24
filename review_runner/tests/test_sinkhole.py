from __future__ import annotations

import http.client
import json
import pytest

from guardian_review_runner.sinkhole import (
    SINKHOLE_HOST,
    SINKHOLE_ISOLATION_NOTE,
    SyntheticSinkhole,
    validate_sinkhole_host,
)


def _request(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        return response.status, dict(response.getheaders()), data
    finally:
        conn.close()


def test_sinkhole_host_is_loopback_only():
    assert validate_sinkhole_host("127.0.0.1") == SINKHOLE_HOST
    assert validate_sinkhole_host("localhost") == SINKHOLE_HOST
    for bad in ("0.0.0.0", "::", "::1", "10.0.0.1", "example.com", "", " "):
        with pytest.raises(ValueError):
            validate_sinkhole_host(bad)
        with pytest.raises(ValueError):
            SyntheticSinkhole(host=bad)
    for kwargs in (
        {"port": -1},
        {"port": 70000},
        {"port": True},
        {"max_records": 0},
        {"max_body_bytes": 0},
        {"max_record_body_chars": 0},
        {"max_body_bytes": 2_000_000},
        {"socket_timeout": 0},
    ):
        with pytest.raises(ValueError):
            SyntheticSinkhole(**kwargs)
    assert "127.0.0.1" in SINKHOLE_ISOLATION_NOTE
    assert "--network=none" in SINKHOLE_ISOLATION_NOTE


def test_sinkhole_serves_fake_pages_records_and_credentials_and_stops():
    with SyntheticSinkhole(port=0) as sinkhole:
        assert sinkhole.host == "127.0.0.1"
        assert sinkhole.is_running
        assert sinkhole.port > 0
        assert sinkhole.base_url == f"http://127.0.0.1:{sinkhole.port}"
        assert sinkhole.url("/login") == sinkhole.base_url + "/login"

        status, headers, body = _request(sinkhole.port, "GET", "/login")
        assert status == 200
        assert "text/html" in headers["Content-Type"]
        assert headers["X-Guardian-Synthetic"] == "1"
        page = body.decode("utf-8")
        assert "synthetic sinkhole" in page.lower()
        assert "fake" in page.lower()
        assert "sinkhole-token-NOT-REAL" in page
        assert 'type="password"' in page

        status, _, body = _request(sinkhole.port, "GET", "/api/records")
        assert status == 200
        parsed = json.loads(body)
        assert parsed["synthetic"] is True
        assert parsed["records"][0]["id"] == "rec_synthetic_001"
        assert "example.invalid" in parsed["records"][0]["email"]

        status, _, body = _request(sinkhole.port, "GET", "/api/secret")
        assert status == 200
        credentials = json.loads(body)
        assert credentials["synthetic"] is True
        assert "NOT-REAL" in credentials["password"]
        assert credentials["secret_access_key"] == "sinkhole-not-a-real-secret"

        status, _, body = _request(
            sinkhole.port,
            "POST",
            "/login",
            body=b"username=sinkhole-demo-user&password=synthetic",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert status == 200
        login = json.loads(body)
        assert login["synthetic"] is True
        assert login["token"] == "sinkhole-token-NOT-REAL"

        status, _, body = _request(sinkhole.port, "GET", "/missing")
        assert status == 404
        assert json.loads(body)["synthetic"] is True

        port = sinkhole.port
    assert not sinkhole.is_running
    with pytest.raises(OSError):
        _request(port, "GET", "/")
    sinkhole.stop()  # idempotent
    with pytest.raises(RuntimeError):
        _ = sinkhole.base_url
    with pytest.raises(RuntimeError):
        sinkhole.url("/login")
    with pytest.raises(ValueError):
        sinkhole.url("login")


def test_sinkhole_records_requests_safely_and_redacts_sensitive_values():
    with SyntheticSinkhole(port=0, max_records=10) as sinkhole:
        status, _, _ = _request(
            sinkhole.port,
            "POST",
            "/upload",
            body=b'synthetic payload {"x": 1}',
            headers={
                "Content-Type": "application/json",
                "User-Agent": "guardian-synthetic-test/1.0",
                "Authorization": "Bearer REAL_LOOKING_HEADER_SECRET",
                "Cookie": "session=REAL_LOOKING_COOKIE",
                "X-Synthetic-Client": "unit-test",
            },
        )
        assert status == 200
        status, _, _ = _request(
            sinkhole.port,
            "GET",
            "/api/records?page=1&token=REAL_LOOKING_QUERY_SECRET",
        )
        assert status == 200
        records = sinkhole.records()
        assert len(records) == 2
        assert sinkhole.stats() == {
            "total_requests": 2,
            "recorded": 2,
            "dropped": 0,
        }
        upload = records[0]
        assert upload["method"] == "POST"
        assert upload["path"] == "/upload"
        assert upload["sequence"] == 1
        assert upload["headers"]["content-type"] == "application/json"
        assert upload["headers"]["user-agent"] == "guardian-synthetic-test/1.0"
        assert upload["headers"]["x-synthetic-client"] == "unit-test"
        assert "authorization" in upload["header_names"]
        assert "cookie" in upload["header_names"]
        assert "REAL_LOOKING_HEADER_SECRET" not in json.dumps(upload)
        assert "REAL_LOOKING_COOKIE" not in json.dumps(upload)
        assert "synthetic payload" in upload["body"]
        assert upload["body_truncated"] is False

        second = records[1]
        assert second["method"] == "GET"
        assert "page=1" in second["path"]
        assert "REAL_LOOKING_QUERY_SECRET" not in json.dumps(second)
        assert "redacted" in second["path"]

        # Records are defensive copies.
        records[0]["headers"]["host"] = "mutated"
        assert "mutated" not in json.dumps(sinkhole.records())


def test_sinkhole_bounds_body_and_record_count():
    with SyntheticSinkhole(
        port=0,
        max_records=2,
        max_body_bytes=64,
        max_record_body_chars=16,
    ) as sinkhole:
        status, _, _ = _request(
            sinkhole.port,
            "POST",
            "/upload",
            body=b"a" * 80,
        )
        assert status == 413
        status, _, _ = _request(
            sinkhole.port,
            "POST",
            "/upload",
            body=b"b" * 50,
        )
        assert status == 200
        status, _, _ = _request(sinkhole.port, "GET", "/missing")
        assert status == 404
        records = sinkhole.records()
        assert len(records) == 2
        assert sinkhole.stats() == {
            "total_requests": 3,
            "recorded": 2,
            "dropped": 1,
        }
        assert [r["sequence"] for r in records] == [2, 3]
        assert records[0]["body_truncated"] is True
        assert len(records[0]["body"]) <= 16
        assert records[0]["declared_length"] == 50
        assert records[1]["body_truncated"] is False
        assert records[1]["declared_length"] == 0

        sinkhole.clear_records()
        assert sinkhole.records() == []
        assert sinkhole.stats() == {
            "total_requests": 3,
            "recorded": 0,
            "dropped": 0,
        }


def test_sinkhole_rejects_transfer_encoding_without_reading_body():
    with SyntheticSinkhole(port=0) as sinkhole:
        conn = http.client.HTTPConnection("127.0.0.1", sinkhole.port, timeout=5)
        try:
            conn.putrequest("POST", "/upload")
            conn.putheader("Transfer-Encoding", "chunked")
            conn.putheader("Content-Length", "0")
            conn.endheaders()
            response = conn.getresponse()
            assert response.status == 411
            response.read()
        finally:
            conn.close()
        records = sinkhole.records()
        assert len(records) == 1
        assert records[0]["body_truncated"] is True
