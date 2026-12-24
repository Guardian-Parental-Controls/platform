"""Append-only durable SQLite audit log tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from guardian_gateway.audit import AuditLog


def test_append_tail_fields_and_pagination(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.sqlite3")
    try:
        first = log.append(
            timestamp=100.0,
            event_type="network",
            action="allow",
            workspace_id="ws-1",
            lane="web",
            host="example.com",
            port=80,
            protocol="http",
            method="GET",
            status=200,
            bytes=123,
            policy_version=2,
            detail={"route": "direct"},
        )
        second = log.append(
            timestamp=101.0,
            event_type="network",
            action="block",
            block_reason="destination_private",
            workspace_id="ws-1",
            lane="project",
            host="internal.example",
            port=443,
            protocol="https",
            method="CONNECT",
            status=403,
            bytes=0,
            grant_id="g1",
            policy_version=2,
        )
        third = log.append(
            timestamp=102.0,
            event_type="grant_installed",
            action="install",
            workspace_id="ws-1",
            lane="control",
            grant_id="g1",
            policy_version=3,
            detail={"grant": {"id": "g1"}},
        )
        assert (first.seq, second.seq, third.seq) == (1, 2, 3)
        assert log.latest_seq() == 3
        assert log.count() == 3
        assert log.count("network") == 2

        assert [event.seq for event in log.tail(0, 2)] == [1, 2]
        assert [event.seq for event in log.tail(2, 10)] == [3]
        events = log.tail(0, 10)
        assert events[0].to_dict() == {
            "seq": 1,
            "timestamp": 100.0,
            "event_type": "network",
            "action": "allow",
            "block_reason": None,
            "workspace_id": "ws-1",
            "lane": "web",
            "host": "example.com",
            "port": 80,
            "protocol": "http",
            "method": "GET",
            "status": 200,
            "bytes": 123,
            "grant_id": None,
            "policy_version": 2,
            "detail": {"route": "direct"},
        }
        assert events[1].block_reason == "destination_private"
        assert events[1].grant_id == "g1"
        assert events[2].event_type == "grant_installed"
        assert events[2].detail == {"grant": {"id": "g1"}}
    finally:
        log.close()


def test_no_update_or_delete_helpers_and_sqlite_triggers(tmp_path: Path) -> None:
    path = tmp_path / "audit.sqlite3"
    log = AuditLog(path)
    log.append(
        timestamp=1.0,
        event_type="network",
        action="block",
        block_reason="port_not_allowed",
        workspace_id="ws-1",
        lane="web",
        host="example.com",
        port=22,
        protocol="https",
        method="CONNECT",
        status=403,
    )
    for name in ("update", "delete", "remove", "edit", "update_event", "delete_event"):
        assert not hasattr(log, name)
    log.close()

    other = sqlite3.connect(path)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            other.execute("UPDATE audit_events SET host='evil.example' WHERE seq=1")
        other.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            other.execute("DELETE FROM audit_events WHERE seq=1")
        other.rollback()
        row = other.execute("SELECT action, block_reason, host FROM audit_events").fetchone()
        assert row == ("block", "port_not_allowed", "example.com")
    finally:
        other.close()


def test_durable_reopen_and_monotonic_sequence(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "audit.sqlite3"
    log = AuditLog(path)
    log.append(
        timestamp=10.0,
        event_type="network",
        action="allow",
        workspace_id="ws-1",
        lane="web",
        host="example.com",
        port=80,
        protocol="http",
        method="GET",
        status=200,
        bytes=5,
    )
    log.close()

    reopened = AuditLog(path)
    try:
        events = reopened.tail()
        assert len(events) == 1
        assert events[0].seq == 1
        next_event = reopened.append(
            timestamp=11.0,
            event_type="network",
            action="allow",
            workspace_id="ws-1",
            lane="web",
            host="example.com",
            port=80,
            protocol="http",
            method="GET",
            status=200,
            bytes=5,
        )
        assert next_event.seq == 2
    finally:
        reopened.close()


def test_tail_validation() -> None:
    log = AuditLog(":memory:")
    try:
        with pytest.raises(ValueError):
            log.tail(-1, 10)
        with pytest.raises(ValueError):
            log.tail(0, 0)
        with pytest.raises(ValueError):
            log.tail(0, 1001)
    finally:
        log.close()
