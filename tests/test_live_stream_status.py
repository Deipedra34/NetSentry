"""Tests for /api/stream/status (src/web.py)."""

from __future__ import annotations

from pathlib import Path

import pytest
from flask import Flask

from src.config import LiveStreamConfig
from src.database import Database
from src.web import create_app
from tests.auth_helpers import FakeClock, add_user, login, make_app
from tests.live_stream_helpers import manual_stream, open_stream, read_text


def test_status_without_streams(in_memory_db: Database) -> None:
    app = create_app(in_memory_db, live_stream_config=LiveStreamConfig(max_clients=12, poll_interval_ms=500))
    status = app.test_client().get("/api/stream/status").get_json()
    assert status["enabled"] is True
    assert status["clients"] == {"open": 0, "users": 0, "addresses": 0}
    assert status["limits"] == {"max_clients": 12, "max_clients_per_user": 5, "max_clients_per_ip": 10}
    assert status["poll_interval_ms"] == 500
    assert status["heartbeat_seconds"] == 15
    assert status["max_events_per_second"] == 20
    assert status["poller"]["running"] is False


def test_status_counts_open_streams_without_naming_anyone(in_memory_db: Database, tmp_path: Path) -> None:
    clock = FakeClock()
    add_user(in_memory_db, "alice", "admin")
    app = make_app(in_memory_db, tmp_path, clock=clock)
    manual_stream(app, clock)
    client = app.test_client()
    login(client, "alice")
    response, chunks = open_stream(client, environ_base={"REMOTE_ADDR": "192.0.2.44"})
    read_text(chunks, 1)
    try:
        body = client.get("/api/stream/status").get_data(as_text=True)
        status = client.get("/api/stream/status").get_json()
        assert status["clients"] == {"open": 1, "users": 1, "addresses": 1}
        assert status["poller"]["running"] is True
        assert "alice" not in body and "192.0.2.44" not in body
    finally:
        response.close()


def test_status_reports_a_disabled_stream(in_memory_db: Database) -> None:
    app = create_app(in_memory_db, live_stream_config=LiveStreamConfig(enabled=False))
    assert app.test_client().get("/api/stream/status").get_json()["enabled"] is False


@pytest.fixture()
def auth_app(in_memory_db: Database, tmp_path: Path) -> Flask:
    add_user(in_memory_db, "victor", "viewer")
    return make_app(in_memory_db, tmp_path)


def test_status_needs_a_session(auth_app: Flask) -> None:
    response = auth_app.test_client().get("/api/stream/status")
    assert response.status_code == 401
    assert response.get_json() == {"error": "authentication required"}


def test_viewers_can_read_the_status(auth_app: Flask) -> None:
    client = auth_app.test_client()
    login(client, "victor")
    assert client.get("/api/stream/status").status_code == 200


def test_status_is_read_only(in_memory_db: Database) -> None:
    client = create_app(in_memory_db).test_client()
    assert client.post("/api/stream/status").status_code == 405
