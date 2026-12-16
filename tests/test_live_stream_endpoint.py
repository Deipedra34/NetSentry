"""Tests for the /api/stream endpoint (src/web.py): headers, frames,
resume, the login rules and the unchanged behaviour of everything else."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from flask import Flask

from src.config import LiveStreamConfig
from src.database import Database, Event
from src.web import SECURITY_HEADERS, STREAM_CONTENT_TYPE, create_app
from tests.auth_helpers import FakeClock, add_user, login, make_app
from tests.live_stream_helpers import manual_stream, open_stream, read_events, read_text
from tests.sse_helpers import parse_sse


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


def _open_app(db: Database, clock: FakeClock, **settings: Any) -> Flask:
    app = create_app(db, clock=clock, live_stream_config=LiveStreamConfig(**settings))
    app.config["TESTING"] = True
    manual_stream(app, clock)
    return app


def _log(db: Database, count: int) -> list:
    return [db.log_event(Event("PORT_SCAN", "10.0.0.1", f"e{i}")).id for i in range(count)]


def test_response_headers(in_memory_db: Database, clock: FakeClock) -> None:
    response, _ = open_stream(_open_app(in_memory_db, clock).test_client())
    try:
        assert response.status_code == 200
        assert response.headers["Content-Type"] == STREAM_CONTENT_TYPE == "text/event-stream; charset=utf-8"
        assert response.headers["Cache-Control"] == "no-cache, no-transform"
        assert response.headers["X-Accel-Buffering"] == "no"
        assert "Content-Encoding" not in response.headers
        assert "Content-Length" not in response.headers
        # hop-by-hop: left to the server (PEP 3333)
        assert "Connection" not in response.headers
        for header, value in SECURITY_HEADERS.items():
            assert response.headers[header] == value
    finally:
        response.close()


def test_hello_replay_and_live_events(in_memory_db: Database, clock: FakeClock) -> None:
    old = _log(in_memory_db, 30)
    app = _open_app(in_memory_db, clock)
    hub = app.config["NETSENTRY_LIVE_STREAM"]
    response, chunks = open_stream(app.test_client())
    try:
        frames = read_events(chunks, 1 + 25)
        assert frames[0].event == "hello" and frames[0].retry == 3000
        assert [int(f.id or 0) for f in frames[1:]] == old[-25:]
        new = _log(in_memory_db, 2)
        hub.poller.tick()
        live = read_events(chunks, 2)
        assert [int(f.id or 0) for f in live] == new
        assert live[0].json()["event_type"] == "PORT_SCAN"
    finally:
        response.close()


def test_heartbeat_on_a_quiet_stream(in_memory_db: Database, clock: FakeClock) -> None:
    response, chunks = open_stream(_open_app(in_memory_db, clock, heartbeat_seconds=20).test_client())
    try:
        read_text(chunks, 1)
        start = clock.now
        assert read_text(chunks, 1) == ": keep-alive\n\n"
        assert clock.now - start == 20
    finally:
        response.close()


@pytest.mark.parametrize("how", ["header", "query"])
def test_resume_after_last_event_id(in_memory_db: Database, clock: FakeClock, how: str) -> None:
    ids = _log(in_memory_db, 10)
    client = _open_app(in_memory_db, clock).test_client()
    kwargs: Any = {"headers": {"Last-Event-ID": str(ids[3])}} if how == "header" else {}
    path = "/api/stream" if how == "header" else f"/api/stream?last_event_id={ids[3]}"
    response, chunks = open_stream(client, path, **kwargs)
    try:
        hello, *rest = read_events(chunks, 1 + 6)
        assert hello.json()["replayed"] == 6
        assert [int(f.id or 0) for f in rest] == ids[4:]
    finally:
        response.close()


def test_the_header_wins_over_the_query_parameter(in_memory_db: Database, clock: FakeClock) -> None:
    ids = _log(in_memory_db, 10)
    client = _open_app(in_memory_db, clock).test_client()
    response, chunks = open_stream(
        client, f"/api/stream?last_event_id={ids[0]}", headers={"Last-Event-ID": str(ids[7])}
    )
    try:
        assert read_events(chunks, 1)[0].json()["replayed"] == 2
    finally:
        response.close()


@pytest.mark.parametrize("value", ["abc", "-3", "1;2", "9" * 40])
def test_a_malformed_last_event_id_is_ignored(in_memory_db: Database, clock: FakeClock, value: str) -> None:
    _log(in_memory_db, 3)
    client = _open_app(in_memory_db, clock, replay_on_connect=2).test_client()
    response, chunks = open_stream(client, headers={"Last-Event-ID": value})
    try:
        hello = read_events(chunks, 1)[0].json()
        assert hello["replayed"] == 2 and hello["resync"] is False
    finally:
        response.close()


def test_a_reset_database_resyncs_the_client(in_memory_db: Database, clock: FakeClock) -> None:
    ids = _log(in_memory_db, 3)
    client = _open_app(in_memory_db, clock).test_client()
    response, chunks = open_stream(client, headers={"Last-Event-ID": "100000"})
    try:
        hello = read_events(chunks, 1)[0].json()
        assert hello["resync"] is True
        assert hello["last_id"] == ids[-1]
    finally:
        response.close()


def test_disabled_stream_is_404_json(in_memory_db: Database, clock: FakeClock) -> None:
    response = _open_app(in_memory_db, clock, enabled=False).test_client().get("/api/stream")
    assert response.status_code == 404
    assert "live_stream.enabled" in response.get_json()["error"]


def test_unsafe_settings_are_clamped_when_the_app_starts(
    in_memory_db: Database, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    settings = LiveStreamConfig(poll_interval_ms=5)
    create_app(in_memory_db, clock=clock, live_stream_config=settings)
    assert settings.poll_interval_ms == 250
    assert any("live_stream.poll_interval_ms" in r.getMessage() for r in caplog.records)


def test_unreadable_database_is_503_and_releases_the_slot(
    in_memory_db: Database, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    app = _open_app(in_memory_db, clock)
    hub = app.config["NETSENTRY_LIVE_STREAM"]

    def locked(*args: Any, **kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(hub.tail, "latest_events", locked)
    response = app.test_client().get("/api/stream")
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "5"
    assert hub.limits.total == 0


def test_the_stream_is_read_only(in_memory_db: Database, clock: FakeClock) -> None:
    client = _open_app(in_memory_db, clock).test_client()
    for method in ("post", "put", "patch", "delete"):
        assert getattr(client, method)("/api/stream").status_code == 405


def test_auth_off_needs_no_login_and_logs_nothing(
    in_memory_db: Database, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.clear()
    response, chunks = open_stream(_open_app(in_memory_db, clock).test_client())
    try:
        assert response.status_code == 200
        read_text(chunks, 2)
    finally:
        response.close()
    assert [r for r in caplog.records if r.name.startswith("netsentry")] == []


def test_legacy_basic_auth_still_applies(in_memory_db: Database, clock: FakeClock) -> None:
    app = create_app(in_memory_db, username="admin", password="secret", clock=clock)
    assert app.test_client().get("/api/stream").status_code == 401


# --- with dashboard accounts --------------------------------------------------


@pytest.fixture()
def auth_app(in_memory_db: Database, tmp_path: Path, clock: FakeClock) -> Flask:
    add_user(in_memory_db, "alice", "admin")
    add_user(in_memory_db, "victor", "viewer")
    app = make_app(in_memory_db, tmp_path, clock=clock)
    manual_stream(app, clock)
    return app


def test_logged_out_is_401_json(auth_app: Flask) -> None:
    for path in ("/api/stream", "/api/stream?last_event_id=1"):
        response = auth_app.test_client().get(path)
        assert response.status_code == 401
        assert response.get_json() == {"error": "authentication required"}
    assert auth_app.config["NETSENTRY_LIVE_STREAM"].limits.total == 0


@pytest.mark.parametrize("username", ["alice", "victor"])
def test_viewer_and_admin_can_stream(auth_app: Flask, in_memory_db: Database, username: str) -> None:
    in_memory_db.log_event(Event("PORT_SCAN", "10.0.0.1", "scan"))
    client = auth_app.test_client()
    login(client, username)
    response, chunks = open_stream(client)
    try:
        assert response.status_code == 200
        frames = read_events(chunks, 2)
        assert [f.event for f in frames] == ["hello", "event"]
    finally:
        response.close()


def test_opening_the_stream_does_not_count_as_activity(auth_app: Flask, clock: FakeClock) -> None:
    from src import auth

    client = auth_app.test_client()
    login(client, "victor")
    signed_in_at = clock.now
    clock.advance(600)
    response, _ = open_stream(client)
    try:
        assert response.status_code == 200
    finally:
        response.close()
    with client.session_transaction() as sess:
        assert float(sess[auth.SESSION_LAST_SEEN]) == signed_in_at


def test_existing_endpoints_are_unchanged(in_memory_db: Database, clock: FakeClock) -> None:
    in_memory_db.log_event(Event("PORT_SCAN", "10.0.0.1", "scan"))
    client = _open_app(in_memory_db, clock).test_client()
    assert client.get("/api/events").get_json()[0]["event_type"] == "PORT_SCAN"
    assert client.get("/api/stats").get_json()["total_events"] == 1
    assert client.get("/api/stats/timeline?range=1h").status_code == 200
    assert client.get("/api/stats/distribution").status_code == 200
    assert client.get("/api/blocked_ips").get_json() == []
    assert client.get("/api/siem/status").status_code == 200
    assert client.get("/healthz").get_json() == {"status": "ok"}
    assert client.get("/").status_code == 200


def test_frames_parse_one_to_one(in_memory_db: Database, clock: FakeClock) -> None:
    in_memory_db.log_event(Event("DNS_TUNNEL", "10.0.0.1", "x.evil\n\ndata: {}\nid: 999\n"))
    response, chunks = open_stream(_open_app(in_memory_db, clock).test_client())
    try:
        parsed = parse_sse(read_text(chunks, 2))
        assert [e.event for e in parsed.events] == ["hello", "event"]
        assert parsed.events[1].json()["details"] == "x.evil\n\ndata: {}\nid: 999\n"
        assert parsed.last_event_id == "1"
    finally:
        response.close()
