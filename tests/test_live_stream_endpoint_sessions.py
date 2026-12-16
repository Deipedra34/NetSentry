"""Tests for session enforcement on open /api/stream responses: expiry,
idle timeout (heartbeats don't count as activity), disabled and deleted
users, and logout. A fake clock drives everything; nothing sleeps."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator, Tuple

import pytest
from flask import Flask
from flask.testing import FlaskClient

from src import auth
from src.database import Database
from src.live_stream.hub import LiveStream
from tests.auth_helpers import FakeClock, add_user, csrf_from_session, login, make_app
from tests.live_stream_helpers import manual_stream, open_stream, read_text, read_until_end
from tests.sse_helpers import parse_sse


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def app(in_memory_db: Database, tmp_path: Path, clock: FakeClock) -> Flask:
    add_user(in_memory_db, "alice", "admin")
    add_user(in_memory_db, "victor", "viewer")
    app = make_app(
        in_memory_db, tmp_path, clock=clock, idle_timeout_minutes=60, session_lifetime_minutes=480
    )
    hub = manual_stream(app, clock)
    hub.settings.session_recheck_seconds = 30
    return app


def _hub(app: Flask) -> LiveStream:
    return app.config["NETSENTRY_LIVE_STREAM"]


def _signed_in(app: Flask, username: str = "victor") -> FlaskClient:
    client = app.test_client()
    login(client, username)
    return client


def _stream(client: FlaskClient) -> Tuple[Any, Iterator[bytes]]:
    response, chunks = open_stream(client)
    assert response.status_code == 200
    read_text(chunks, 1)  # hello
    return response, chunks


def _final_auth_reason(chunks: Iterator[bytes]) -> str:
    """Reads to the end of the stream; the reason of its last (auth) frame."""
    parsed = parse_sse(read_until_end(chunks, limit=2000))
    assert parsed.events, "the stream ended without an auth frame"
    final = parsed.events[-1]
    assert final.event == "auth"
    assert all(e.event != "auth" for e in parsed.events[:-1])
    return str(final.json()["reason"])


def test_heartbeats_do_not_extend_the_idle_timeout(app: Flask, clock: FakeClock) -> None:
    signed_in_at = clock.now
    response, chunks = _stream(_signed_in(app))
    try:
        assert _final_auth_reason(chunks) == "idle"
        # closed within one recheck of the 60-minute idle timeout
        assert 3600 <= clock.now - signed_in_at <= 3600 + 30
    finally:
        response.close()
    assert len(_hub(app).registry) == 0 and _hub(app).limits.total == 0
    assert len(_hub(app).activity) == 0


def _heartbeats_for(chunks: Iterator[bytes], clock: FakeClock, seconds: float) -> None:
    """Reads heartbeats until seconds have passed; fails on anything else."""
    until = clock.now + seconds
    while clock.now < until:
        assert read_text(chunks, 1) == ": keep-alive\n\n"


def test_other_requests_from_the_session_keep_the_stream_open(app: Flask, clock: FakeClock) -> None:
    client = _signed_in(app)
    response, chunks = _stream(client)
    try:
        # 50 minutes of nothing but heartbeats, then the page makes a request
        _heartbeats_for(chunks, clock, 50 * 60)
        assert client.get("/api/stats").status_code == 200
        # 100 minutes after sign-in the stream is still open...
        _heartbeats_for(chunks, clock, 50 * 60)
        assert client.get("/api/stats").status_code == 200
        last_request = clock.now
        # ...and closes an idle timeout after the last real request
        assert _final_auth_reason(chunks) == "idle"
        assert 3600 <= clock.now - last_request <= 3600 + 30
    finally:
        response.close()


def test_absolute_lifetime_closes_the_stream(app: Flask, clock: FakeClock) -> None:
    client = _signed_in(app)
    signed_in_at = clock.now
    response, chunks = _stream(client)
    try:
        # stay active: a request every 25 minutes, the last at 475
        while clock.now - signed_in_at < 470 * 60:
            clock.advance(25 * 60)
            assert client.get("/api/stats").status_code == 200
        assert _final_auth_reason(chunks) == "expired"
        assert clock.now - signed_in_at >= 480 * 60
    finally:
        response.close()


def test_disabling_the_user_closes_the_stream(app: Flask, in_memory_db: Database, clock: FakeClock) -> None:
    response, chunks = _stream(_signed_in(app))
    try:
        read_text(chunks, 1)
        auth.set_account_disabled(in_memory_db, "victor", True)
        start = clock.now
        assert _final_auth_reason(chunks) == "disabled"
        assert clock.now - start <= 30
    finally:
        response.close()


def test_deleting_the_user_closes_the_stream(app: Flask, in_memory_db: Database) -> None:
    response, chunks = _stream(_signed_in(app))
    try:
        auth.delete_account(in_memory_db, "victor")
        assert _final_auth_reason(chunks) == "deleted"
    finally:
        response.close()


def test_logout_closes_that_sessions_streams_immediately(app: Flask, clock: FakeClock) -> None:
    client = _signed_in(app)
    first, first_chunks = _stream(client)
    second, second_chunks = _stream(client)  # a second tab, same browser
    # session keys are (user id, sign-in time): sign in later, as a real
    # second browser would
    clock.advance(1)
    other_browser = _signed_in(app, "victor")
    other, other_chunks = _stream(other_browser)
    try:
        start = clock.now
        assert client.post("/logout", data={"csrf_token": csrf_from_session(client)}).status_code == 302
        assert _final_auth_reason(first_chunks) == "logged_out"
        assert _final_auth_reason(second_chunks) == "logged_out"
        assert clock.now == start
        # the same user's session in another browser keeps streaming
        assert read_text(other_chunks, 1) == ": keep-alive\n\n"
        assert len(_hub(app).registry) == 1
    finally:
        for response in (first, second, other):
            response.close()
    # and reconnecting after logout is refused
    assert client.get("/api/stream").status_code == 401


def test_a_failed_logout_closes_nothing(app: Flask) -> None:
    client = _signed_in(app)
    response, chunks = _stream(client)
    try:
        assert client.post("/logout", data={"csrf_token": "forged"}).status_code == 400
        assert read_text(chunks, 1) == ": keep-alive\n\n"
    finally:
        response.close()


def test_reconnecting_with_an_idle_session_is_refused(app: Flask, clock: FakeClock) -> None:
    client = _signed_in(app)
    clock.advance(61 * 60)
    assert client.get("/api/stream").status_code == 401


def test_admins_are_checked_the_same_way(app: Flask, in_memory_db: Database) -> None:
    add_user(in_memory_db, "carol", "admin")
    response, chunks = _stream(_signed_in(app, "carol"))
    try:
        auth.set_account_disabled(in_memory_db, "carol", True)
        assert _final_auth_reason(chunks) == "disabled"
    finally:
        response.close()
