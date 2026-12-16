"""Tests for passive requests (src/auth.py passive_session): they're checked
against the session rules like any request, but don't count as activity
for the idle timeout."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from flask import Flask, jsonify
from flask.testing import FlaskClient

from src import auth
from src.database import Database
from tests.auth_helpers import FakeClock, add_user, login, make_app


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def app(in_memory_db: Database, tmp_path: Path, clock: FakeClock) -> Flask:
    add_user(in_memory_db, "alice", "viewer")
    app = make_app(in_memory_db, tmp_path, clock=clock, idle_timeout_minutes=60, session_lifetime_minutes=480)

    @app.route("/api/passive-probe")
    @auth.passive_session
    @auth.login_required
    def passive_probe() -> Any:
        return jsonify({"session": auth.current_session_key()})

    return app


@pytest.fixture()
def client(app: Flask) -> FlaskClient:
    return app.test_client()


def test_passive_requests_do_not_reset_the_idle_timer(client: FlaskClient, clock: FakeClock) -> None:
    login(client, "alice")
    clock.advance(59 * 60)
    assert client.get("/api/passive-probe").status_code == 200
    clock.advance(2 * 60)
    # 61 minutes after the last real request: signed out
    assert client.get("/api/stats").status_code == 401


def test_passive_requests_are_still_checked(client: FlaskClient, clock: FakeClock) -> None:
    login(client, "alice")
    clock.advance(61 * 60)
    assert client.get("/api/passive-probe").status_code == 401


def test_normal_requests_still_reset_the_idle_timer(client: FlaskClient, clock: FakeClock) -> None:
    login(client, "alice")
    clock.advance(59 * 60)
    assert client.get("/api/stats").status_code == 200
    clock.advance(59 * 60)
    assert client.get("/api/passive-probe").status_code == 200


def test_passive_requests_refuse_a_disabled_user(client: FlaskClient, in_memory_db: Database) -> None:
    login(client, "alice")
    auth.set_account_disabled(in_memory_db, "alice", True)
    assert client.get("/api/passive-probe").status_code == 401


def test_current_session_key_names_the_login_session(client: FlaskClient, clock: FakeClock) -> None:
    login(client, "alice")
    key = client.get("/api/passive-probe").get_json()["session"]
    assert key == [1, clock.now]


def test_current_session_key_without_a_session(app: Flask) -> None:
    with app.test_request_context("/"):
        assert auth.current_session_key() is None


def test_passive_marker_survives_wrapping_in_either_order() -> None:
    def view() -> str:
        return "ok"

    assert not auth.is_passive_view(view)
    assert auth.is_passive_view(auth.login_required(auth.passive_session(view)))

    def other() -> str:
        return "ok"

    assert auth.is_passive_view(auth.passive_session(auth.login_required(other)))
    assert not auth.is_passive_view(None)


def test_load_session_user_touch_flag(app: Flask, in_memory_db: Database) -> None:
    with app.test_request_context("/"):
        auth.start_login_session(1, 100.0)
        assert auth.load_session_user(in_memory_db, 200.0, 3600, 3600, touch=False) is not None
        assert float(auth.session[auth.SESSION_LAST_SEEN]) == 100.0
        assert auth.load_session_user(in_memory_db, 300.0, 3600, 3600) is not None
        assert float(auth.session[auth.SESSION_LAST_SEEN]) == 300.0
