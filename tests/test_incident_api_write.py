"""Changing an incident through the API: who may, and what is stored."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient

from src.auth import CSRF_HEADER
from src.database import Database
from src.incidents import store
from src.incidents.store import IncidentStore
from src.web import create_app
from tests.auth_helpers import add_user, csrf_from_session, login, make_app
from tests.incident_helpers import incident

STATUS = "/api/incidents/1/status"


@pytest.fixture()
def database() -> Database:
    database = Database(":memory:")
    with database.transaction() as conn:
        store.insert_incident(conn, incident())
    return database


def _token(app: Flask) -> dict:
    return {CSRF_HEADER: app.config["NETSENTRY_LOCAL_CSRF_TOKEN"]}


def _signed_in(database: Database, tmp_path: Path, role: str) -> FlaskClient:
    add_user(database, "first-admin")
    add_user(database, "someone", role=role)
    client = make_app(database, tmp_path).test_client()
    login(client, "someone")
    return client


def test_an_admin_sets_the_status(database: Database, tmp_path: Path) -> None:
    client = _signed_in(database, tmp_path, "admin")
    response = client.post(STATUS, json={"status": "acknowledged"}, headers={CSRF_HEADER: csrf_from_session(client)})
    assert response.status_code == 200
    assert response.json["analyst_status"] == "acknowledged"
    (entry,) = IncidentStore(database).audit(1)
    assert (entry.actor, entry.action, entry.details) == ("someone", "set_status", "new -> acknowledged")


def test_a_viewer_may_not(database: Database, tmp_path: Path) -> None:
    client = _signed_in(database, tmp_path, "viewer")
    response = client.post(STATUS, json={"status": "resolved"}, headers={CSRF_HEADER: csrf_from_session(client)})
    assert response.status_code == 403
    assert IncidentStore(database).get(1).analyst_status == "new"


def test_the_session_csrf_token_is_required(database: Database, tmp_path: Path) -> None:
    client = _signed_in(database, tmp_path, "admin")
    assert client.post(STATUS, json={"status": "resolved"}).status_code == 400
    assert IncidentStore(database).get(1).analyst_status == "new"


def test_signed_out_is_refused(database: Database, tmp_path: Path) -> None:
    add_user(database, "first-admin")
    assert make_app(database, tmp_path).test_client().post(STATUS, json={}).status_code in (400, 401)


@pytest.mark.parametrize("bind_host", ["0.0.0.0", "192.168.1.5", None])
def test_refused_without_auth_on_a_network_dashboard(database: Database, bind_host: Any) -> None:
    app = create_app(database, bind_host=bind_host)
    response = app.test_client().post(STATUS, json={"status": "resolved"}, headers=_token(app))
    assert response.status_code == 403
    assert "auth.enabled" in response.json["error"]
    assert IncidentStore(database).get(1).analyst_status == "new"


def test_without_auth_a_local_request_needs_the_apps_token(database: Database) -> None:
    app = create_app(database, bind_host="127.0.0.1")
    client = app.test_client()
    assert client.post(STATUS, json={"status": "resolved"}).status_code == 400
    assert client.post(STATUS, json={"status": "resolved"}, headers={CSRF_HEADER: "wröng"}).status_code == 400
    # a page on another site that resolves to 127.0.0.1 (DNS rebinding)
    rebound = client.post(STATUS, json={"status": "resolved"}, headers=_token(app), base_url="http://evil.example")
    assert rebound.status_code == 403
    assert client.post(STATUS, json={"status": "resolved"}, headers=_token(app)).status_code == 200
    assert IncidentStore(database).audit(1)[0].actor == "local"


def test_bad_requests(database: Database) -> None:
    app = create_app(database, bind_host="127.0.0.1")
    client = app.test_client()
    for body in ({"status": "closed"}, {}, [], {"status": ["x"]}):
        assert client.post(STATUS, json=body, headers=_token(app)).status_code == 400
    for number in ("99", "9" * 30):
        path = f"/api/incidents/{number}/status"
        assert client.post(path, json={"status": "resolved"}, headers=_token(app)).status_code == 404


def test_incidents_cannot_be_deleted(database: Database) -> None:
    app = create_app(database, bind_host="127.0.0.1")
    assert app.test_client().delete("/api/incidents/1", headers=_token(app)).status_code == 405


NOTE = "/api/incidents/1/note"


def test_a_note_is_stored_as_plain_text(database: Database) -> None:
    app = create_app(database, bind_host="127.0.0.1")
    client = app.test_client()
    text = "<img src=x onerror=alert(1)>\nsecond\x00 line"
    response = client.post(NOTE, json={"note": text}, headers=_token(app))
    assert response.json["note"] == "<img src=x onerror=alert(1)>\nsecond line"
    assert "onerror" not in str([entry.to_dict() for entry in IncidentStore(database).audit(1)])
    assert client.post(NOTE, json={"note": ""}, headers=_token(app)).json["note"] == ""


@pytest.mark.parametrize("body", [{"note": "x" * 1001}, {"note": 5}, {}, "text"])
def test_bad_notes_are_refused(database: Database, body: Any) -> None:
    app = create_app(database, bind_host="127.0.0.1")
    assert app.test_client().post(NOTE, json=body, headers=_token(app)).status_code == 400
    assert IncidentStore(database).audit(1) == []


def test_a_viewer_may_not_write_a_note(database: Database, tmp_path: Path) -> None:
    client = _signed_in(database, tmp_path, "viewer")
    response = client.post(NOTE, json={"note": "x"}, headers={CSRF_HEADER: csrf_from_session(client)})
    assert response.status_code == 403
