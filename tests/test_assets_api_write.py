"""Changing devices through the dashboard: who may, and what."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from src.assets import store
from src.assets.models import Asset
from src.database import Database
from src.web import create_app
from tests.assets_helpers import ALICE, START
from tests.auth_helpers import add_user, csrf_from_session, login, make_app
from tests.test_assets_api import fill

CHANGES = [("state", "approved"), ("label", "TV"), ("note", "living room")]


@pytest.fixture()
def database() -> Database:
    opened = Database(":memory:")
    fill(opened)
    return opened


def asset(database: Database, number: int = 2) -> Asset:
    with database.transaction() as conn:
        found = store.get_asset(conn, number)
    assert found is not None
    return found


def actions(database: Database) -> Any:
    with database.transaction() as conn:
        return [(row[0], row[1]) for row in conn.execute("SELECT actor, action FROM asset_audit ORDER BY id")]


def local_app(database: Database, bind_host: str = "127.0.0.1") -> Any:
    app = create_app(database, bind_host=bind_host)
    return app, {"X-CSRF-Token": app.config["NETSENTRY_LOCAL_CSRF_TOKEN"]}


@pytest.mark.parametrize("field, value", CHANGES)
def test_an_admin_changes_a_device(database: Database, tmp_path: Path, field: str, value: str) -> None:
    add_user(database, "alice")
    client = make_app(database, tmp_path).test_client()
    login(client, "alice")
    headers = {"X-CSRF-Token": csrf_from_session(client)}
    response = client.post(f"/api/devices/2/{field}", json={field: value}, headers=headers)
    assert response.status_code == 200 and response.json[field] == value
    assert getattr(asset(database), field) == value
    assert [actor for actor, _ in actions(database)] == ["alice"]


# signed out, the missing CSRF token is noticed first
@pytest.mark.parametrize("user, status", [(None, 400), ("viewer", 403), ("admin-without-token", 400)])
def test_everyone_else_is_refused(database: Database, tmp_path: Path, user: Optional[str], status: int) -> None:
    add_user(database, "someone")
    client = make_app(database, tmp_path).test_client()
    headers: Dict[str, str] = {}
    if user is not None:
        add_user(database, user, role="viewer" if user == "viewer" else "admin")
        login(client, user)
        headers = {"X-CSRF-Token": csrf_from_session(client) if user == "viewer" else "wrong"}
    for field, value in CHANGES:
        assert client.post(f"/api/devices/2/{field}", json={field: value}, headers=headers).status_code == status
    assert asset(database).state == "unknown" and actions(database) == []


def test_without_accounts_only_a_local_dashboard_may_write(database: Database) -> None:
    app, headers = local_app(database)
    client = app.test_client()
    assert client.post("/api/devices/2/label", json={"label": "TV"}).status_code == 400  # no token
    assert client.post("/api/devices/2/label", json={"label": "TV"}, headers=headers).status_code == 200
    assert actions(database) == [("local", "set_label")]
    app, headers = local_app(database, bind_host="0.0.0.0")
    response = app.test_client().post("/api/devices/2/label", json={"label": "X"}, headers=headers)
    assert response.status_code == 403 and "auth.enabled" in response.json["error"]
    assert asset(database).label == "TV"


@pytest.mark.parametrize("path, body, status", [
    ("2/state", {"state": "deleted"}, 400),
    ("2/state", {}, 400),
    ("2/state", ["approved"], 400),
    ("2/state", {"state": "approved", "vendor": "x"}, 400),
    ("2/label", {"label": "x" * 101}, 400),
    ("2/label", {"label": None}, 400),
    ("2/note", {"note": "x" * 1001}, 400),
    ("2/vendor", {"vendor": "x"}, 404),
    ("99/state", {"state": "approved"}, 404),
    (f"{2**70}/state", {"state": "approved"}, 404),
])
def test_invalid_changes(database: Database, path: str, body: Any, status: int) -> None:
    app, headers = local_app(database)
    assert app.test_client().post(f"/api/devices/{path}", json=body, headers=headers).status_code == status
    assert asset(database).mac == ALICE and asset(database).last_seen == START + 500 and actions(database) == []


def test_nothing_can_be_deleted(database: Database) -> None:
    app, headers = local_app(database)
    for path in ("/api/devices", "/api/devices/2", "/api/devices/2/state"):
        assert app.test_client().delete(path, headers=headers).status_code == 405


def test_approving_everything_needs_a_confirmation(database: Database) -> None:
    app, headers = local_app(database)
    client = app.test_client()
    for body in ({}, {"confirm": False}, {"confirm": "true"}, {"confirm": 1}, {"confirm": True, "state": "x"}):
        assert client.post("/api/devices/approve-all", json=body, headers=headers).status_code == 400
    assert asset(database).state == "unknown"
    response = client.post("/api/devices/approve-all", json={"confirm": True}, headers=headers)
    assert response.json == {"approved": 1}
    assert asset(database).state == "approved" and asset(database, 3).state == "ignored"
    assert actions(database) == [("local", "approve_all")]


def test_approving_everything_is_for_admins(database: Database, tmp_path: Path) -> None:
    add_user(database, "viewer", role="viewer")
    client = make_app(database, tmp_path).test_client()
    login(client, "viewer")
    headers = {"X-CSRF-Token": csrf_from_session(client)}
    response = client.post("/api/devices/approve-all", json={"confirm": True}, headers=headers)
    assert response.status_code == 403 and asset(database).state == "unknown"
