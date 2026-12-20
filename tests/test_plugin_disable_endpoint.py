"""Tests for the admin-only plugin disable action."""

from __future__ import annotations

from pathlib import Path

from src.auth import CSRF_HEADER
from src.database import Database
from src.web import create_app
from tests.auth_helpers import FakeClock, add_user, auth_config, csrf_from_session, login
from tests.plugin_helpers import make_host, plugin_dir, write_plugin

__all__ = ["plugin_dir"]


def _host(plugin_dir: Path):
    write_plugin(plugin_dir, "abc")
    host = make_host(plugin_dir, [{"name": "abc"}])
    host.load()
    return host


def _auth_app(db: Database, tmp_path: Path, host):
    app = create_app(db, auth_config=auth_config(tmp_path), clock=FakeClock(), plugin_host=host)
    app.config["TESTING"] = True
    add_user(db, "admin_user")
    add_user(db, "viewer_user", role="viewer")
    return app


def _audit(db: Database):
    return [e for e in db.get_audit_entries() if e.action == "plugin_disable"]


def test_an_admin_disables_a_running_plugin(plugin_dir: Path, in_memory_db: Database, tmp_path: Path) -> None:
    host = _host(plugin_dir)
    client = _auth_app(in_memory_db, tmp_path, host).test_client()
    login(client, "admin_user")
    response = client.post("/api/plugins/abc/disable", headers={CSRF_HEADER: csrf_from_session(client)})
    assert response.status_code == 200
    assert response.get_json()["plugin"]["status"] == "disabled"
    assert host.record("abc").reason == "disabled by admin_user from the dashboard"
    [entry] = _audit(in_memory_db)
    assert (entry.actor, entry.target, entry.result) == ("admin_user", "abc", "success")
    again = client.post("/api/plugins/abc/disable", headers={CSRF_HEADER: csrf_from_session(client)})
    assert again.status_code == 409


def test_viewers_are_refused_and_audited(plugin_dir: Path, in_memory_db: Database, tmp_path: Path) -> None:
    host = _host(plugin_dir)
    client = _auth_app(in_memory_db, tmp_path, host).test_client()
    login(client, "viewer_user")
    response = client.post("/api/plugins/abc/disable", headers={CSRF_HEADER: csrf_from_session(client)})
    assert response.status_code == 403
    assert host.record("abc").status == "active"
    [entry] = _audit(in_memory_db)
    assert entry.result == "refused" and "admin_required" in entry.details


def test_the_csrf_token_is_required(plugin_dir: Path, in_memory_db: Database, tmp_path: Path) -> None:
    host = _host(plugin_dir)
    client = _auth_app(in_memory_db, tmp_path, host).test_client()
    login(client, "admin_user")
    assert client.post("/api/plugins/abc/disable").status_code in (400, 403)
    assert client.post("/api/plugins/abc/disable", headers={CSRF_HEADER: "wrong"}).status_code in (400, 403)
    assert host.record("abc").status == "active"


def test_signed_out_users_cannot_disable(plugin_dir: Path, in_memory_db: Database, tmp_path: Path) -> None:
    host = _host(plugin_dir)
    client = _auth_app(in_memory_db, tmp_path, host).test_client()
    assert client.post("/api/plugins/abc/disable").status_code in (302, 400, 401, 403)
    assert host.record("abc").status == "active"


def test_unknown_and_invalid_names_are_not_found(plugin_dir: Path, in_memory_db: Database, tmp_path: Path) -> None:
    client = _auth_app(in_memory_db, tmp_path, _host(plugin_dir)).test_client()
    login(client, "admin_user")
    token = {CSRF_HEADER: csrf_from_session(client)}
    assert client.post("/api/plugins/nope_plugin/disable", headers=token).status_code == 404
    assert client.post("/api/plugins/..%2Fetc/disable", headers=token).status_code == 404


def test_without_plugins_there_is_nothing_to_disable(in_memory_db: Database, tmp_path: Path) -> None:
    client = _auth_app(in_memory_db, tmp_path, None).test_client()
    login(client, "admin_user")
    assert client.post("/api/plugins/abc/disable", headers={CSRF_HEADER: csrf_from_session(client)}).status_code == 404


def test_auth_off_allows_local_requests_with_the_page_token(plugin_dir: Path, in_memory_db: Database) -> None:
    host = _host(plugin_dir)
    app = create_app(in_memory_db, plugin_host=host, bind_host="127.0.0.1")
    client = app.test_client()
    token = app.config["NETSENTRY_LOCAL_CSRF_TOKEN"]
    local = {"REMOTE_ADDR": "127.0.0.1"}
    assert client.post("/api/plugins/abc/disable", environ_base=local).status_code == 400
    response = client.post("/api/plugins/abc/disable", environ_base=local, headers={CSRF_HEADER: token})
    assert response.status_code == 200
    assert _audit(in_memory_db)[0].actor == "local"


def test_auth_off_refuses_network_requests(plugin_dir: Path, in_memory_db: Database) -> None:
    host = _host(plugin_dir)
    app = create_app(in_memory_db, plugin_host=host, bind_host="0.0.0.0")  # nosec B104 - test value
    token = app.config["NETSENTRY_LOCAL_CSRF_TOKEN"]
    response = app.test_client().post(
        "/api/plugins/abc/disable", environ_base={"REMOTE_ADDR": "192.0.2.50"}, headers={CSRF_HEADER: token}
    )
    assert response.status_code == 403
    assert host.record("abc").status == "active"
    [entry] = _audit(in_memory_db)
    assert entry.actor == "anonymous" and entry.result == "refused"
