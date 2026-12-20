"""Tests for the read-only /api/plugins endpoint."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from src.database import Database
from src.web import create_app
from tests.auth_helpers import FakeClock, add_user, auth_config, login
from tests.plugin_helpers import make_host, plugin_dir, write_plugin

__all__ = ["plugin_dir"]


def _host(plugin_dir: Path):
    write_plugin(plugin_dir, "abc")
    host = make_host(plugin_dir, [
        {"name": "abc", "config": {"webhook": "https://hooks.example/SECRET-TOKEN"}},
        {"name": "missing_one"},
    ])
    host.load()
    return host


def test_plugins_are_reported_without_sensitive_fields(plugin_dir: Path, in_memory_db: Database) -> None:
    client = create_app(in_memory_db, plugin_host=_host(plugin_dir)).test_client()
    response = client.get("/api/plugins")
    assert response.status_code == 200
    body = response.get_json()
    assert body["enabled"] is True
    first, second = body["plugins"]
    assert first["name"] == "abc" and first["status"] == "active" and first["version"] == "1.0"
    assert len(first["sha256"]) == 12 and first["pinned"] is False
    assert second["status"] == "refused" and "neither plugins/missing_one.py" in second["reason"]
    text = response.get_data(as_text=True)
    assert "SECRET-TOKEN" not in text
    assert str(plugin_dir.parent) not in text
    assert "Traceback" not in text


def test_without_a_host_plugins_are_not_running(in_memory_db: Database) -> None:
    body = create_app(in_memory_db).test_client().get("/api/plugins").get_json()
    assert body == {"enabled": False, "plugins": []}


def test_a_broken_host_gives_an_error_not_a_crash(in_memory_db: Database) -> None:
    host = MagicMock()
    host.status.side_effect = RuntimeError("boom")
    response = create_app(in_memory_db, plugin_host=host).test_client().get("/api/plugins")
    assert response.status_code == 500
    assert "boom" not in response.get_data(as_text=True)


def test_login_is_required_with_auth_on(plugin_dir: Path, in_memory_db: Database, tmp_path: Path) -> None:
    app = create_app(in_memory_db, auth_config=auth_config(tmp_path), clock=FakeClock(),
                     plugin_host=_host(plugin_dir))
    client = app.test_client()
    add_user(in_memory_db, "admin_user")
    add_user(in_memory_db, "viewer_user", role="viewer")
    assert client.get("/api/plugins").status_code in (302, 401)
    login(client, "viewer_user")
    assert client.get("/api/plugins").status_code == 200  # read-only: viewers may see it


def test_basic_auth_protects_it_too(plugin_dir: Path, in_memory_db: Database) -> None:
    client = create_app(in_memory_db, username="admin", password="pw-123456789", plugin_host=_host(plugin_dir))
    assert client.test_client().get("/api/plugins").status_code == 401


def test_there_is_no_endpoint_to_load_or_upload_plugins(in_memory_db: Database) -> None:
    app = create_app(in_memory_db, plugin_host=MagicMock())
    rules = sorted((rule for rule in app.url_map.iter_rules() if "plugin" in rule.rule), key=lambda r: r.rule)
    assert [r.rule for r in rules] == ["/api/plugins", "/api/plugins/<name>/disable"]
    assert rules[0].methods is not None and "POST" not in rules[0].methods
