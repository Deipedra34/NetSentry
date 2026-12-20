"""Tests for the dashboard's Plugins panel."""

from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import MagicMock

from src.database import Database
from src.web import create_app
from tests.auth_helpers import FakeClock, add_user, auth_config, csrf_from_session, login


def _panel_settings(page: str) -> dict:
    match = re.search(r"const PLUGINS = (\{.*?\});", page)
    assert match is not None
    return json.loads(match.group(1))


def test_no_panel_without_plugins(in_memory_db: Database) -> None:
    page = create_app(in_memory_db).test_client().get("/").get_data(as_text=True)
    assert 'id="plugins-panel"' not in page
    assert _panel_settings(page) == {"enabled": False, "can_disable": False, "csrf": None}


def test_the_panel_states_what_it_cannot_do(in_memory_db: Database) -> None:
    page = create_app(in_memory_db, plugin_host=MagicMock()).test_client().get("/").get_data(as_text=True)
    assert 'id="plugins-panel"' in page and 'id="plugins-body"' in page
    assert "can't be loaded or changed here" in page
    # no upload, path or code inputs anywhere in the panel
    panel = page[page.index('id="plugins-panel"'):page.index("</main>")]
    assert "<input" not in panel and "<form" not in panel and "<textarea" not in panel


def test_admins_get_the_disable_button_viewers_do_not(in_memory_db: Database, tmp_path: Path) -> None:
    app = create_app(in_memory_db, auth_config=auth_config(tmp_path), clock=FakeClock(), plugin_host=MagicMock())
    add_user(in_memory_db, "admin_user")
    add_user(in_memory_db, "viewer_user", role="viewer")
    admin = app.test_client()
    login(admin, "admin_user")
    settings = _panel_settings(admin.get("/").get_data(as_text=True))
    assert settings["can_disable"] is True and settings["csrf"] == csrf_from_session(admin)
    viewer = app.test_client()
    login(viewer, "viewer_user")
    page = viewer.get("/").get_data(as_text=True)
    assert _panel_settings(page) == {"enabled": True, "can_disable": False, "csrf": None}


def test_auth_off_offers_disable_only_locally(in_memory_db: Database) -> None:
    app = create_app(in_memory_db, plugin_host=MagicMock(), bind_host="127.0.0.1")
    local = app.test_client().get("/", environ_base={"REMOTE_ADDR": "127.0.0.1"}).get_data(as_text=True)
    assert _panel_settings(local)["csrf"] == app.config["NETSENTRY_LOCAL_CSRF_TOKEN"]
    remote_app = create_app(in_memory_db, plugin_host=MagicMock(), bind_host="0.0.0.0")  # nosec B104
    remote = remote_app.test_client().get("/", environ_base={"REMOTE_ADDR": "192.0.2.9"}).get_data(as_text=True)
    assert _panel_settings(remote)["can_disable"] is False


def test_the_panel_script_uses_text_content_only(in_memory_db: Database) -> None:
    page = create_app(in_memory_db, plugin_host=MagicMock()).test_client().get("/").get_data(as_text=True)
    start = page.index("const PLUGINS = ")
    script = page[start:page.index("function refreshDashboard()", start)]
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script
    assert "textContent" in script
