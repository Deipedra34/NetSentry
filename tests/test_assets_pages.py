"""The device pages (src/templates/device*.html)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from src.assets import admin, store
from src.config import AssetsConfig
from src.database import Database
from src.web import create_app
from tests.auth_helpers import add_user, login, make_app
from tests.test_assets_api import fill

TEMPLATES = Path(__file__).parent.parent / "src" / "templates"
HOSTILE = "</script><script>alert(1)</script>"


@pytest.fixture()
def database() -> Database:
    opened = Database(":memory:")
    fill(opened)
    with opened.transaction() as conn:
        conn.execute("UPDATE assets SET hostname = ?, vendor = ?, vendor_class = ?", (HOSTILE,) * 3)
        assert store.get_asset(conn, 2)
    admin.set_label(opened, 2, HOSTILE, "cli")
    admin.set_note(opened, 2, HOSTILE, "cli")
    return opened


def page_of(client: FlaskClient, path: str) -> str:
    response = client.get(path)
    assert response.status_code == 200
    # stored text is only ever loaded by the script, never in the page
    assert "alert(1)" not in response.text
    return response.text


@pytest.mark.parametrize("name", sorted(path.name for path in TEMPLATES.glob("device*.html")))
def test_the_scripts_never_build_html(name: str) -> None:
    source = (TEMPLATES / name).read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\|\s*safe", source)


def test_the_list_page(database: Database) -> None:
    app = create_app(database, bind_host="127.0.0.1")
    page = page_of(app.test_client(), "/devices")
    assert '<option value="dhcp_server">DHCP server</option>' in page and 'id="approve-all"' in page
    assert app.config["NETSENTRY_LOCAL_CSRF_TOKEN"] in page


def test_a_viewer_gets_no_controls(database: Database, tmp_path: Path) -> None:
    add_user(database, "first-admin")
    add_user(database, "victor", role="viewer")
    client = make_app(database, tmp_path).test_client()
    assert client.get("/devices").headers["Location"].startswith("/login")
    login(client, "victor")
    page = page_of(client, "/devices")
    assert "victor" in page and '<button type="button" class="button" id="approve-all">' not in page
    assert "csrfToken: null" in page


def test_an_open_network_dashboard_says_why_it_is_read_only(database: Database) -> None:
    page = page_of(create_app(database, bind_host="0.0.0.0").test_client(), "/devices")
    assert "auth.enabled: true" in page and "csrfToken: null" in page


def test_no_page_when_disabled(database: Database) -> None:
    client = create_app(database, assets_config=AssetsConfig(enabled=False)).test_client()
    assert client.get("/devices").status_code == 404


def test_the_detail_page(database: Database, tmp_path: Path) -> None:
    page = page_of(create_app(database, bind_host="127.0.0.1").test_client(), "/devices/2")
    assert 'id="label-form"' in page and 'id="note-form"' in page and 'data-state="approved"' in page
    add_user(database, "first-admin")
    add_user(database, "victor", role="viewer")
    client = make_app(database, tmp_path).test_client()
    login(client, "victor")
    page = page_of(client, "/devices/2")
    assert 'id="label-form"' not in page and "canWrite: false" in page and "csrfToken: null" in page


@pytest.mark.parametrize("path", ["/devices/99", "/devices/" + "9" * 30, "/devices/x"])
def test_unknown_device_pages_are_404(database: Database, path: str) -> None:
    assert create_app(database).test_client().get(path).status_code == 404


def test_the_dashboard_cards(database: Database) -> None:
    page = create_app(database).test_client().get("/").text
    assert 'href="/devices?state=unknown"' in page and "const DEVICES = true" in page
    off = create_app(database, assets_config=AssetsConfig(enabled=False)).test_client().get("/").text
    # links in the script are only made for known devices, and there are none
    assert 'href="/devices?' not in off and 'href="/devices"' not in off and "const DEVICES = false" in off
