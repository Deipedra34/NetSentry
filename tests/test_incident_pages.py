"""The incident pages (src/templates/incident*.html)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from src.config import IncidentsConfig
from src.database import Database
from src.incidents import store
from src.web import create_app
from tests.auth_helpers import add_user, login, make_app
from tests.incident_helpers import incident

TEMPLATES = Path(__file__).parent.parent / "src" / "templates"


@pytest.fixture()
def database() -> Database:
    database = Database(":memory:")
    with database.transaction() as conn:
        store.insert_incident(conn, incident(note="</script><script>alert(1)</script>"))
    return database


def _page(client: FlaskClient, path: str) -> str:
    response = client.get(path)
    assert response.status_code == 200
    return response.text


def test_the_list_page(database: Database) -> None:
    page = _page(create_app(database).test_client(), "/incidents")
    assert '<option value="false_positive">False positive</option>' in page
    assert '<option value="command_and_control">Command and control</option>' in page
    assert '"credential_access": "Credential access"' in page


@pytest.mark.parametrize("name", ["incidents.html", "incident_script.js.html"])
def test_the_scripts_never_build_html(name: str) -> None:
    source = (TEMPLATES / name).read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\|\s*safe", source)


def test_no_page_when_disabled(database: Database) -> None:
    app = create_app(database, incidents_config=IncidentsConfig(enabled=False))
    assert app.test_client().get("/incidents").status_code == 404


def test_the_page_needs_a_login(database: Database, tmp_path: Path) -> None:
    add_user(database, "first-admin")
    add_user(database, "victor", role="viewer")
    client = make_app(database, tmp_path).test_client()
    assert client.get("/incidents").headers["Location"].startswith("/login")
    login(client, "victor")
    assert "victor" in _page(client, "/incidents")
