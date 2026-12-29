"""The incident read endpoints (src/incidents/web.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from flask.testing import FlaskClient

from src.config import IncidentsConfig
from src.database import Database
from src.incidents import store
from src.incidents.scoring import Score
from src.web import create_app
from tests.auth_helpers import add_user, login, make_app
from tests.incident_helpers import at, incident


def _fill(database: Database) -> None:
    """#1 open and critical, #2 closed, resolved and low, #3 an IPv6 /64."""
    with database.transaction() as conn:
        store.insert_incident(conn, incident(
            actor_key="ip:203.0.113.5", score=Score(base=75), last_seen=at(600),
            stages=["reconnaissance", "impact"], event_count=40,
        ))
        store.insert_incident(conn, incident(
            actor_key="ip:203.0.113.6", score=Score(base=10), status="closed", closed_at=at(100),
            analyst_status="resolved",
        ))
        store.insert_incident(conn, incident(
            actor_key="net:2a00:1450:4001:1::/64", score=Score(base=55), first_seen=at(5000), last_seen=at(6000),
        ))


@pytest.fixture()
def client() -> FlaskClient:
    database = Database(":memory:")
    _fill(database)
    return create_app(database).test_client()


def _ids(client: FlaskClient, query: str = "") -> Any:
    response = client.get(f"/api/incidents{query}")
    assert response.status_code == 200, response.json
    return [entry["id"] for entry in response.json["entries"]]


def test_the_list(client: FlaskClient) -> None:
    payload = client.get("/api/incidents").json
    assert [entry["id"] for entry in payload["entries"]] == [3, 1, 2]
    assert (payload["total"], payload["page"], payload["pages"]) == (3, 1, 1)
    assert payload["summary"] == {"open": 2, "low": 0, "medium": 0, "high": 1, "critical": 1}
    assert payload["entries"][1]["title"] == "2-stage activity by host 203.0.113.5, up to Impact"


@pytest.mark.parametrize(
    "query, ids",
    [
        ("?status=closed", [2]),
        ("?analyst_status=resolved", [2]),
        ("?severity=critical", [1]),
        ("?stage=impact", [1]),
        ("?actor=203.0.113.5", [1]),
        ("?actor=ip:203.0.113.5", [1]),
        ("?actor=net:2a00:1450:4001:1::/64", [3]),
        ("?actor=' OR 1=1 --", []),
        ("?since=2026-01-01T13:00:00Z", [3]),
        ("?since=2026-01-01T13:00:00+00:00", [3]),
        ("?until=2026-01-01T13:00:00", [1, 2]),
        ("?sort=score", [1, 3, 2]),
        ("?sort=events", [1, 3, 2]),
        ("?status=open&severity=high", [3]),
        ("?per_page=1&page=2", [1]),
        ("?per_page=0&page=-3", [3, 1, 2]),
        ("?page=99999999999999999999", []),
    ],
)
def test_filters_sorting_and_pages(client: FlaskClient, query: str, ids: list) -> None:
    assert _ids(client, query) == ids


@pytest.mark.parametrize(
    "query", ["?status=<script>", "?severity=urgent", "?stage=qqq", "?sort=id;DROP", "?since=yesterday",
              "?analyst_status=qqq", "?actor=" + "1" * 100],
)
def test_bad_parameters_are_refused_without_echoing_them(client: FlaskClient, query: str) -> None:
    response = client.get(f"/api/incidents{query}")
    assert response.status_code == 400
    assert query.split("=")[1] not in response.json["error"]


def test_no_endpoints_when_disabled() -> None:
    app = create_app(Database(":memory:"), incidents_config=IncidentsConfig(enabled=False))
    assert app.test_client().get("/api/incidents").status_code == 404


def test_reading_needs_a_login_but_not_the_admin_role(tmp_path: Path) -> None:
    database = Database(":memory:")
    _fill(database)
    add_user(database, "root-admin")
    add_user(database, "viewer1", role="viewer")
    client = make_app(database, tmp_path).test_client()
    assert client.get("/api/incidents").status_code == 401
    login(client, "viewer1")
    assert client.get("/api/incidents").status_code == 200


def test_the_summary(client: FlaskClient) -> None:
    assert client.get("/api/incidents/summary").json == {"open": 2, "low": 0, "medium": 0, "high": 1, "critical": 1}
