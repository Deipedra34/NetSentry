"""The device read endpoints (src/assets/web.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, List

import pytest
from flask.testing import FlaskClient

from src.assets import admin, store
from src.assets.models import Address, Asset, Service
from src.config import AssetsConfig
from src.database import Database
from src.web import create_app
from tests.assets_helpers import ALICE, BOB, ROUTER, START
from tests.auth_helpers import add_user, login, make_app


def fill(database: Database) -> None:
    """#1 the router, #2 Alice's two-address laptop, #3 Bob's on a VLAN."""
    with database.transaction() as conn:
        for asset in (
            Asset("eth0", ROUTER, START, START + 900, vendor="Example Inc", state="approved", is_gateway=True),
            Asset("eth0", ALICE, START, START + 500, hostname="laptop"),
            Asset("eth0.20", BOB, START, START + 100, state="ignored"),
        ):
            store.save_asset(conn, asset)
        store.save_addresses(conn, 2, [
            Address("192.0.2.10", "dhcp", START, START + 100), Address("fe80::a", "ndp", START, START + 500, True),
        ])
        store.save_services(conn, 2, [Service("tcp", 443, START, START, 2), Service("tcp", 22, START, START, 1)])


@pytest.fixture()
def database() -> Database:
    opened = Database(":memory:")
    fill(opened)
    return opened


@pytest.fixture()
def client(database: Database, monkeypatch: pytest.MonkeyPatch) -> FlaskClient:
    monkeypatch.setattr("src.assets.web.time.time", lambda: START + 1000)
    return create_app(database, assets_config=AssetsConfig(online_threshold_minutes=10)).test_client()


def ids(client: FlaskClient, query: str = "") -> List[int]:
    response = client.get(f"/api/devices{query}")
    assert response.status_code == 200, response.json
    return [entry["id"] for entry in response.json["entries"]]


def test_the_list(client: FlaskClient) -> None:
    payload = client.get("/api/devices").json
    assert [entry["id"] for entry in payload["entries"]] == [1, 2, 3]
    assert (payload["total"], payload["page"], payload["pages"]) == (3, 1, 1)
    assert payload["summary"] == {"total": 3, "online": 2, "unknown": 1}
    laptop = payload["entries"][1]
    assert laptop["online"] and laptop["service_count"] == 2
    assert [(a["ip"], a["conflict"]) for a in laptop["addresses"]] == [("fe80::a", True), ("192.0.2.10", False)]
    assert client.get("/api/devices/summary").json == payload["summary"]


@pytest.mark.parametrize("query, expected", [
    ("?state=unknown", [2]), ("?online=false", [3]), ("?online=true", [1, 2]), ("?role=gateway", [1]),
    ("?vendor=example", [1]), ("?interface=eth0", [1, 2, 3]), ("?interface=eth0.20", [3]),
    ("?search=laptop", [2]), ("?search=192.0.2.10", [2]), ("?search=%27%20OR%201=1", []),
    ("?sort=mac", [1, 2, 3]), ("?per_page=1&page=2", [2]), ("?page=99", []),
    ("?since=2027-01-15T08:08:00Z", [1, 2]), ("?until=2027-01-15T08:08:00+00:00", [3]),
])
def test_filters_and_pages(client: FlaskClient, query: str, expected: List[int]) -> None:
    assert ids(client, query) == expected


@pytest.mark.parametrize("query", [
    "state=<script>", "online=maybe", "role=printer", "sort=id;drop", "since=yesterday", "until=99999-01-01",
    "search=" + "x" * 101, "vendor=" + "x" * 101,
])
def test_bad_parameters_are_named_but_not_repeated(client: FlaskClient, query: str) -> None:
    response = client.get(f"/api/devices?{query}")
    name, value = query.split("=", 1)
    assert response.status_code == 400
    assert response.json["error"].startswith(name) and value not in response.json["error"]


def test_the_page_size_is_capped(client: FlaskClient) -> None:
    assert client.get("/api/devices?per_page=100000").json["per_page"] == 200


def test_one_device(client: FlaskClient, database: Database) -> None:
    admin.set_state(database, 2, "approved", "alice")
    data = client.get("/api/devices/2").json
    assert (data["mac"], data["state"], data["approved_by"]) == (ALICE, "approved", "alice")
    assert [service["port"] for service in data["services"]] == [22, 443]
    assert data["addresses"][1]["source"] == "dhcp"
    assert [(entry["action"], entry["actor"]) for entry in data["audit"]] == [("approve", "alice")]
    for missing in ("99", str(2**70)):
        assert client.get(f"/api/devices/{missing}").status_code == 404


PATHS = ("/api/devices", "/api/devices/1", "/api/devices/summary")


def test_signed_in_users_only(database: Database, tmp_path: Path) -> None:
    add_user(database, "viewer", role="viewer")
    client = make_app(database, tmp_path).test_client()
    assert [client.get(path).status_code for path in PATHS] == [401] * 3
    login(client, "viewer")
    assert [client.get(path).status_code for path in PATHS] == [200] * 3


def test_disabled_means_no_endpoints(database: Database) -> None:
    client: Any = create_app(database, assets_config=AssetsConfig(enabled=False)).test_client()
    assert [client.get(path).status_code for path in PATHS] == [404] * 3
