"""Devices next to events and incidents (src/assets/context.py)."""

from __future__ import annotations

from typing import Any, Dict

import pytest

from src.assets import admin, store
from src.assets.models import Address, Asset
from src.config import AssetsConfig, Config, IncidentsConfig
from src.database import Database, Event
from src.incidents.correlator import Correlator
from src.incidents.rebuild import rebuild_incidents
from src.web import create_app
from tests.assets_helpers import ALICE, BOB, ROUTER, START


@pytest.fixture()
def database() -> Database:
    """Alice used 192.0.2.10 first, Bob has it now."""
    opened = Database(":memory:")
    with opened.transaction() as conn:
        for number, (mac, vendor) in enumerate(((ALICE, "Example Inc"), (BOB, None)), start=1):
            store.save_asset(conn, Asset("eth0", mac, START, START, vendor=vendor))
            store.save_addresses(conn, number, [Address("192.0.2.10", "arp", START, START + number, True)])
    admin.set_label(opened, 2, "<b>TV</b>", "cli")
    return opened


def log(database: Database, event_type: str, source_ip: str, details: str) -> None:
    database.log_event(Event(event_type, source_ip, details))


def shown(database: Database, **settings: Any) -> Dict[str, Any]:
    """details -> the device of every event of the API"""
    client = create_app(database, assets_config=AssetsConfig(**settings)).test_client()
    return {event["details"]: event.get("device") for event in client.get("/api/events").json}


def test_events_name_the_device_behind_them(database: Database) -> None:
    by_mac = f"New device: MAC {ALICE} on eth0, unknown vendor, IP 192.0.2.10"
    log(database, "PORT_SCAN", "192.0.2.10", "by address")
    log(database, "PORT_SCAN", "203.0.113.9", "stranger")
    log(database, "NEW_DEVICE", "192.0.2.10", by_mac)
    log(database, "NEW_DEVICE", "192.0.2.10", f"New device: MAC {ROUTER} on eth0, gone")
    devices = shown(database)
    assert devices["by address"] == {
        "id": 2, "mac": BOB, "label": "<b>TV</b>", "vendor": None, "randomized": False, "state": "unknown",
    }
    assert devices["stranger"] is None and devices[f"New device: MAC {ROUTER} on eth0, gone"] is None
    assert devices[by_mac]["mac"] == ALICE and devices[by_mac]["vendor"] == "Example Inc"
    admin.set_state(database, 2, "approved", "cli")  # looked up each time, never stored
    assert shown(database)["by address"]["state"] == "approved"


def test_nothing_changes_with_the_inventory_off(database: Database) -> None:
    log(database, "PORT_SCAN", "192.0.2.10", "by address")
    event = create_app(database, assets_config=AssetsConfig(enabled=False)).test_client().get("/api/events").json[0]
    assert set(event) == {"id", "timestamp", "source_ip", "event_type", "details", "threat_intel"}


def incidents(database: Database) -> Any:
    """Every incident row, correlated from the stored events."""
    correlator = Correlator(database, IncidentsConfig())
    for event in database.get_events():
        correlator.process(event)
    with database.transaction() as conn:
        return [tuple(row) for row in conn.execute("SELECT * FROM incidents")]


def test_incidents_name_the_device_without_depending_on_it(database: Database) -> None:
    log(database, "PORT_SCAN", "192.0.2.10", "by address")
    rows = incidents(database)
    client = create_app(database).test_client()
    before = client.get("/api/incidents").json["entries"][0]["score"]
    assert client.get("/api/incidents/1").json["device"]["mac"] == BOB
    assert client.get("/api/incidents/1/events").json["entries"][0]["device"]["label"] == "<b>TV</b>"
    admin.set_state(database, 2, "ignored", "cli")
    assert client.get("/api/incidents/1").json["device"]["state"] == "ignored"
    with database.transaction() as conn:
        assert [tuple(row) for row in conn.execute("SELECT * FROM incidents")] == rows
        conn.execute("DELETE FROM assets")
    assert "device" not in client.get("/api/incidents/1").json
    rebuild_incidents(database, Config(), database.get_events()[0].timestamp)
    assert client.get("/api/incidents").json["entries"][0]["score"] == before


def test_an_incident_of_a_mac_address(database: Database) -> None:
    log(database, "NEW_DEVICE", "0.0.0.0", f"New device: MAC {ALICE} on eth0, unknown vendor")
    incidents(database)
    client = create_app(database).test_client()
    assert client.get("/api/incidents/1").json["device"]["mac"] == ALICE
    off = create_app(database, assets_config=AssetsConfig(enabled=False)).test_client()
    assert "device" not in off.get("/api/incidents/1").json
    assert "device" not in off.get("/api/incidents/1/events").json["entries"][0]
