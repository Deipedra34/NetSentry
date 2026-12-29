"""The incident detail and events endpoints (src/incidents/web.py)."""

from __future__ import annotations

import pytest
from flask.testing import FlaskClient

from src.config import IncidentsConfig
from src.database import BlockedIP, Database, ThreatIntelResult
from src.incidents.correlator import Correlator
from src.web import create_app
from tests.incident_helpers import at, feed

HOST = "203.0.113.5"


@pytest.fixture()
def database() -> Database:
    """#1: 30 scans and a brute force run on 10.0.0.5; #2: 10.0.0.5 beacons."""
    database = Database(":memory:")
    target = Correlator(database, IncidentsConfig())
    for i in range(30):
        feed(target, "PORT_SCAN", HOST, i, "<script>alert(1)</script>")
    feed(target, "BRUTE_FORCE", HOST, 60, "SSH brute force: 30 attempts to 10.0.0.5:22 in 60s")
    feed(target, "BEACONING", "10.0.0.5", 120)
    return database


@pytest.fixture()
def client(database: Database) -> FlaskClient:
    return create_app(database).test_client()


def test_the_detail(client: FlaskClient) -> None:
    payload = client.get("/api/incidents/1").json
    assert payload["score_breakdown"]["progression"] == 10
    assert [(row["stage"], row["events"]) for row in payload["timeline"]] == [
        ("reconnaissance", 30), ("credential_access", 1),
    ]
    assert payload["led_to"] == [2]
    assert payload["audit"] == []
    assert payload["host"] == {"address": HOST, "threat_intel": None, "block": None}
    assert client.get("/api/incidents/2").json["pivot_from"] == 1


def test_the_detail_shows_cached_intel_and_the_block(client: FlaskClient, database: Database) -> None:
    database.save_threat_intel(ThreatIntelResult(source_ip=HOST, checked_at=at(0), abuseipdb_score=90))
    database.add_blocked_ip(BlockedIP(source_ip=HOST, event_type="PORT_SCAN", rule_identifier="r", expires_at=None))
    host = client.get("/api/incidents/1").json["host"]
    assert "90" in host["threat_intel"]
    assert host["block"]["source_ip"] == HOST


def test_an_actor_that_is_no_single_host_has_no_host(database: Database, client: FlaskClient) -> None:
    feed(Correlator(database, IncidentsConfig()), "SYN_FLOOD", HOST, 0, "x (target 10.0.0.9)")
    assert client.get("/api/incidents/3").json["host"] is None


def test_the_events_are_paginated(client: FlaskClient) -> None:
    payload = client.get("/api/incidents/1/events?per_page=10&page=4").json
    assert (payload["total"], payload["pages"]) == (31, 4)
    assert [event["event_type"] for event in payload["entries"]] == ["BRUTE_FORCE"]
    assert payload["entries"][0]["stage"] == "credential_access"


def test_hostile_details_are_json_data_only(client: FlaskClient) -> None:
    response = client.get("/api/incidents/1/events?per_page=1")
    assert response.content_type == "application/json"
    assert response.json["entries"][0]["details"] == "<script>alert(1)</script>"
    assert "script" not in client.get("/api/incidents/1").text


@pytest.mark.parametrize("path", ["99", "99/events", "9" * 30, "9" * 30 + "/events", "abc", "-1"])
def test_unknown_incidents_are_404(client: FlaskClient, path: str) -> None:
    assert client.get(f"/api/incidents/{path}").status_code == 404
