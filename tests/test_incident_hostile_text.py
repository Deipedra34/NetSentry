"""Text an attacker controls, followed through every place incidents
appear: event details and source fields never reach incident text, and
where the events themselves are shown they are data, not markup."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.config import Config, IncidentsConfig
from src.database import Database
from src.incidents.rebuild import rebuild_incidents
from src.siem.normalize import normalize_incident
from src.web import create_app
from tests.incident_helpers import at, correlator, feed

HOSTILE = [
    "<img src=x onerror=alert(1)>",
    "<script>alert(1)</script>",
    "'; DROP TABLE incidents; --",
    "x\r\nEVIL: injected\x1b[31m\x00",
    "(target <b>1.2.3.4</b>) client MACs from zz:zz",
    "=cmd|' /C calc'!A0",
    "\u202egnp.exe \ud7ff" + "A" * 5000,
]


@pytest.mark.parametrize("text", HOSTILE)
@pytest.mark.parametrize("event_type", ["PORT_SCAN", "SYN_FLOOD", "DHCP_STARVATION", "plugin_x_y", "<b>type</b>"])
def test_hostile_text_never_becomes_incident_text(tmp_path: Path, text: str, event_type: str) -> None:
    database = Database(tmp_path / "e.db")
    changes = feed(correlator(database), event_type, text[:60], details=text)
    incident = changes[-1].incident
    assert incident.actor_key == "unknown"
    shown = json.dumps(incident.to_dict()) + json.dumps(normalize_incident(incident, "opened"), default=str)
    for piece in ("<", "DROP", "EVIL", "calc", "gnp", "AAAA", "\\u001b", "\\u0000"):
        assert piece not in shown
    database.close()


def test_events_with_hostile_text_are_served_as_json_and_pages_hold_none_of_it(tmp_path: Path) -> None:
    database = Database(tmp_path / "e.db")
    target = correlator(database)
    for index, text in enumerate(HOSTILE):
        feed(target, "PORT_SCAN", "192.0.2.1", index, text)
    client = create_app(database, incidents_config=IncidentsConfig()).test_client()
    answer = client.get("/api/incidents/1/events")
    assert answer.mimetype == "application/json"
    assert [entry["details"] for entry in answer.get_json()["entries"]] == HOSTILE
    for page in ("/incidents", "/incidents/1"):
        body = client.get(page).get_data(as_text=True)
        assert "onerror" not in body and "DROP TABLE" not in body
    database.close()


def test_a_rebuild_survives_hostile_text(tmp_path: Path) -> None:
    database = Database(tmp_path / "e.db")
    target = correlator(database)
    for index, text in enumerate(HOSTILE):
        feed(target, "BRUTE_FORCE", text[:40], index, text)
    result = rebuild_incidents(database, Config(), at(60))
    assert (result.events, result.incidents) == (len(HOSTILE), 1)
    database.close()
