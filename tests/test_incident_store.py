"""Incident rows (src/incidents/store.py)."""

from __future__ import annotations

from src.database import Database
from src.incidents import store
from src.incidents.scoring import Score
from tests.incident_helpers import at, incident, log


def test_insert_and_get_round_trip() -> None:
    database = Database(":memory:")
    original = incident(score=Score(base=30, stages=8), stages=["reconnaissance", "impact"], progressed=True,
                        pivot_from=None, note="n", max_event_severity="medium", last_seen=at(60))
    with database.transaction() as conn:
        store.insert_incident(conn, original)
        loaded = store.get_incident(conn, original.id)
    assert loaded == original
    assert loaded.severity == "medium"
    assert store.IncidentStore(database).get(original.id) == original
    assert store.IncidentStore(database).get(999) is None


def test_update_writes_the_new_state() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        item = store.insert_incident(conn, incident())
        item.event_count = 5
        item.stages.append("credential_access")
        item.score = Score(base=55)
        store.update_incident(conn, item)
        loaded = store.get_incident(conn, item.id)
    assert loaded.event_count == 5
    assert loaded.stages == ["reconnaissance", "credential_access"]
    assert loaded.severity == "high"


def test_attach_event_links_each_event_once() -> None:
    database = Database(":memory:")
    event = log(database, "PORT_SCAN", "192.0.2.1")
    with database.transaction() as conn:
        item = store.insert_incident(conn, incident(first_event_id=event.id))
        assert store.attach_event(conn, item.id, event.id, "reconnaissance") is True
        assert store.attach_event(conn, item.id, event.id, "reconnaissance") is False
        assert store.linked_count(conn, item.id) == 1
