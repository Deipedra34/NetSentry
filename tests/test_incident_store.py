"""Incident rows (src/incidents/store.py)."""

from __future__ import annotations

import pytest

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


def _filled() -> Database:
    database = Database(":memory:")
    with database.transaction() as conn:
        store.insert_incident(conn, incident(actor_key="ip:10.0.0.1", first_seen=at(0), last_seen=at(10),
                                             score=Score(base=10), event_count=3))
        store.insert_incident(conn, incident(actor_key="ip:10.0.0.2", first_seen=at(100), last_seen=at(500),
                                             stages=["reconnaissance", "impact"], score=Score(base=75),
                                             event_count=9))
        store.insert_incident(conn, incident(actor_key="ip:10.0.0.3", first_seen=at(200), last_seen=at(300),
                                             status="closed", closed_at=at(400), analyst_status="resolved",
                                             score=Score(base=55), event_count=1))
    return database


def _actors(items: list) -> list:
    return [item.actor_key[3:] for item in items]


def test_list_sorts_and_counts() -> None:
    items, total = store.IncidentStore(_filled()).list()
    assert total == 3
    assert _actors(items) == ["10.0.0.2", "10.0.0.3", "10.0.0.1"]
    by_score, _ = store.IncidentStore(_filled()).list(sort="score")
    assert _actors(by_score) == ["10.0.0.2", "10.0.0.3", "10.0.0.1"]
    by_events, _ = store.IncidentStore(_filled()).list(sort="events")
    assert _actors(by_events) == ["10.0.0.2", "10.0.0.1", "10.0.0.3"]
    by_first, _ = store.IncidentStore(_filled()).list(sort="first_seen")
    assert _actors(by_first) == ["10.0.0.3", "10.0.0.2", "10.0.0.1"]
    unknown, _ = store.IncidentStore(_filled()).list(sort="score; DROP TABLE incidents")
    assert _actors(unknown) == ["10.0.0.2", "10.0.0.3", "10.0.0.1"]


def test_list_filters() -> None:
    incidents = store.IncidentStore(_filled())
    F = store.IncidentFilter
    assert _actors(incidents.list(F(status="closed"))[0]) == ["10.0.0.3"]
    assert _actors(incidents.list(F(analyst_status="new"))[0]) == ["10.0.0.2", "10.0.0.1"]
    assert _actors(incidents.list(F(severity="critical"))[0]) == ["10.0.0.2"]
    assert _actors(incidents.list(F(stage="impact"))[0]) == ["10.0.0.2"]
    assert _actors(incidents.list(F(actor="ip:10.0.0.1"))[0]) == ["10.0.0.1"]
    assert _actors(incidents.list(F(since=at(250)))[0]) == ["10.0.0.2", "10.0.0.3"]
    assert _actors(incidents.list(F(until=at(150)))[0]) == ["10.0.0.2", "10.0.0.1"]
    # values that aren't known statuses, severities or stages filter nothing
    assert incidents.list(F(status="x", severity="'", stage="%"))[1] == 3


def test_list_pages() -> None:
    incidents = store.IncidentStore(_filled())
    page, total = incidents.list(limit=1, offset=1)
    assert total == 3 and _actors(page) == ["10.0.0.3"]
    assert len(incidents.list(limit=0)[0]) == 1
    assert len(incidents.list(limit=10**6, offset=-4)[0]) == 3


def test_events_timeline_and_pivots() -> None:
    database = Database(":memory:")
    first = log(database, "PORT_SCAN", "10.0.0.1", 0)
    second = log(database, "BRUTE_FORCE", "10.0.0.1", 30)
    third = log(database, "PORT_SCAN", "10.0.0.1", 60)
    with database.transaction() as conn:
        item = store.insert_incident(conn, incident(first_event_id=first.id))
        store.attach_event(conn, item.id, first.id, "reconnaissance")
        store.attach_event(conn, item.id, second.id, "credential_access")
        store.attach_event(conn, item.id, third.id, "reconnaissance")
        other = store.insert_incident(conn, incident(actor_key="ip:10.0.0.9", pivot_from=item.id))
    incidents = store.IncidentStore(database)
    events, total = incidents.events(item.id, limit=2)
    assert total == 3
    assert [(e["id"], e["stage"]) for e in events] == [(first.id, "reconnaissance"), (second.id, "credential_access")]
    assert [e["id"] for e in incidents.events(item.id, limit=2, offset=2)[0]] == [third.id]
    timeline = incidents.timeline(item.id)
    assert [(row["stage"], row["events"]) for row in timeline] == [("reconnaissance", 2), ("credential_access", 1)]
    assert incidents.pivots(item.id) == [other.id]


def test_close_and_prune() -> None:
    database = Database(":memory:")
    event = log(database, "PORT_SCAN", "10.0.0.1", 0)
    with database.transaction() as conn:
        old = store.insert_incident(conn, incident(first_event_id=event.id))
        store.attach_event(conn, old.id, event.id, "reconnaissance")
        kept = store.insert_incident(conn, incident(actor_key="ip:10.0.0.2", pivot_from=old.id))
        still_open = store.insert_incident(conn, incident(actor_key="ip:10.0.0.3"))
        assert store.close_incident(conn, old.id, at(100)) is True
        assert store.close_incident(conn, old.id, at(200)) is False
        assert store.close_incident(conn, kept.id, at(5000)) is True
        store.add_audit(conn, store.IncidentAuditEntry(at(1), "admin", "set_status", str(old.id), "", "ok"))
        assert [i.id for i in store.open_incidents(conn)] == [still_open.id]
        assert store.prune_closed(conn, at(1000)) == 1
        assert store.get_incident(conn, old.id) is None
        assert store.get_incident(conn, kept.id).pivot_from is None
        assert store.linked_count(conn, old.id) == 0
        assert store.audit_for(conn, old.id) == []
    # the event itself is never deleted
    assert [e.id for e in database.get_events()] == [event.id]


def test_latest_for_actor() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        store.insert_incident(conn, incident())
        second = store.insert_incident(conn, incident(first_event_id=2))
        assert store.latest_for_actor(conn, "ip:192.0.2.1").id == second.id
        assert store.latest_for_actor(conn, "ip:192.0.2.99") is None


def test_analyst_status_note_and_audit() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        item = store.insert_incident(conn, incident())
        assert store.set_analyst_status(conn, item.id, "acknowledged") is True
        assert store.set_analyst_status(conn, 999, "resolved") is False
        assert store.set_note(conn, item.id, "checked") is True
        store.add_audit(conn, store.IncidentAuditEntry(at(1), "alice", "set_status", str(item.id), "a", "ok"))
        store.add_audit(conn, store.IncidentAuditEntry(at(2), "alice", "set_note", str(item.id), "", "ok"))
        loaded = store.get_incident(conn, item.id)
    assert (loaded.analyst_status, loaded.note) == ("acknowledged", "checked")
    entries = store.IncidentStore(database).audit(item.id)
    assert [e.action for e in entries] == ["set_note", "set_status"]
    assert entries[1].to_dict()["details"] == "a"
    with pytest.raises(ValueError), database.transaction() as conn:
        store.set_analyst_status(conn, item.id, "deleted")


def test_summary_and_delete_all() -> None:
    database = _filled()
    assert store.IncidentStore(database).summary() == {"open": 2, "low": 1, "medium": 0, "high": 0, "critical": 1}
    with database.transaction() as conn:
        store.delete_all(conn)
    assert store.IncidentStore(database).list()[1] == 0


def test_update_keeps_what_the_analyst_wrote_meanwhile() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        item = store.insert_incident(conn, incident())
        store.set_analyst_status(conn, item.id, "resolved")
        store.set_note(conn, item.id, "mine")
        item.event_count = 2  # the correlator's copy still says "new"
        store.update_incident(conn, item)
        loaded = store.get_incident(conn, item.id)
    assert (loaded.analyst_status, loaded.note, loaded.event_count) == ("resolved", "mine", 2)


def test_latest_for_actor_goes_by_time_not_id() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        newest = store.insert_incident(conn, incident(last_seen=at(500)))
        store.insert_incident(conn, incident(last_seen=at(5), first_event_id=2))
        assert store.latest_for_actor(conn, "ip:192.0.2.1").id == newest.id


def test_changes_can_be_read_after_a_revision() -> None:
    database = _filled()
    with database.transaction() as conn:
        everything = store.changed_after(conn, 0, 10)
        assert [i.id for _, i in everything.rows] == [1, 2, 3]
        last = everything.max_revision
        assert store.changed_after(conn, last, 10).rows == []
        store.set_analyst_status(conn, 2, "acknowledged")
        store.set_note(conn, 1, "n")
        store.close_incident(conn, 2, at(1000))
        changed = store.changed_after(conn, last, 10)
        # each incident once, in the order of its latest change
        assert [i.id for _, i in changed.rows] == [1, 2]
        assert (changed.max_revision, changed.max_id) == (last + 3, 3)
        assert len(store.changed_after(conn, 0, 1).rows) == 1
