"""Idle close, reopening and retention of incidents."""

from __future__ import annotations

from src.database import Database
from src.incidents.store import IncidentStore
from tests.incident_helpers import at, correlator, feed

A, B = "203.0.113.5", "203.0.113.6"


def test_an_idle_incident_is_closed_at_its_idle_time() -> None:
    target = correlator(Database(":memory:"), idle_close_seconds=1800)
    feed(target, "PORT_SCAN", A, 0)
    assert target.close_idle(at(1799)) == []
    changes = target.close_idle(at(9999))
    assert [(c.kind, c.incident.closed_at) for c in changes] == [("closed", at(1800))]
    assert target.open_count == 0
    assert target.close_idle(at(99999)) == []


def test_activity_postpones_the_close() -> None:
    target = correlator(Database(":memory:"), idle_close_seconds=1800)
    feed(target, "PORT_SCAN", A, 0)
    feed(target, "PORT_SCAN", A, 800)
    assert target.close_idle(at(1900)) == []
    assert len(target.close_idle(at(2600))) == 1


def test_another_actors_event_closes_idle_incidents() -> None:
    # event times alone are enough, so a rebuild closes the same ones
    target = correlator(Database(":memory:"), idle_close_seconds=1800)
    feed(target, "PORT_SCAN", A, 0)
    assert [c.kind for c in feed(target, "PORT_SCAN", B, 5000)] == ["closed", "opened"]


def test_a_closed_incident_reopens_within_the_window() -> None:
    target = correlator(Database(":memory:"), idle_close_seconds=60, window_seconds=900)
    feed(target, "PORT_SCAN", A, 0)
    target.close_idle(at(100))
    assert [c.kind for c in feed(target, "BRUTE_FORCE", A, 500)] == ["updated"]
    items, total = IncidentStore(target.database).list()
    assert total == 1
    assert (items[0].status, items[0].closed_at, items[0].event_count) == ("open", None, 2)
    # and closes again when idle again
    assert len(target.close_idle(at(600))) == 1


def test_a_closed_incident_stays_closed_after_the_window() -> None:
    target = correlator(Database(":memory:"), idle_close_seconds=60, window_seconds=900)
    feed(target, "PORT_SCAN", A, 0)
    target.close_idle(at(100))
    assert [c.kind for c in feed(target, "PORT_SCAN", A, 901)] == ["opened"]


def test_the_idle_check_survives_a_restart() -> None:
    database = Database(":memory:")
    feed(correlator(database), "PORT_SCAN", A, 0)
    assert len(correlator(database).close_idle(at(5000))) == 1


def test_retention_deletes_only_old_closed_incidents() -> None:
    day = 86400
    target = correlator(Database(":memory:"), keep_days=30)
    feed(target, "PORT_SCAN", A, 0)
    target.close_idle(at(5000))
    feed(target, "PORT_SCAN", B, 5000)
    assert target.prune(at(30 * day)) == 0
    assert target.prune(at(31 * day)) == 1
    items, total = IncidentStore(target.database).list()
    assert total == 1 and items[0].status == "open"
    assert target.database.count_events() == 2


def test_keep_days_zero_keeps_everything() -> None:
    target = correlator(Database(":memory:"), keep_days=0)
    feed(target, "PORT_SCAN", A, 0)
    target.close_idle(at(5000))
    assert target.prune(at(10**8)) == 0
