"""What the correlator holds in memory has hard limits, whatever arrives."""

from __future__ import annotations

import pytest

from src.config import IncidentNotificationsConfig
from src.database import Database
from src.incidents import notify
from src.incidents.correlator import OPENED, IncidentChange
from tests.incident_helpers import at, correlator, feed, incident


def test_an_actor_returning_forever_is_queued_once() -> None:
    target = correlator(Database(":memory:"), window_seconds=10, idle_close_seconds=3600)
    for index in range(200):
        # past the window but not idle: each closes one incident and opens the next
        feed(target, "PORT_SCAN", "192.0.2.1", index * 20)
    assert target.open_count == 1
    assert len(target._idle_queue) == 1
    changes = target.close_idle(at(200 * 20 + 3600))
    assert len(changes) == 1 and target.open_count == 0
    assert target._idle_queue == [] and target._queued == set()
    target.database.close()


def test_an_actor_is_closed_on_time_after_many_incidents() -> None:
    target = correlator(Database(":memory:"), window_seconds=10, idle_close_seconds=60)
    for seconds in (0, 20, 40):
        feed(target, "PORT_SCAN", "192.0.2.1", seconds)
    assert target.close_idle(at(99)) == []
    assert [change.incident.closed_at for change in target.close_idle(at(100))] == [at(100)]
    target.database.close()


def test_remembered_victims_are_capped_oldest_first() -> None:
    target = correlator(Database(":memory:"), max_open_incidents=10)
    for index in range(50):
        feed(target, "BRUTE_FORCE", "203.0.113.9", index, f"5 connection attempts to 192.0.2.{index}:22")
    assert list(target._victims) == [f"192.0.2.{index}" for index in range(40, 50)]
    target.database.close()


def test_remembered_victims_are_capped_after_a_restart() -> None:
    database = Database(":memory:")
    first = correlator(database)
    for index in range(50):
        feed(first, "BRUTE_FORCE", "203.0.113.9", index, f"5 connection attempts to 192.0.2.{index}:22")
    again = correlator(database, max_open_incidents=10)
    assert list(again._victims) == [f"192.0.2.{index}" for index in range(40, 50)]
    database.close()


def test_remembered_announcements_are_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notify, "MAX_REMEMBERED", 5)
    sent: list = []
    announce = notify.IncidentNotifier(IncidentNotificationsConfig(enabled=True, min_severity="low"), sent.append,
                                       lambda: at(0))
    for number in range(1, 21):
        announce(IncidentChange(OPENED, incident(id=number)))
    assert len(sent) == 20
    assert list(announce._announced) == [16, 17, 18, 19, 20]
