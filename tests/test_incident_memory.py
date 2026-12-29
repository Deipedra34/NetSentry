"""What the correlator holds in memory has hard limits, whatever arrives."""

from __future__ import annotations

from src.database import Database
from tests.incident_helpers import at, correlator, feed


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
