"""Bounds under a flood of actors (max_open_incidents)."""

from __future__ import annotations

import logging

import pytest

from src.database import Database
from src.incidents.stages import STAGES
from src.incidents.store import IncidentFilter, IncidentStore
from tests.incident_helpers import correlator, feed


def _spoofed(number: int) -> str:
    return f"198.18.{number // 256}.{number % 256}"


def test_a_spoofed_flood_costs_a_bounded_number_of_incidents() -> None:
    target = correlator(Database(":memory:"), max_open_incidents=20)
    for i in range(500):
        feed(target, "PORT_SCAN" if i % 2 else "BRUTE_FORCE", _spoofed(i), i * 0.1)
        assert target.open_count <= 20 + len(STAGES)
    items, total = IncidentStore(target.database).list()
    assert total == 22
    overflow = [i for i in items if i.overflow]
    assert {i.actor_key for i in overflow} == {"overflow:reconnaissance", "overflow:credential_access"}
    # nothing is lost: every event is counted somewhere
    assert sum(i.event_count for i in items) == 500
    # the memory kept beside the open incidents stays bounded too
    assert len(target._idle_queue) <= 2 * target.open_count


def test_known_actors_keep_their_own_incident_when_full() -> None:
    target = correlator(Database(":memory:"), max_open_incidents=10)
    for i in range(30):
        feed(target, "PORT_SCAN", _spoofed(i), i)
    feed(target, "BRUTE_FORCE", _spoofed(0), 40)
    item = IncidentStore(target.database).list(IncidentFilter(actor=f"ip:{_spoofed(0)}"))[0][0]
    assert item.stages == ["reconnaissance", "credential_access"]


def test_one_overflow_incident_per_window() -> None:
    target = correlator(Database(":memory:"), max_open_incidents=10, window_seconds=100, idle_close_seconds=10_000)
    for i in range(10):
        feed(target, "PORT_SCAN", _spoofed(i), 0)
    for seconds in (10, 60, 110, 111, 150):
        feed(target, "PORT_SCAN", _spoofed(1000 + seconds), seconds)
    items = [i for i in IncidentStore(target.database).list()[0] if i.overflow]
    assert sorted(i.event_count for i in items) == [2, 3]


def test_new_actors_are_tracked_again_once_there_is_room() -> None:
    target = correlator(Database(":memory:"), max_open_incidents=10, idle_close_seconds=60)
    for i in range(11):
        feed(target, "PORT_SCAN", _spoofed(i), 0)
    feed(target, "PORT_SCAN", "203.0.113.5", 5000)
    assert IncidentStore(target.database).list()[0][0].actor_key == "ip:203.0.113.5"


def test_the_overflow_warning_is_rate_limited(caplog: pytest.LogCaptureFixture) -> None:
    target = correlator(Database(":memory:"), max_open_incidents=10)
    with caplog.at_level(logging.WARNING, logger="netsentry.incidents"):
        for i in range(100):
            feed(target, "PORT_SCAN", _spoofed(i), i * 0.5)
        assert len(caplog.records) == 1
        feed(target, "PORT_SCAN", _spoofed(200), 200)
        assert len(caplog.records) == 2
