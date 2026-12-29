"""The correlator as the engine runs it (src/incidents/service.py)."""

from __future__ import annotations

import logging
from datetime import datetime

import pytest

from src.config import Config
from src.database import Database
from src.incidents.correlator import IncidentChange
from src.incidents.service import IncidentService
from src.incidents.store import IncidentStore
from tests.incident_helpers import at, log


class Clock:
    """A clock the test moves by hand."""

    def __init__(self) -> None:
        self.seconds = 0.0

    def __call__(self) -> datetime:
        return at(self.seconds)


def _service(database: Database, clock: Clock) -> IncidentService:
    return IncidentService(database, Config(), clock=clock)


def test_events_become_incidents_and_listeners_hear_about_them() -> None:
    database, clock = Database(":memory:"), Clock()
    service = _service(database, clock)
    heard: list = []
    service.listeners.append(heard.append)
    service.handle(log(database, "PORT_SCAN", "203.0.113.5", 0))
    assert [change.kind for change in heard] == ["opened"]


def test_a_quiet_network_still_closes_idle_incidents() -> None:
    database, clock = Database(":memory:"), Clock()
    service = _service(database, clock)
    service.handle(log(database, "PORT_SCAN", "203.0.113.5", 0))
    heard: list = []
    service.listeners.append(heard.append)
    clock.seconds = 1801
    service.tick()
    assert [change.kind for change in heard] == ["closed"]


def test_ticks_are_throttled(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    service = _service(Database(":memory:"), clock)
    calls: list = []
    monkeypatch.setattr(service.lease, "acquire", lambda now: bool(calls.append(now)) or True)
    for seconds in (1, 10, 29, 30, 31):
        clock.seconds = seconds
        service.tick()
    assert calls == [at(30)]


def test_retention_runs_on_the_clock() -> None:
    database, clock = Database(":memory:"), Clock()
    service = _service(database, clock)
    service.handle(log(database, "PORT_SCAN", "203.0.113.5", 0))
    clock.seconds = 5000
    service.tick()
    clock.seconds = 400 * 86400
    service.tick()
    assert IncidentStore(database).list()[1] == 0


def test_a_second_service_waits_for_the_lease(caplog: pytest.LogCaptureFixture) -> None:
    database, clock = Database(":memory:"), Clock()
    first = _service(database, clock)
    with caplog.at_level(logging.WARNING, logger="netsentry.incidents"):
        second = _service(database, clock)
        clock.seconds = 31
        first.tick()
        second.tick()
    assert (first.active, second.active) == (True, False)
    assert len(caplog.records) == 1  # said once, not on every tick
    assert second.handle(log(database, "PORT_SCAN", "203.0.113.5", 0)) == []
    assert IncidentStore(database).list()[1] == 0
    first.close()
    clock.seconds = 62
    second.tick()
    assert second.active


def test_a_failing_listener_does_not_stop_the_others() -> None:
    database = Database(":memory:")
    service = _service(database, Clock())
    heard: list = []

    def broken(_change: IncidentChange) -> None:
        raise RuntimeError("boom")

    service.listeners += [broken, heard.append]
    service.handle(log(database, "PORT_SCAN", "203.0.113.5", 0))
    assert len(heard) == 1
