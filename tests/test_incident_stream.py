"""Incident changes on the live stream (src/live_stream/)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, List

import pytest

from src.config import IncidentsConfig
from src.database import Database
from src.incidents import store
from src.incidents.correlator import Correlator
from src.live_stream import poller as poller_module
from src.live_stream.poller import SharedPoller
from src.live_stream.subscribers import Outgoing, Subscriber, SubscriberRegistry
from src.live_stream.tail import TailReader
from src.web import create_app
from tests.auth_helpers import FakeClock
from tests.incident_helpers import at, correlator, feed
from tests.live_stream_helpers import manual_stream, open_stream, read_events

ATTACKER = "203.0.113.5"


class _Stream:
    """A poller without its thread and one subscriber."""

    def __init__(self, database: Database) -> None:
        registry = SubscriberRegistry()
        self.poller = SharedPoller(
            TailReader(database), registry, interval_seconds=1.0, batch_size=100,
            make_resync=lambda max_id: Outgoing("hello", {}), clock=FakeClock(), threaded=False, incidents=True,
        )
        self.poller.prime()
        self.subscriber = Subscriber(500, 1000, waiter=lambda condition, timeout: None)
        registry.add(self.subscriber)

    def poll(self) -> List[Any]:
        """One tick: the incident payloads it sent."""
        self.poller.tick()
        return [item.payload for item in self.subscriber.take(0) if item.event == "incident"]


def _changes(payloads: List[Any]) -> List[Any]:
    return [(payload["change"], payload["incident"]["id"]) for payload in payloads]


@pytest.fixture(params=["memory", "file"])
def target(request: pytest.FixtureRequest, tmp_path: Path) -> Correlator:
    return correlator(Database(":memory:" if request.param == "memory" else tmp_path / "n.db"))


def test_opened_updated_and_closed(target: Correlator) -> None:
    feed(target, "PORT_SCAN", "203.0.113.9", 0)
    stream = _Stream(target.database)
    assert stream.poll() == []  # what was there before isn't news
    feed(target, "PORT_SCAN", ATTACKER, 1)
    (payload,) = stream.poll()
    assert _changes([payload]) == [("opened", 2)]
    assert payload["summary"]["open"] == 2
    assert "note" not in payload["incident"]
    feed(target, "PORT_SCAN", ATTACKER, 2)
    feed(target, "PORT_SCAN", ATTACKER, 3)
    assert _changes(stream.poll()) == [("updated", 2)]  # once per poll
    target.close_idle(at(99999))
    assert _changes(stream.poll()) == [("closed", 1), ("closed", 2)]
    assert stream.poll() == []


def test_a_burst_is_spread_over_polls(target: Correlator, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(poller_module, "INCIDENT_BATCH", 4)
    stream = _Stream(target.database)
    for i in range(10):
        feed(target, "PORT_SCAN", f"203.0.113.{i}", i)
    assert [len(stream.poll()) for _ in range(4)] == [4, 4, 2, 0]


def test_a_rebuild_does_not_stop_the_stream(target: Correlator) -> None:
    for i in range(5):
        feed(target, "PORT_SCAN", ATTACKER, i)
    stream = _Stream(target.database)
    with target.database.transaction() as conn:
        store.delete_all(conn)
        target.load_in(conn)
    assert stream.poll() == []
    feed(target, "PORT_SCAN", ATTACKER, 10)
    assert _changes(stream.poll()) == [("opened", 2)]


def test_a_busy_database_is_retried(target: Correlator, monkeypatch: pytest.MonkeyPatch) -> None:
    stream = _Stream(target.database)
    feed(target, "PORT_SCAN", ATTACKER, 0)

    def locked(*_args: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as patch:
        patch.setattr(stream.poller.tail, "incident_changes", locked)
        assert stream.poll() == []
    assert _changes(stream.poll()) == [("opened", 1)]


@pytest.mark.parametrize("enabled, names", [(True, ["event", "incident"]), (False, ["event"])])
def test_over_http(enabled: bool, names: List[str]) -> None:
    database, clock = Database(":memory:"), FakeClock()
    target = correlator(database)
    app = create_app(database, clock=clock, incidents_config=IncidentsConfig(enabled=enabled))
    hub = manual_stream(app, clock)
    response, chunks = open_stream(app.test_client())
    read_events(chunks, 1)
    feed(target, "PORT_SCAN", ATTACKER, 0, "x\n\nevent: incident\ndata: {}")
    hub.poller.tick()
    events = read_events(chunks, len(names))
    assert [event.event for event in events] == names
    if enabled:
        data = json.loads(events[1].data)
        assert data["incident"]["title"] == f"Reconnaissance by host {ATTACKER}"
    response.close()
