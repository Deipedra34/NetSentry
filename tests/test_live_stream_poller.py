"""Tests for the live stream's shared poller (src/live_stream/poller.py).
The poller runs without its thread (threaded=False) and tests call tick()
themselves; the thread tests stop it without ever sleeping."""

from __future__ import annotations

import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from src.database import Database, Event, EventBatch, ThreatIntelResult
from src.live_stream.poller import SharedPoller
from src.live_stream.subscribers import Outgoing, Subscriber, SubscriberRegistry
from src.live_stream.tail import TailReader
from tests.auth_helpers import FakeClock


class CountingTail:
    """A TailReader stand-in that counts reads and can fail on demand."""

    def __init__(self, reader: TailReader) -> None:
        self.reader = reader
        self.tail_reads = 0
        self.count_reads = 0
        self.fail_next = 0

    def events_after(self, after_id: int, limit: int, up_to_id: Optional[int] = None) -> EventBatch:
        self.tail_reads += 1
        if self.fail_next:
            self.fail_next -= 1
            raise sqlite3.OperationalError("database is locked")
        return self.reader.events_after(after_id, limit, up_to_id)

    def type_counts_between(self, after_id: int, up_to_id: int) -> Dict[str, int]:
        self.count_reads += 1
        return self.reader.type_counts_between(after_id, up_to_id)


def _resync(max_id: int) -> Outgoing:
    return Outgoing("hello", {"type": "hello", "resync": True, "last_id": max_id})


def _log(db: Database, count: int, event_type: str = "PORT_SCAN") -> List[int]:
    return [db.log_event(Event(event_type, "10.0.0.1", f"e{i}")).id or 0 for i in range(count)]


def _make(db: Database, batch_size: int = 100, clock: Optional[FakeClock] = None) -> tuple:
    tail = CountingTail(TailReader(db))
    registry = SubscriberRegistry()
    poller = SharedPoller(
        tail,  # type: ignore[arg-type]
        registry,
        interval_seconds=1.0,
        batch_size=batch_size,
        make_resync=_resync,
        clock=clock or FakeClock(),
        threaded=False,
    )
    return poller, registry, tail


def _subscribe(registry: SubscriberRegistry, poller: SharedPoller, rate: int = 1000) -> Subscriber:
    subscriber = Subscriber(queue_size=1000, max_events_per_second=rate)
    subscriber.cursor = poller.prime()
    registry.add(subscriber)
    return subscriber


def _ids(subscriber: Subscriber) -> List[Any]:
    return [(item.event, item.event_id) for item in subscriber.take(0)]


def test_prime_starts_at_the_current_maximum(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 3)
    poller, registry, _ = _make(in_memory_db)
    assert poller.prime() == ids[-1]
    subscriber = _subscribe(registry, poller)
    poller.tick()
    # events from before the poller started are the replay's job
    assert _ids(subscriber) == []


def test_new_events_are_delivered_once_and_in_order(in_memory_db: Database) -> None:
    poller, registry, _ = _make(in_memory_db)
    subscriber = _subscribe(registry, poller)
    ids = _log(in_memory_db, 4)
    poller.tick()
    assert _ids(subscriber) == [("event", i) for i in ids]
    poller.tick()
    assert _ids(subscriber) == []
    more = _log(in_memory_db, 2)
    poller.tick()
    assert _ids(subscriber) == [("event", i) for i in more]
    assert poller.cursor == more[-1]


def test_every_subscriber_gets_the_same_events(in_memory_db: Database) -> None:
    poller, registry, _ = _make(in_memory_db)
    subscribers = [_subscribe(registry, poller) for _ in range(3)]
    ids = _log(in_memory_db, 3)
    poller.tick()
    for subscriber in subscribers:
        assert _ids(subscriber) == [("event", i) for i in ids]


def test_payload_matches_the_events_api_shape(in_memory_db: Database) -> None:
    poller, registry, _ = _make(in_memory_db)
    subscriber = _subscribe(registry, poller)
    in_memory_db.log_event(Event("SYN_FLOOD", "198.51.100.7", "flood"))
    in_memory_db.save_threat_intel(ThreatIntelResult(source_ip="198.51.100.7", abuseipdb_score=55))
    poller.tick()
    (item,) = subscriber.take(0)
    assert item.payload["event_type"] == "SYN_FLOOD"
    assert item.payload["threat_intel"]["abuseipdb_score"] == 55
    assert set(item.payload) == {"id", "timestamp", "source_ip", "event_type", "details", "threat_intel"}


@pytest.mark.parametrize("clients", [0, 1, 10, 50])
def test_one_query_per_tick_regardless_of_client_count(in_memory_db: Database, clients: int) -> None:
    poller, registry, tail = _make(in_memory_db)
    poller.prime()
    for _ in range(clients):
        _subscribe(registry, poller)
    reads_before = tail.tail_reads
    for _ in range(5):
        _log(in_memory_db, 3)
        poller.tick()
    assert tail.tail_reads - reads_before == 5
    assert tail.count_reads == 0


def test_a_backlog_is_summarized_and_the_cursor_jumps(in_memory_db: Database) -> None:
    clock = FakeClock(1000.0)
    poller, registry, tail = _make(in_memory_db, batch_size=5, clock=clock)
    subscriber = _subscribe(registry, poller)
    ids = _log(in_memory_db, 30, "PORT_SCAN") + _log(in_memory_db, 20, "SYN_FLOOD")
    poller.tick()
    assert poller.cursor == ids[-1]
    assert tail.count_reads == 1
    clock.advance(1.0)
    poller.tick()
    items = subscriber.take(0)
    assert [item.event_id for item in items if item.event == "event"] == ids[:5]
    (summary,) = [item for item in items if item.event == "summary"]
    assert summary.payload == {
        "type": "summary",
        "suppressed": 45,
        "by_type": {"PORT_SCAN": 25, "SYN_FLOOD": 20},
        "reason": "backlog",
    }
    assert summary.event_id == ids[-1]
    # nothing is lost: delivered + summarized = everything written
    assert 5 + summary.payload["suppressed"] == len(ids)


def test_rate_limit_applies_per_subscriber(in_memory_db: Database) -> None:
    clock = FakeClock(0.0)
    poller, registry, _ = _make(in_memory_db, clock=clock)
    slow = _subscribe(registry, poller, rate=2)
    fast = _subscribe(registry, poller, rate=1000)
    ids = _log(in_memory_db, 10)
    poller.tick()
    clock.advance(1.0)
    poller.tick()
    slow_items = slow.take(0)
    assert [item.event_id for item in slow_items if item.event == "event"] == ids[:2]
    assert [item.payload["suppressed"] for item in slow_items if item.event == "summary"] == [8]
    assert [item.event_id for item in fast.take(0)] == ids


def test_database_reset_resyncs_every_subscriber(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    db = Database(path)
    _log(db, 10)
    poller, registry, _ = _make(db)
    subscriber = _subscribe(registry, poller)
    assert poller.cursor == 10
    db.close()

    path.unlink()
    restored = Database(path)
    _log(restored, 3)
    poller.tick()
    assert poller.cursor == 3
    assert subscriber.cursor == 3
    (notice,) = subscriber.take(0)
    assert notice.payload == {"type": "hello", "resync": True, "last_id": 3}
    new = _log(restored, 1)
    poller.tick()
    assert _ids(subscriber) == [("event", new[0])]
    restored.close()


def test_a_locked_database_is_retried_on_the_next_tick(
    in_memory_db: Database, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="netsentry.live_stream")
    poller, registry, tail = _make(in_memory_db)
    subscriber = _subscribe(registry, poller)
    ids = _log(in_memory_db, 2)
    tail.fail_next = 2
    poller.tick()
    poller.tick()
    assert poller.errors == 2
    assert "database is locked" in (poller.last_error or "")
    # logged once, not once per failed tick
    assert sum("couldn't read new events" in r.getMessage() for r in caplog.records) == 1
    assert _ids(subscriber) == []
    poller.tick()
    assert _ids(subscriber) == [("event", i) for i in ids]
    assert any("works again" in r.getMessage() for r in caplog.records)


def test_prime_failure_is_counted_and_retried(in_memory_db: Database) -> None:
    poller, _, tail = _make(in_memory_db)
    tail.fail_next = 1
    poller.tick()
    assert poller.cursor is None and poller.errors == 1
    poller.tick()
    assert poller.cursor == 0


def test_a_stopped_tick_changes_nothing(in_memory_db: Database) -> None:
    poller, registry, _ = _make(in_memory_db)
    subscriber = _subscribe(registry, poller)
    _log(in_memory_db, 2)
    stop = threading.Event()
    stop.set()
    poller.tick(stop)
    assert _ids(subscriber) == []
    assert poller.cursor == 0


def test_start_and_stop_without_a_thread(in_memory_db: Database) -> None:
    poller, _, _ = _make(in_memory_db)
    assert not poller.running
    poller.start()
    poller.start()
    assert poller.running
    poller.stop()
    assert not poller.running


def test_the_thread_stops_cleanly_without_sleeping(in_memory_db: Database) -> None:
    poller = SharedPoller(
        TailReader(in_memory_db),
        SubscriberRegistry(),
        interval_seconds=3600,
        batch_size=10,
        make_resync=_resync,
    )
    poller.start()
    thread = poller._thread
    assert thread is not None and thread.is_alive() and thread.daemon
    assert thread.name == "netsentry-live-poller"
    poller.stop(join_timeout=10)
    assert not thread.is_alive()
    assert not poller.running
    # and it can start again later
    poller.start()
    restarted = poller._thread
    assert restarted is not None and restarted is not thread
    poller.stop(join_timeout=10)
    assert not restarted.is_alive()


class _ScriptedStop:
    """A stop flag whose wait() returns a scripted sequence, so the loop
    runs a set number of ticks without any real waiting."""

    def __init__(self, ticks: int) -> None:
        self.remaining = ticks

    def wait(self, timeout: float) -> bool:
        self.remaining -= 1
        return self.remaining < 0

    def is_set(self) -> bool:
        return False


def test_the_loop_survives_an_exception_in_a_tick(
    in_memory_db: Database, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    poller, _, _ = _make(in_memory_db)
    calls: List[int] = []

    def tick(stop: Any = None) -> None:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")

    monkeypatch.setattr(poller, "tick", tick)
    poller._run(_ScriptedStop(3))  # type: ignore[arg-type]
    assert len(calls) == 3
    assert any("tick failed" in r.getMessage() for r in caplog.records)
