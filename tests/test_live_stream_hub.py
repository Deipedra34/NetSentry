"""Tests for the live stream hub (src/live_stream/hub.py): replay, resume
with Last-Event-ID, resync after a database reset, heartbeats, session
endings and cleanup. A fake clock and waiter stand in for time: nothing
sleeps, and the poller is ticked by hand."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator, List, Optional

import pytest

from src.config import LiveStreamConfig
from src.database import Database, Event
from src.live_stream.hub import (
    RETRY_MS,
    LiveStream,
    StreamUnavailable,
    parse_last_event_id,
)
from src.live_stream.sessions import REASON_IDLE, SessionActivity, SessionGuard
from src.live_stream.subscribers import Subscriber
from tests.auth_helpers import FakeClock, add_user
from tests.sse_helpers import SseEvent, parse_sse


class Harness:
    """A LiveStream on a fake clock. Waiting moves the clock forward by the
    whole timeout, as if nothing arrived in the meantime."""

    def __init__(self, db: Database, **settings: Any) -> None:
        self.db = db
        self.clock = FakeClock(1000.0)
        self.waits: List[float] = []
        self.hub = LiveStream(db, LiveStreamConfig(**settings), clock=self.clock, threaded=False, waiter=self.wait)

    def wait(self, condition: threading.Condition, timeout: float) -> None:
        self.waits.append(timeout)
        self.clock.advance(timeout)

    def log(self, count: int, event_type: str = "PORT_SCAN") -> List[int]:
        return [self.db.log_event(Event(event_type, "10.0.0.1", f"e{i}")).id or 0 for i in range(count)]

    def connect(self, last_event_id: Optional[int] = None, **kwargs: Any) -> tuple:
        subscriber, hello = self.hub.open(last_event_id, **kwargs)
        return subscriber, self.hub.stream(subscriber, hello)


def read(gen: Iterator[str], frames: int) -> List[str]:
    return [next(gen) for _ in range(frames)]


def events(texts: List[str]) -> List[SseEvent]:
    return parse_sse("".join(texts)).events


def event_ids(texts: List[str]) -> List[int]:
    return [int(e.id) for e in events(texts) if e.event == "event" and e.id is not None]


def test_parse_last_event_id() -> None:
    assert parse_last_event_id(None) is None
    assert parse_last_event_id("42") == 42
    assert parse_last_event_id(" 7 ") == 7
    assert parse_last_event_id("0") == 0
    for bad in ("", "-1", "1.5", "abc", "1 2", "1e3", "9" * 20, str(2**63)):
        assert parse_last_event_id(bad) is None, bad
    assert parse_last_event_id(str(2**63 - 1)) == 2**63 - 1


def test_a_new_client_gets_hello_then_the_newest_events(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=3)
    ids = harness.log(10)
    subscriber, gen = harness.connect()
    first = next(gen)
    hello = events([first])[0]
    assert hello.event == "hello"
    assert hello.retry == RETRY_MS
    assert hello.id is None  # hello never moves the browser's cursor
    assert hello.json() == {
        "type": "hello",
        "last_id": ids[-1],
        "resync": False,
        "replayed": 3,
        "poll_interval_ms": 1000,
        "heartbeat_seconds": 15,
    }
    assert event_ids(read(gen, 3)) == ids[-3:]
    gen.close()


def test_replay_can_be_turned_off(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0)
    harness.log(5)
    _, gen = harness.connect()
    assert events([next(gen)])[0].json()["replayed"] == 0
    # straight to waiting: the next frame is a heartbeat
    assert next(gen) == ": keep-alive\n\n"
    gen.close()


def test_live_events_follow_the_replay_in_order(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=2)
    old = harness.log(3)
    _, gen = harness.connect()
    frames = read(gen, 3)
    new = harness.log(4)
    harness.hub.poller.tick()
    frames += read(gen, 4)
    assert event_ids(frames) == old[-2:] + new
    gen.close()


def test_resume_with_last_event_id_has_no_gaps_or_duplicates(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=5)
    ids = harness.log(5)
    _, first_gen = harness.connect()
    seen = read(first_gen, 1 + 5)
    harness.log(1)
    harness.hub.poller.tick()
    seen += read(first_gen, 1)
    last_seen = parse_sse("".join(seen)).last_event_id
    first_gen.close()  # the connection drops

    missed = harness.log(6)  # written while disconnected
    assert last_seen is not None
    _, second_gen = harness.connect(int(last_seen))
    hello = events([next(second_gen)])[0].json()
    # the poller stopped with the last client, so the gap comes from the replay
    assert hello["resync"] is False and hello["replayed"] == 6
    resumed = read(second_gen, 6)
    later = harness.log(2)
    harness.hub.poller.tick()
    resumed += read(second_gen, 2)
    all_ids = event_ids(seen) + event_ids(resumed)
    assert all_ids == ids + [ids[-1] + 1] + missed + later
    assert len(all_ids) == len(set(all_ids))
    second_gen.close()


def test_a_fresh_client_after_an_idle_period_starts_at_the_newest(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=2)
    harness.log(3)
    _, gen = harness.connect()
    next(gen)
    read(gen, 2)
    gen.close()
    # nobody watching: the poller is stopped and forgets its cursor
    assert harness.hub.poller.cursor is None
    written_meanwhile = harness.log(50)
    _, gen = harness.connect()
    hello = events([next(gen)])[0].json()
    assert hello["last_id"] == written_meanwhile[-1]
    assert event_ids(read(gen, 2)) == written_meanwhile[-2:]
    harness.hub.poller.tick()
    # no backlog of what was written while nobody was connected
    assert next(gen) == ": keep-alive\n\n"
    gen.close()


def test_resume_replays_what_the_poller_already_passed(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0)
    # someone else keeps the poller running
    _, other = harness.connect()
    next(other)
    ids = harness.log(8)
    harness.hub.poller.tick()
    _, gen = harness.connect(ids[2])
    hello = events([next(gen)])[0].json()
    assert hello["replayed"] == 5
    assert event_ids(read(gen, 5)) == ids[3:]
    more = harness.log(2)
    harness.hub.poller.tick()
    assert event_ids(read(gen, 2)) == more
    gen.close()
    other.close()


def test_a_client_ahead_of_the_poller_gets_no_duplicates(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0)
    _, other = harness.connect()
    next(other)
    ids = harness.log(5)  # not polled yet: the poller's cursor is behind
    _, gen = harness.connect(ids[3])
    assert events([next(gen)])[0].json()["replayed"] == 0
    harness.hub.poller.tick()
    assert event_ids(read(gen, 1)) == ids[4:]
    gen.close()
    other.close()


def test_a_long_gap_is_summarized_and_only_the_newest_replayed(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0, client_queue_size=10)
    _, other = harness.connect()
    next(other)
    ids = harness.log(20, "PORT_SCAN") + harness.log(10, "SYN_FLOOD")
    harness.hub.poller.tick()
    _, gen = harness.connect(ids[0])
    frames = read(gen, 1 + 1 + 9)
    parsed = events(frames)
    summary = parsed[1]
    assert summary.event == "summary"
    assert summary.json() == {
        "type": "summary",
        "suppressed": 20,
        "by_type": {"PORT_SCAN": 19, "SYN_FLOOD": 1},
        "reason": "replay",
    }
    assert int(summary.id or 0) == ids[20]
    assert event_ids(frames) == ids[21:]
    # every missed event is either replayed or counted
    assert 9 + summary.json()["suppressed"] == len(ids) - 1
    gen.close()
    other.close()


def test_a_last_event_id_beyond_the_database_resyncs(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=2)
    ids = harness.log(4)
    _, gen = harness.connect(ids[-1] + 500)
    hello = events([next(gen)])[0].json()
    assert hello["resync"] is True
    assert hello["last_id"] == ids[-1]
    assert event_ids(read(gen, 2)) == ids[-2:]
    gen.close()


def test_a_database_reset_while_streaming_resyncs_the_client(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    db = Database(path)
    harness = Harness(db, replay_on_connect=0)
    harness.log(10)
    _, gen = harness.connect()
    next(gen)
    db.close()
    path.unlink()
    harness.db = Database(path)
    harness.log(2)
    harness.hub.poller.tick()
    notice = events([next(gen)])[0]
    assert notice.event == "hello"
    assert notice.json()["resync"] is True and notice.json()["last_id"] == 2
    new = harness.log(1)
    harness.hub.poller.tick()
    assert event_ids(read(gen, 1)) == new
    gen.close()
    harness.db.close()


def test_heartbeats_on_a_quiet_stream(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0, heartbeat_seconds=15)
    _, gen = harness.connect()
    next(gen)
    start = harness.clock.now
    assert next(gen) == ": keep-alive\n\n"
    assert harness.clock.now - start == 15
    assert next(gen) == ": keep-alive\n\n"
    assert harness.clock.now - start == 30
    assert harness.waits == [15, 15]
    parsed = parse_sse(": keep-alive\n\n")
    assert parsed.events == [] and parsed.comments == ["keep-alive"]
    gen.close()


def test_frames_push_the_next_heartbeat_out(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0, heartbeat_seconds=15)
    _, gen = harness.connect()
    next(gen)
    harness.clock.advance(10)
    harness.log(1)
    harness.hub.poller.tick()
    assert events([next(gen)])[0].event == "event"
    # the wait before the next heartbeat starts over after the frame
    assert next(gen) == ": keep-alive\n\n"
    assert harness.waits[-1] == 15


def test_closing_the_generator_cleans_up(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db)
    closed: List[int] = []
    subscriber, hello = harness.hub.open()
    gen = harness.hub.stream(subscriber, hello, on_close=lambda: closed.append(1))
    next(gen)
    assert len(harness.hub.registry) == 1 and harness.hub.poller.running
    gen.close()
    assert len(harness.hub.registry) == 0
    assert not harness.hub.poller.running
    assert closed == [1]


def test_an_exception_while_streaming_still_cleans_up(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0)
    closed: List[int] = []

    def broken_wait(condition: threading.Condition, timeout: float) -> None:
        raise OSError("client went away")

    harness.hub.waiter = broken_wait
    subscriber, hello = harness.hub.open()
    gen = harness.hub.stream(subscriber, hello, on_close=lambda: closed.append(1))
    next(gen)
    with pytest.raises(OSError):
        next(gen)
    assert len(harness.hub.registry) == 0
    assert closed == [1]


def test_poller_starts_with_the_first_client_and_stops_after_the_last(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db)
    assert not harness.hub.poller.running
    first, first_hello = harness.hub.open()
    second, _ = harness.hub.open()
    assert harness.hub.poller.running
    harness.hub.close(first)
    assert harness.hub.poller.running
    harness.hub.close(second)
    harness.hub.close(second)
    assert not harness.hub.poller.running
    assert first_hello["type"] == "hello"


def test_session_end_sends_auth_then_ends(in_memory_db: Database) -> None:
    add_user(in_memory_db, "alice", "viewer")
    harness = Harness(in_memory_db, replay_on_connect=0)
    subscriber, hello = harness.hub.open(session_key=(1, 900.0))
    gen = harness.hub.stream(subscriber, hello)
    next(gen)
    assert harness.hub.end_session((1, 900.0)) == 1
    assert harness.hub.end_session((2, 900.0)) == 0
    final = events([next(gen)])[0]
    assert final.event == "auth" and final.json() == {"type": "auth", "reason": "logged_out"}
    with pytest.raises(StopIteration):
        next(gen)
    assert len(harness.hub.registry) == 0


def test_the_guard_is_checked_on_its_schedule(in_memory_db: Database) -> None:
    add_user(in_memory_db, "alice", "viewer")
    harness = Harness(in_memory_db, replay_on_connect=0, heartbeat_seconds=15)
    activity = SessionActivity()
    key = (1, 1000.0)
    activity.open(key, 1000.0)
    guard = SessionGuard(in_memory_db, activity, key, 1, 1000.0, 8 * 3600, 60, recheck_seconds=30)
    subscriber, hello = harness.hub.open(session_key=key)
    gen = harness.hub.stream(subscriber, hello, guard=guard)
    frames = [next(gen)]
    # heartbeats keep coming while the session is fine, and don't count as activity
    while True:
        text = next(gen)
        frames.append(text)
        if not text.startswith(":"):
            break
    final = events([frames[-1]])[0]
    assert final.event == "auth" and final.json()["reason"] == REASON_IDLE
    assert harness.clock.now - 1000.0 >= 60
    assert all(text.startswith(":") for text in frames[1:-1])
    with pytest.raises(StopIteration):
        next(gen)


def test_shutdown_ends_every_stream_and_refuses_new_ones(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, replay_on_connect=0)
    subscriber, hello = harness.hub.open()
    gen = harness.hub.stream(subscriber, hello)
    next(gen)
    harness.hub.shutdown()
    # no auth frame on shutdown: the stream just ends
    with pytest.raises(StopIteration):
        next(gen)
    assert not harness.hub.poller.running
    with pytest.raises(StreamUnavailable):
        harness.hub.open()


def test_open_reports_an_unreadable_database(in_memory_db: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    harness = Harness(in_memory_db)

    def locked(*args: Any, **kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(harness.hub.tail, "latest_events", locked)
    with pytest.raises(StreamUnavailable):
        harness.hub.open()
    assert len(harness.hub.registry) == 0


def test_status_reports_numbers_only(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, max_clients=7)
    harness.log(3)
    status = harness.hub.status()
    assert status["enabled"] is True
    assert status["limits"]["max_clients"] == 7
    assert status["poller"] == {"running": False, "last_event_id": None, "errors": 0}
    harness.hub.open()
    status = harness.hub.status()
    assert status["poller"]["running"] is True
    assert status["poller"]["last_event_id"] == 3
    assert status["database"] == {"wal": None}


def test_subscribers_use_the_hub_settings(in_memory_db: Database) -> None:
    harness = Harness(in_memory_db, client_queue_size=42, max_events_per_second=7)
    subscriber, _ = harness.hub.open(user_key="1", client_ip="10.0.0.9", session_key=(1, 5.0))
    assert isinstance(subscriber, Subscriber)
    assert subscriber.queue_size == 42
    assert subscriber.limiter.max_per_second == 7
    assert (subscriber.user_key, subscriber.client_ip, subscriber.session_key) == ("1", "10.0.0.9", (1, 5.0))
