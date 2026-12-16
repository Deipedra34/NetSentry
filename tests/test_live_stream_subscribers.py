"""Tests for live stream subscribers and their registry
(src/live_stream/subscribers.py)."""

from __future__ import annotations

import threading
from typing import List

from src.live_stream.subscribers import Outgoing, Subscriber, SubscriberRegistry


def _event(event_id: int) -> Outgoing:
    return Outgoing("event", {"id": event_id}, event_id)


def _no_wait(condition: threading.Condition, timeout: float) -> None:
    raise AssertionError("take() must not wait when something is queued")


def test_take_returns_everything_in_order() -> None:
    subscriber = Subscriber(queue_size=10, max_events_per_second=100, waiter=_no_wait)
    for i in range(1, 4):
        subscriber.put(_event(i))
    assert [item.event_id for item in subscriber.take(5.0)] == [1, 2, 3]
    assert len(subscriber) == 0


def test_overflow_drops_the_oldest_and_sends_one_notice() -> None:
    subscriber = Subscriber(queue_size=5, max_events_per_second=100, waiter=_no_wait)
    for i in range(1, 13):
        subscriber.put(_event(i))
    assert len(subscriber) == 5
    assert subscriber.dropped_pending == 7
    items = subscriber.take(1.0)
    assert items[0] == Outgoing("dropped", {"type": "dropped", "dropped": 7})
    assert [item.event_id for item in items[1:]] == [8, 9, 10, 11, 12]
    assert sum(1 for item in items if item.event == "dropped") == 1
    # told once: the next take has no notice
    subscriber.put(_event(13))
    assert [item.event for item in subscriber.take(1.0)] == ["event"]


def test_memory_stays_bounded_under_a_flood() -> None:
    subscriber = Subscriber(queue_size=50, max_events_per_second=100_000, waiter=_no_wait)
    for i in range(1, 10_001):
        subscriber.put(_event(i))
    assert len(subscriber) == 50
    assert subscriber.dropped_pending == 9950


def test_take_waits_only_when_nothing_is_queued() -> None:
    waits: List[float] = []

    def waiter(condition: threading.Condition, timeout: float) -> None:
        waits.append(timeout)

    subscriber = Subscriber(queue_size=5, max_events_per_second=10, waiter=waiter)
    assert subscriber.take(2.5) == []
    assert waits == [2.5]
    subscriber.put(_event(1))
    subscriber.take(2.5)
    assert waits == [2.5]
    # a zero timeout never waits
    assert subscriber.take(0) == []
    assert waits == [2.5]


def test_a_waiting_take_is_woken_by_put() -> None:
    subscriber = Subscriber(queue_size=5, max_events_per_second=10)
    result: List[List[Outgoing]] = []
    started = threading.Event()

    def consume() -> None:
        started.set()
        result.append(subscriber.take(30.0))

    thread = threading.Thread(target=consume)
    thread.start()
    started.wait(5)
    # take() may not have started waiting yet; put() either wakes it or is
    # already queued when it looks, so it returns either way
    subscriber.put(_event(1))
    thread.join(10)
    assert not thread.is_alive()
    assert [item.event_id for item in result[0]] == [1]


def test_close_wakes_the_reader_and_stops_new_frames() -> None:
    subscriber = Subscriber(queue_size=5, max_events_per_second=10)
    subscriber.close("logged_out")
    subscriber.close("shutdown")
    assert subscriber.close_reason == "logged_out"
    subscriber.put(_event(1))
    assert subscriber.take(30.0) == []


def test_deliver_goes_through_the_rate_limiter() -> None:
    subscriber = Subscriber(queue_size=100, max_events_per_second=2, waiter=_no_wait)
    for i in range(1, 6):
        subscriber.deliver("PORT_SCAN", i, {"id": i}, now=10.0)
    assert subscriber.cursor == 5
    subscriber.flush(now=10.5)
    assert [item.event_id for item in subscriber.take(1.0)] == [1, 2]
    subscriber.flush(now=11.0)
    (summary,) = subscriber.take(1.0)
    assert summary.event == "summary"
    assert summary.event_id == 5
    assert summary.payload == {
        "type": "summary",
        "suppressed": 3,
        "by_type": {"PORT_SCAN": 3},
        "reason": "rate_limit",
    }


def test_summary_is_queued_before_the_next_windows_event() -> None:
    subscriber = Subscriber(queue_size=100, max_events_per_second=1, waiter=_no_wait)
    subscriber.deliver("PORT_SCAN", 1, {"id": 1}, now=0.0)
    subscriber.deliver("PORT_SCAN", 2, {"id": 2}, now=0.0)
    subscriber.deliver("PORT_SCAN", 3, {"id": 3}, now=1.0)
    assert [(item.event, item.event_id) for item in subscriber.take(1.0)] == [
        ("event", 1),
        ("summary", 2),
        ("event", 3),
    ]


def test_suppress_counts_a_backlog_and_moves_the_cursor() -> None:
    subscriber = Subscriber(queue_size=100, max_events_per_second=5, waiter=_no_wait)
    subscriber.suppress({"SYN_FLOOD": 4000}, 4100, now=0.0)
    assert subscriber.cursor == 4100
    subscriber.flush(now=1.0)
    (summary,) = subscriber.take(1.0)
    assert summary.payload["reason"] == "backlog"
    assert summary.payload["suppressed"] == 4000
    assert summary.event_id == 4100


def test_suppress_after_a_finished_window_queues_its_summary_first() -> None:
    subscriber = Subscriber(queue_size=100, max_events_per_second=1, waiter=_no_wait)
    subscriber.deliver("PORT_SCAN", 1, {"id": 1}, now=0.0)
    subscriber.deliver("PORT_SCAN", 2, {"id": 2}, now=0.0)
    subscriber.suppress({"SYN_FLOOD": 10}, 20, now=5.0)
    items = subscriber.take(1.0)
    assert [(item.event, item.event_id) for item in items] == [("event", 1), ("summary", 2)]


def test_registry_add_remove_and_snapshot() -> None:
    registry = SubscriberRegistry()
    first = Subscriber(10, 10, session_key=(1, 100.0))
    second = Subscriber(10, 10, session_key=(2, 100.0))
    third = Subscriber(10, 10)
    assert registry.add(first) == 1
    assert registry.add(first) == 1
    assert registry.add(second) == 2
    assert registry.add(third) == 3
    snapshot = registry.snapshot()
    assert registry.remove(second) == 2
    assert registry.remove(second) == 2
    # a snapshot isn't affected by later changes
    assert len(snapshot) == 3
    assert registry.with_session((1, 100.0)) == [first]
    assert registry.with_session((2, 100.0)) == []
    assert len(registry) == 2


def test_minimum_queue_size() -> None:
    assert Subscriber(0, 1).queue_size == 1
