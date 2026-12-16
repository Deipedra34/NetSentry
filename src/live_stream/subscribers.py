"""Connected live stream clients: one Subscriber per open stream, each with
its own bounded queue and burst limiter, and the registry the shared
poller fans new events out to."""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, Hashable, List, Optional

from src.live_stream.rate_limit import BurstLimiter, Summary
from src.live_stream.serializer import (
    EVENT_DROPPED,
    EVENT_EVENT,
    EVENT_SUMMARY,
    dropped_payload,
    summary_payload,
)

# How a subscriber waits for its queue: (condition, timeout in seconds).
# The default really waits; tests pass one that moves a fake clock instead.
Waiter = Callable[[threading.Condition, float], Any]


def default_waiter(condition: threading.Condition, timeout: float) -> Any:
    """Waits on condition (whose lock the caller holds) for at most timeout."""
    return condition.wait(timeout)


@dataclass(frozen=True)
class Outgoing:
    """One frame waiting to be written: event name, JSON payload, SSE id."""

    event: str
    payload: Dict[str, Any]
    event_id: Optional[int] = None


def summary_frame(summary: Summary) -> Outgoing:
    return Outgoing(
        EVENT_SUMMARY, summary_payload(summary.suppressed, summary.by_type, summary.reason), summary.last_id
    )


class Subscriber:
    """One open stream.

    The poller puts frames in (put/deliver/suppress/flush, called with the
    poller's lock held); the client's request thread takes them out (take).
    The queue holds at most queue_size frames: when a slow client lets it
    fill up, the oldest are dropped and counted, and the next take() starts
    with a single "dropped" notice for all of them -- the poller never
    blocks and memory never grows. close() ends the stream from outside
    (logout, shutdown); the reason is kept for the stream to act on.
    """

    def __init__(
        self,
        queue_size: int,
        max_events_per_second: int,
        user_key: Optional[str] = None,
        client_ip: str = "",
        session_key: Optional[Hashable] = None,
        waiter: Waiter = default_waiter,
    ) -> None:
        self.queue_size = max(1, int(queue_size))
        self.limiter = BurstLimiter(max_events_per_second)
        self.user_key = user_key
        self.client_ip = client_ip
        self.session_key = session_key
        # the id of the last event handed to this subscriber (poller side)
        self.cursor = 0
        self._waiter = waiter
        self._condition = threading.Condition()
        self._queue: Deque[Outgoing] = deque()
        self._dropped = 0
        self._close_reason: Optional[str] = None

    @property
    def close_reason(self) -> Optional[str]:
        return self._close_reason

    @property
    def dropped_pending(self) -> int:
        """Frames dropped since the last take() (for tests and status)."""
        with self._condition:
            return self._dropped

    def __len__(self) -> int:
        with self._condition:
            return len(self._queue)

    def put(self, item: Outgoing) -> None:
        """Queues item, dropping the oldest queued frame if the queue is full."""
        with self._condition:
            if self._close_reason is not None:
                return
            if len(self._queue) >= self.queue_size:
                self._queue.popleft()
                self._dropped += 1
            self._queue.append(item)
            self._condition.notify_all()

    def deliver(self, event_type: str, event_id: int, payload: Dict[str, Any], now: float) -> None:
        """Offers one new event through the burst limiter."""
        summary, admitted = self.limiter.admit(event_type, event_id, now)
        if summary is not None:
            self.put(summary_frame(summary))
        if admitted:
            self.put(Outgoing(EVENT_EVENT, payload, event_id))
        self.cursor = max(self.cursor, event_id)

    def suppress(self, by_type: Dict[str, int], last_id: int, now: float) -> None:
        """Counts events that won't be sent one by one (a backlog)."""
        finished = self.limiter.suppress(by_type, last_id, now)
        if finished is not None:
            self.put(summary_frame(finished))
        self.cursor = max(self.cursor, last_id)

    def flush(self, now: float) -> None:
        """Queues the burst summary once its one-second window is over."""
        summary = self.limiter.flush(now)
        if summary is not None:
            self.put(summary_frame(summary))

    def take(self, timeout: float) -> List[Outgoing]:
        """Everything queued, oldest first, after waiting up to timeout
        seconds if nothing is. Starts with one "dropped" notice when frames
        were dropped since the last call."""
        with self._condition:
            if not self._queue and not self._dropped and self._close_reason is None and timeout > 0:
                self._waiter(self._condition, timeout)
            items: List[Outgoing] = []
            if self._dropped:
                items.append(Outgoing(EVENT_DROPPED, dropped_payload(self._dropped)))
                self._dropped = 0
            items.extend(self._queue)
            self._queue.clear()
            return items

    def close(self, reason: str) -> None:
        """Ends the stream from outside; the first reason given sticks."""
        with self._condition:
            if self._close_reason is None:
                self._close_reason = reason
            self._condition.notify_all()


class SubscriberRegistry:
    """The open streams of one web process. Thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: List[Subscriber] = []

    def __len__(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def add(self, subscriber: Subscriber) -> int:
        """Registers subscriber; returns how many are open now."""
        with self._lock:
            if subscriber not in self._subscribers:
                self._subscribers.append(subscriber)
            return len(self._subscribers)

    def remove(self, subscriber: Subscriber) -> int:
        """Unregisters subscriber (fine to call twice); returns how many are left."""
        with self._lock:
            if subscriber in self._subscribers:
                self._subscribers.remove(subscriber)
            return len(self._subscribers)

    def snapshot(self) -> List[Subscriber]:
        """The open streams right now, as a list the caller may iterate
        while others come and go."""
        with self._lock:
            return list(self._subscribers)

    def with_session(self, session_key: Hashable) -> List[Subscriber]:
        """The open streams of one login session."""
        with self._lock:
            return [s for s in self._subscribers if s.session_key is not None and s.session_key == session_key]
