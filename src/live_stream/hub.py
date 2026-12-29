"""LiveStream: everything one web process needs for /api/stream -- the
shared poller, the subscriber registry, the connection limits, session
activity -- and the generator that writes one client's frames."""

from __future__ import annotations

import logging
import re
import sqlite3
import time
from typing import Any, Callable, Dict, Hashable, Iterator, List, Optional, Tuple

from src.config import LiveStreamConfig
from src.database import Database
from src.live_stream.limits import ConnectionLimiter
from src.live_stream.poller import SharedPoller
from src.live_stream.serializer import (
    EVENT_AUTH,
    EVENT_EVENT,
    EVENT_HELLO,
    EVENT_SUMMARY,
    HEARTBEAT,
    auth_payload,
    event_payload,
    frame,
    hello_payload,
    summary_payload,
)
from src.live_stream.sessions import (
    REASON_DELETED,
    REASON_DISABLED,
    REASON_EXPIRED,
    REASON_IDLE,
    REASON_LOGGED_OUT,
    SessionActivity,
    SessionGuard,
)
from src.live_stream.subscribers import Outgoing, Subscriber, SubscriberRegistry, Waiter, default_waiter
from src.live_stream.tail import TailReader

logger = logging.getLogger("netsentry.live_stream")

# the reconnect delay the browser is asked to use (SSE retry:)
RETRY_MS = 3000
# closing reasons that end a stream with a final "auth" frame
AUTH_REASONS = frozenset({REASON_EXPIRED, REASON_IDLE, REASON_DISABLED, REASON_DELETED, REASON_LOGGED_OUT})
REASON_SHUTDOWN = "shutdown"
REPLAY_REASON = "replay"

_DIGITS = re.compile(r"[0-9]{1,19}")
_MAX_ID = 2**63 - 1


class StreamUnavailable(Exception):
    """A stream can't start right now (database unreadable, shutting down)."""


def parse_last_event_id(value: Optional[str]) -> Optional[int]:
    """A Last-Event-ID (header or ?last_event_id=) as an event id, or None
    if it's missing or anything other than a plain non-negative integer."""
    if value is None:
        return None
    value = value.strip()
    if not _DIGITS.fullmatch(value):
        return None
    number = int(value)
    return number if number <= _MAX_ID else None


class LiveStream:
    """The live stream of one web process (one per Flask app).

    threaded=False keeps the poller thread from starting (tests tick it
    themselves) and waiter replaces the real wait in each client's queue,
    so tests run the whole stream on a fake clock without sleeping.
    """

    def __init__(
        self,
        database: Database,
        settings: LiveStreamConfig,
        clock: Callable[[], float] = time.time,
        threaded: bool = True,
        waiter: Waiter = default_waiter,
        tail: Optional[TailReader] = None,
        incidents: bool = False,
    ) -> None:
        self.database = database
        self.settings = settings
        self.clock = clock
        self.waiter = waiter
        self.tail = tail or TailReader(database)
        self.registry = SubscriberRegistry()
        self.activity = SessionActivity()
        self.limits = ConnectionLimiter(
            settings.max_clients, settings.max_clients_per_user, settings.max_clients_per_ip
        )
        self.poller = SharedPoller(
            self.tail,
            self.registry,
            interval_seconds=settings.poll_interval_ms / 1000,
            batch_size=settings.batch_size,
            make_resync=self._resync_notice,
            clock=clock,
            threaded=threaded,
            incidents=incidents,
        )
        self.heartbeat_seconds = float(settings.heartbeat_seconds)
        self._shutting_down = False

    @property
    def enabled(self) -> bool:
        return bool(self.settings.enabled)

    def _hello(self, last_id: int, resync: bool, replayed: int) -> Dict[str, Any]:
        return hello_payload(
            last_id, resync, replayed, self.settings.poll_interval_ms, self.settings.heartbeat_seconds
        )

    def _resync_notice(self, max_id: int) -> Outgoing:
        return Outgoing(EVENT_HELLO, self._hello(max_id, True, 0))

    def _replay(self, last_event_id: Optional[int], cursor: int) -> Tuple[List[Outgoing], bool, int]:
        """(frames to queue first, resync?, where the poller takes over for
        this client). Runs with the poller's lock held."""
        latest = self.tail.latest_events(cursor, self.settings.replay_on_connect)
        resync = last_event_id is not None and last_event_id > latest.max_id
        if last_event_id is None or resync:
            frames = [Outgoing(EVENT_EVENT, event_payload(e, i), e.id) for e, i in latest.rows]
            return frames, resync, cursor
        if last_event_id >= cursor:
            # already has everything up to the poller (or beyond, if the
            # poller lags the table): the poller skips what it has
            return [], False, last_event_id
        # one slot is kept for the summary of an over-long gap
        limit = max(1, self.settings.client_queue_size - 1)
        batch = self.tail.latest_events(cursor, limit, after_id=last_event_id)
        frames = [Outgoing(EVENT_EVENT, event_payload(e, i), e.id) for e, i in batch.rows]
        first_id = batch.rows[0][0].id if batch.rows else None
        if first_id is not None and len(batch.rows) >= limit and first_id - 1 > last_event_id:
            counts = self.tail.type_counts_between(last_event_id, first_id - 1)
            if counts:
                summary = summary_payload(sum(counts.values()), counts, REPLAY_REASON)
                frames.insert(0, Outgoing(EVENT_SUMMARY, summary, first_id - 1))
        return frames, False, cursor

    def open(
        self,
        last_event_id: Optional[int] = None,
        user_key: Optional[str] = None,
        client_ip: str = "",
        session_key: Optional[Hashable] = None,
    ) -> Tuple[Subscriber, Dict[str, Any]]:
        """Registers a new client: (its subscriber, the hello payload).
        Its replay (or resume after last_event_id) is queued first and the
        poller starts if it isn't running. Raises StreamUnavailable if the
        database can't be read right now."""
        if self._shutting_down:
            raise StreamUnavailable("the dashboard is shutting down")
        subscriber = Subscriber(
            self.settings.client_queue_size,
            self.settings.max_events_per_second,
            user_key=user_key,
            client_ip=client_ip,
            session_key=session_key,
            waiter=self.waiter,
        )
        with self.poller.lock:
            try:
                cursor = self.poller.prime()
                frames, resync, start_after = self._replay(last_event_id, cursor)
            except sqlite3.Error as exc:
                logger.warning("Live stream: couldn't read the events table for a new client (%s)", exc)
                raise StreamUnavailable("the event database is busy, try again shortly") from exc
            subscriber.cursor = start_after
            for item in frames:
                subscriber.put(item)
            self.registry.add(subscriber)
            self.poller.start()
        replayed = sum(1 for item in frames if item.event == EVENT_EVENT)
        return subscriber, self._hello(cursor, resync, replayed)

    def close(self, subscriber: Subscriber) -> None:
        """Unregisters subscriber (fine to call more than once) and stops
        the poller once nobody is left."""
        with self.poller.lock:
            remaining = self.registry.remove(subscriber)
            if remaining == 0:
                self.poller.stop()

    def end_session(self, session_key: Hashable, reason: str = REASON_LOGGED_OUT) -> int:
        """Closes every stream of one login session (logout); returns how many."""
        streams = self.registry.with_session(session_key)
        for subscriber in streams:
            subscriber.close(reason)
        return len(streams)

    def stream(
        self,
        subscriber: Subscriber,
        hello: Dict[str, Any],
        guard: Optional[SessionGuard] = None,
        on_close: Optional[Callable[[], None]] = None,
    ) -> Iterator[str]:
        """The client's frames: hello (with the retry hint), then whatever
        its queue holds as it arrives, a heartbeat comment after
        heartbeat_seconds without a frame, and the session re-check. Ends
        (after an "auth" frame if the session ended) when the subscriber is
        closed; on_close and close() always run at the end, however the
        generator stops."""
        try:
            yield frame(EVENT_HELLO, hello, retry_ms=RETRY_MS)
            now = self.clock()
            next_heartbeat = now + self.heartbeat_seconds
            while True:
                reason = subscriber.close_reason
                if reason is None and guard is not None and guard.due(now):
                    reason = guard.check(now)
                if reason is not None:
                    if reason in AUTH_REASONS:
                        yield frame(EVENT_AUTH, auth_payload(reason))
                    return
                deadline = next_heartbeat if guard is None else min(next_heartbeat, guard.next_check)
                items = subscriber.take(max(0.0, deadline - now))
                for item in items:
                    yield frame(item.event, item.payload, item.event_id)
                now = self.clock()
                if items:
                    next_heartbeat = now + self.heartbeat_seconds
                elif now >= next_heartbeat:
                    yield HEARTBEAT
                    next_heartbeat = now + self.heartbeat_seconds
        finally:
            self.close(subscriber)
            if on_close is not None:
                on_close()

    def shutdown(self, join_timeout: Optional[float] = 5.0) -> None:
        """Ends every open stream and stops the poller (server shutdown)."""
        self._shutting_down = True
        for subscriber in self.registry.snapshot():
            subscriber.close(REASON_SHUTDOWN)
        self.poller.stop(join_timeout)

    def status(self) -> Dict[str, Any]:
        """Read-only numbers for /api/stream/status: never user names,
        addresses or event contents."""
        settings = self.settings
        return {
            "enabled": self.enabled,
            "clients": self.limits.snapshot(),
            "limits": {
                "max_clients": settings.max_clients,
                "max_clients_per_user": settings.max_clients_per_user,
                "max_clients_per_ip": settings.max_clients_per_ip,
            },
            "poll_interval_ms": settings.poll_interval_ms,
            "heartbeat_seconds": settings.heartbeat_seconds,
            "max_events_per_second": settings.max_events_per_second,
            "poller": {
                "running": self.poller.running,
                "last_event_id": self.poller.cursor,
                "errors": self.poller.errors,
            },
            "database": {"wal": self.tail.wal_enabled},
        }

