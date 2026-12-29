"""The live stream's shared poller: one background thread per web process
reads new events from the database and fans them out to every connected
client. The number of queries depends on the poll interval only, never on
how many clients are connected."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from typing import Callable, Dict, Optional, Tuple

from src.database import EventBatch
from src.incidents.store import ChangedIncidents
from src.live_stream.serializer import EVENT_INCIDENT, event_payload, incident_payload
from src.live_stream.subscribers import Outgoing, SubscriberRegistry
from src.live_stream.tail import TailReader

logger = logging.getLogger("netsentry.live_stream")

# an id larger than any SQLite rowid: reading "after" it returns no rows,
# only the table's current maximum id
_BEYOND_ANY_ID = 2**63 - 1

# changed incidents sent per poll at most; the rest follow on the next
# ones, each incident once however often it changed in between
INCIDENT_BATCH = 20

# one poll's result: the new events and, after a flood, the per-type counts
# of the rows beyond the batch
ReadResult = Tuple[EventBatch, Optional[Dict[str, int]]]


class SharedPoller:
    """Reads events with an id greater than its cursor every interval and
    hands them to the subscribers in registry.

    - The cursor starts at the table's maximum id (prime()), so a fresh
      poller only sends what's new; clients get older events from their own
      replay when they connect (see LiveStream.open in src/live_stream/hub.py).
    - lock guards the cursor and the fan-out. A client registers under the
      same lock, so an event reaches it either through its replay or
      through the poller, never both and never neither.
    - A full batch with more rows waiting means a flood: the batch is sent,
      the rest is counted per type with one aggregate query and summarized,
      and the cursor jumps to the maximum id.
    - A maximum id lower than the cursor means the database was reset or
      restored: every client is resynced (make_resync builds the notice).
    - sqlite3 errors (a locked database, a missing file) are logged and the
      tick is skipped; the next tick tries again.
    - With incidents on, each tick also sends the incidents that changed
      since the last one, found by their revision.

    threaded=False runs no thread at all -- tests call tick() themselves.
    """

    def __init__(
        self,
        tail: TailReader,
        registry: SubscriberRegistry,
        interval_seconds: float,
        batch_size: int,
        make_resync: Callable[[int], Outgoing],
        clock: Callable[[], float] = time.time,
        threaded: bool = True,
        incidents: bool = False,
    ) -> None:
        self.incidents = incidents
        # (highest revision sent, highest incident id then); None until primed
        self._incident_cursor: Optional[Tuple[int, int]] = None
        self.tail = tail
        self.registry = registry
        self.interval_seconds = max(0.001, float(interval_seconds))
        self.batch_size = max(1, int(batch_size))
        self.make_resync = make_resync
        self.clock = clock
        self.threaded = threaded
        self.lock = threading.RLock()
        self._tick_lock = threading.Lock()
        self.cursor: Optional[int] = None
        self.ticks = 0
        self.errors = 0
        self.last_error: Optional[str] = None
        self._failing = False
        self._stop: Optional[threading.Event] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def running(self) -> bool:
        """True between start() and stop()."""
        with self.lock:
            return self._stop is not None and not self._stop.is_set()

    def prime(self) -> int:
        """The cursor, first set to the table's maximum id if it isn't set
        yet. Raises sqlite3.Error if the database can't be read."""
        with self.lock:
            if self.cursor is None:
                if self.incidents:
                    changes, _ = self.tail.incident_changes(_BEYOND_ANY_ID, 0)
                    self._incident_cursor = (changes.max_revision, changes.max_id)
                self.cursor = self.tail.events_after(_BEYOND_ANY_ID, 0).max_id
            return self.cursor

    def start(self) -> None:
        """Starts polling (does nothing if already running). Every start
        gets its own stop flag, so a thread still finishing after a stop()
        never runs another tick."""
        with self.lock:
            if self.running:
                return
            stop = threading.Event()
            self._stop = stop
            if self.threaded:
                self._thread = threading.Thread(
                    target=self._run, args=(stop,), name="netsentry-live-poller", daemon=True
                )
                self._thread.start()
        logger.debug("Live stream poller started")

    def stop(self, join_timeout: Optional[float] = None) -> None:
        """Stops polling and forgets the cursor, so the next start() begins
        at the then-current maximum instead of sending everything written
        while nobody was watching (a client resuming with Last-Event-ID
        gets its gap from its own replay). With join_timeout, waits that
        long for the thread to finish (never when called from the poller
        thread itself)."""
        with self.lock:
            stop, thread = self._stop, self._thread
            if stop is not None:
                stop.set()
            self._thread = None
            self.cursor = None
        if join_timeout is not None and thread is not None and thread is not threading.current_thread():
            thread.join(join_timeout)
        logger.debug("Live stream poller stopped")

    def _run(self, stop: threading.Event) -> None:
        while not stop.wait(self.interval_seconds):
            try:
                self.tick(stop)
            except Exception:  # noqa: BLE001 - the poller thread must survive anything
                logger.exception("Live stream poller tick failed")

    def _read(self, cursor: int) -> Optional[ReadResult]:
        """(batch, backlog counts or None), or None if the database
        couldn't be read this time."""
        try:
            batch = self.tail.events_after(cursor, self.batch_size)
            backlog: Optional[Dict[str, int]] = None
            last_id = batch.last_id
            if last_id is not None and len(batch.rows) >= self.batch_size and batch.max_id > last_id:
                backlog = self.tail.type_counts_between(last_id, batch.max_id)
        except sqlite3.Error as exc:
            self.errors += 1
            self.last_error = str(exc)
            if not self._failing:
                logger.warning("Live stream: couldn't read new events (%s); retrying on the next poll", exc)
            self._failing = True
            return None
        if self._failing:
            logger.info("Live stream: reading new events works again")
        self._failing = False
        return batch, backlog

    def tick(self, stop: Optional[threading.Event] = None) -> None:
        """One poll: read, then fan out under the lock."""
        with self._tick_lock:
            try:
                cursor = self.prime()
            except sqlite3.Error as exc:
                self.errors += 1
                self.last_error = str(exc)
                return
            result = self._read(cursor)
            if result is None:
                return
            batch, backlog = result
            incidents = self._read_incidents()
            now = self.clock()
            with self.lock:
                if (stop is not None and stop.is_set()) or self.cursor != cursor:
                    return
                self.ticks += 1
                self._fan_out(cursor, batch, backlog, now)
                if incidents is not None:
                    self._fan_out_incidents(*incidents)

    def _read_incidents(self) -> Optional[Tuple[ChangedIncidents, Dict[str, int]]]:
        """What changed since the last poll; None if there is nothing to
        read or the database is busy (the next poll asks again)."""
        if not self.incidents or self._incident_cursor is None:
            return None
        try:
            return self.tail.incident_changes(self._incident_cursor[0], INCIDENT_BATCH)
        except sqlite3.Error as exc:
            self.errors += 1
            self.last_error = str(exc)
            return None

    def _fan_out_incidents(self, changes: ChangedIncidents, summary: Dict[str, int]) -> None:
        if self._incident_cursor is None:
            return
        revision, known_id = self._incident_cursor
        subscribers = self.registry.snapshot()
        for _, incident in changes.rows:
            change = "closed" if incident.status == "closed" else "updated"
            if change == "updated" and (incident.id or 0) > known_id:
                change = "opened"
            payload = incident_payload(incident, change, summary)
            for subscriber in subscribers:
                subscriber.put(Outgoing(EVENT_INCIDENT, payload))
        known_id = max([known_id, *((incident.id or 0) for _, incident in changes.rows)])
        if changes.rows:
            revision = changes.rows[-1][0]
        # a lower maximum means a rebuild or a restored database
        self._incident_cursor = (min(revision, changes.max_revision), known_id)

    def _fan_out(self, cursor: int, batch: EventBatch, backlog: Optional[Dict[str, int]], now: float) -> None:
        subscribers = self.registry.snapshot()
        if batch.max_id < cursor:
            logger.info(
                "Live stream: the events table's highest id went from %d to %d (database reset or "
                "restored); resyncing open streams",
                cursor,
                batch.max_id,
            )
            self.cursor = batch.max_id
            for subscriber in subscribers:
                subscriber.cursor = batch.max_id
                subscriber.put(self.make_resync(batch.max_id))
            return
        for event, intel in batch.rows:
            if event.id is None:
                continue
            payload = event_payload(event, intel)
            for subscriber in subscribers:
                if event.id > subscriber.cursor:
                    subscriber.deliver(event.event_type, event.id, payload, now)
        new_cursor = batch.last_id if batch.last_id is not None else cursor
        if backlog is not None:
            for subscriber in subscribers:
                if batch.max_id > subscriber.cursor:
                    subscriber.suppress(backlog, batch.max_id, now)
            new_cursor = batch.max_id
        self.cursor = new_cursor
        for subscriber in subscribers:
            subscriber.flush(now)
