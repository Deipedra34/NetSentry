"""Reads new events for the live stream without getting in the capture
side's way: every read opens its own short-lived, read-only SQLite
connection with a busy timeout and closes it again, so nothing is held
between polls and the way the engine writes is never changed."""

from __future__ import annotations

import logging
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple, TypeVar

from src.database import (
    Database,
    EventBatch,
    query_events_after,
    query_latest_events,
    query_type_counts_between,
)
from src.incidents.store import ChangedIncidents, changed_after, summary_counts

logger = logging.getLogger("netsentry.live_stream")

# how long one read waits for a writer's lock before giving up; the poller
# just tries again on its next tick
DEFAULT_BUSY_TIMEOUT_MS = 2000

T = TypeVar("T")


def _is_in_memory(path: str) -> bool:
    return path in ("", ":memory:")


class TailReader:
    """The live stream's view of the events table.

    For a database file, each call opens a read-only connection (SQLite's
    `mode=ro` URI plus `PRAGMA query_only`), runs one query and closes the
    connection. An in-memory database can't be opened twice, so for one
    (the test suite's) the reads go through the Database's own locked
    connection instead. sqlite3.Error (e.g. "database is locked") is left
    to the caller, which retries later. connect is injectable for tests.
    """

    def __init__(
        self,
        database: Database,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
        connect: Callable[..., sqlite3.Connection] = sqlite3.connect,
    ) -> None:
        self._database = database
        self._path = database.path
        self._connect = connect
        self.busy_timeout_ms = max(0, int(busy_timeout_ms))
        self.uses_shared_connection = _is_in_memory(self._path)
        # None until the first read has looked
        self._wal: Optional[bool] = None

    @property
    def wal_enabled(self) -> Optional[bool]:
        """Whether the database is in WAL mode (readers never wait for
        writers then), as seen by the first read; None before it."""
        return self._wal

    def _open(self) -> sqlite3.Connection:
        uri = Path(self._path).resolve().as_uri() + "?mode=ro"
        conn = self._connect(uri, uri=True, timeout=self.busy_timeout_ms / 1000)
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        conn.execute("PRAGMA query_only = 1")
        return conn

    def _check_wal(self, conn: sqlite3.Connection) -> None:
        if self._wal is not None:
            return
        row = conn.execute("PRAGMA journal_mode").fetchone()
        self._wal = bool(row) and str(row[0]).lower() == "wal"
        if not self._wal:
            logger.info(
                "Live stream: the database isn't in WAL mode, so a poll may briefly wait "
                "for the capture side's writes (it retries on the next tick if locked)."
            )

    def _read(self, query: Callable[[sqlite3.Connection], T]) -> T:
        with closing(self._open()) as conn:
            self._check_wal(conn)
            return query(conn)

    def events_after(self, after_id: int, limit: int, up_to_id: Optional[int] = None) -> EventBatch:
        """The poller's tail read: see query_events_after()."""
        if self.uses_shared_connection:
            return self._database.events_after(after_id, limit, up_to_id)
        return self._read(lambda conn: query_events_after(conn, after_id, limit, up_to_id))

    def latest_events(self, up_to_id: int, limit: int, after_id: int = 0) -> EventBatch:
        """A new client's replay: see query_latest_events()."""
        if self.uses_shared_connection:
            return self._database.latest_events(up_to_id, limit, after_id)
        return self._read(lambda conn: query_latest_events(conn, up_to_id, limit, after_id))

    def type_counts_between(self, after_id: int, up_to_id: int) -> Dict[str, int]:
        """Counts for summarized events: see query_type_counts_between()."""
        if self.uses_shared_connection:
            return self._database.event_type_counts_between(after_id, up_to_id)
        return self._read(lambda conn: query_type_counts_between(conn, after_id, up_to_id))

    def incident_changes(self, after_revision: int, limit: int) -> Tuple[ChangedIncidents, Dict[str, int]]:
        """Incidents changed after a revision, and the open ones per
        severity."""

        def query(conn: sqlite3.Connection) -> Tuple[ChangedIncidents, Dict[str, int]]:
            conn.row_factory = sqlite3.Row
            return changed_after(conn, after_revision, limit), summary_counts(conn)

        if self.uses_shared_connection:
            with self._database.transaction() as conn:
                return query(conn)
        return self._read(query)
