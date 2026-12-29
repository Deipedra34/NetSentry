"""Recomputing every incident from the events table
(docs/incidents-design.md "Rebuild")."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterator

from src.config import Config
from src.database import Database, Event
from src.incidents import store
from src.incidents.correlator import Correlator
from src.incidents.lease import CorrelatorLease

BATCH_SIZE = 1000


class RebuildRefused(RuntimeError):
    """Another process is correlating into this database."""


@dataclass(frozen=True)
class RebuildResult:
    events: int
    incidents: int


def _stored_events(conn: sqlite3.Connection) -> Iterator[Event]:
    """Every event in the order it was stored, a batch at a time."""
    last_id = 0
    while True:
        rows = conn.execute(
            "SELECT id, timestamp, source_ip, event_type, details FROM events WHERE id > ? ORDER BY id LIMIT ?",
            (last_id, BATCH_SIZE),
        ).fetchall()
        if not rows:
            return
        for row in rows:
            yield Event(id=row["id"], timestamp=datetime.fromisoformat(row["timestamp"]), source_ip=row["source_ip"],
                        event_type=row["event_type"], details=row["details"])
        last_id = rows[-1]["id"]


def rebuild_incidents(database: Database, config: Config, now: datetime) -> RebuildResult:
    """Deletes all incidents and correlates every stored event again, with
    the code the live path uses. All in one transaction: a failure leaves
    the old incidents in place. Raises RebuildRefused while another
    process holds the correlator lease."""
    lease = CorrelatorLease(database)
    if not lease.acquire(now):
        raise RebuildRefused("another NetSentry is correlating incidents into this database; stop it first")
    try:
        correlator = Correlator(
            database, config.incidents, prefix_length=config.ipv6.aggregate_prefix_length, whitelist=config.whitelist
        )
        count = 0
        with database.transaction() as conn:
            store.delete_all(conn)
            correlator.load_in(conn)
            for event in _stored_events(conn):
                correlator.process_in(conn, event)
                count += 1
            correlator.close_idle_in(conn, now)
            if config.incidents.keep_days > 0:
                store.prune_closed(conn, now - timedelta(days=config.incidents.keep_days))
            total = store.list_incidents(conn, limit=1)[1]
        return RebuildResult(events=count, incidents=total)
    finally:
        lease.release()
