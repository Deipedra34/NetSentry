"""Recomputing every incident from the events table
(docs/incidents-design.md "Rebuild")."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, Iterator, Tuple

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
    # incidents that got their analyst status, note and audit log back
    kept: int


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


def _analyst_state(conn: sqlite3.Connection) -> Dict[str, Tuple[int, str, str]]:
    """fingerprint -> (id, analyst status, note) of incidents an analyst
    has worked on."""
    rows = conn.execute(
        "SELECT id, fingerprint, analyst_status, note FROM incidents WHERE analyst_status != 'new' OR note != '' "
        "OR CAST(id AS TEXT) IN (SELECT target FROM incident_audit)"
    )
    return {row["fingerprint"]: (row["id"], row["analyst_status"], row["note"]) for row in rows}


def _restore_analyst_state(conn: sqlite3.Connection, state: Dict[str, Tuple[int, str, str]]) -> int:
    """Gives incidents with a known fingerprint their analyst status and
    note back and points their audit entries at the new id."""
    kept = 0
    for fingerprint, (old_id, status, note) in state.items():
        row = conn.execute("SELECT id FROM incidents WHERE fingerprint = ?", (fingerprint,)).fetchone()
        if row is None:
            continue
        store.set_analyst_status(conn, row["id"], status)
        store.set_note(conn, row["id"], note)
        # ids are never reused, so an old id can't be another new one
        conn.execute("UPDATE incident_audit SET target = ? WHERE target = ?", (str(row["id"]), str(old_id)))
        kept += 1
    return kept


def rebuild_incidents(database: Database, config: Config, now: datetime) -> RebuildResult:
    """Deletes all incidents and correlates every stored event again, with
    the code the live path uses; what analysts wrote is carried over to
    the incidents with the same actor and first event. All in one transaction: a failure leaves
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
            analyst = _analyst_state(conn)
            store.delete_all(conn)
            correlator.load_in(conn)
            for event in _stored_events(conn):
                correlator.process_in(conn, event)
                count += 1
            correlator.close_idle_in(conn, now)
            kept = _restore_analyst_state(conn, analyst)
            if config.incidents.keep_days > 0:
                store.prune_closed(conn, now - timedelta(days=config.incidents.keep_days))
            total = store.list_incidents(conn, limit=1)[1]
        return RebuildResult(events=count, incidents=total, kept=kept)
    finally:
        lease.release()
