"""The incident tables (src/database.py), on new and existing databases."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from src.database import Database

# the events table as every earlier version created it
OLD_SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL
);
"""


def _tables(conn: sqlite3.Connection) -> set:
    return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _indexes(conn: sqlite3.Connection) -> set:
    return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}


def test_a_new_database_has_the_incident_tables() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        assert {"incidents", "incident_events", "incident_audit", "incident_lease"} <= _tables(conn)
        assert {
            "idx_incidents_actor_key",
            "idx_incidents_status",
            "idx_incidents_severity",
            "idx_incidents_last_seen",
        } <= _indexes(conn)


def test_an_existing_database_keeps_its_events(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(OLD_SCHEMA)
    conn.execute(
        "INSERT INTO events (timestamp, source_ip, event_type, details) VALUES (?, ?, ?, ?)",
        ("2026-01-01T00:00:00+00:00", "192.0.2.1", "PORT_SCAN", "old event"),
    )
    conn.commit()
    before = conn.execute("PRAGMA table_info(events)").fetchall()
    conn.close()

    database = Database(path)
    events = database.get_events()
    assert [(e.id, e.source_ip, e.details) for e in events] == [(1, "192.0.2.1", "old event")]
    with database.transaction() as conn:
        assert [tuple(row) for row in conn.execute("PRAGMA table_info(events)")] == before
        assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0
    database.close()
    # opening it again changes nothing
    database = Database(path)
    assert len(database.get_events()) == 1
    database.close()


def test_status_values_are_checked() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        try:
            conn.execute(
                "INSERT INTO incidents (actor_key, status, severity, max_event_severity, stages, "
                "first_event_id, first_seen, last_seen, fingerprint) "
                "VALUES ('ip:1', 'deleted', 'low', 'low', '', 1, 'a', 'a', 'f')"
            )
        except sqlite3.IntegrityError:
            pass
        else:  # pragma: no cover - the CHECK constraint must refuse it
            raise AssertionError("an unknown status was stored")
