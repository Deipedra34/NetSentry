"""The inventory tables are added to databases of older versions."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from src.database import Database

TABLES = {"assets", "asset_addresses", "asset_services", "asset_segments", "asset_audit"}


def tables(path: Path) -> set:
    with sqlite3.connect(path) as conn:
        return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def test_old_database_gains_the_tables_and_keeps_its_events(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
            "source_ip TEXT NOT NULL, event_type TEXT NOT NULL, details TEXT NOT NULL)"
        )
        conn.execute("INSERT INTO events (timestamp, source_ip, event_type, details) "
                     "VALUES ('2026-01-01T00:00:00+00:00', '192.0.2.1', 'PORT_SCAN', 'old')")
        schema = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'events'").fetchone()
    for _ in range(2):  # opening it again changes nothing
        with Database(path) as database:
            assert [event.details for event in database.get_events()] == ["old"]
    assert tables(path) >= TABLES
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT sql FROM sqlite_master WHERE name = 'events'").fetchone() == schema


def test_a_device_is_unique_per_segment_and_states_are_checked() -> None:
    insert = "INSERT INTO assets (segment, mac, first_seen, last_seen, state) VALUES (?, 'm', 't', 't', ?)"
    with Database(":memory:") as database:
        with database.transaction() as conn:
            conn.execute(insert, ("eth0", "unknown"))
            conn.execute(insert, ("eth1", "unknown"))
        for values in (("eth0", "unknown"), ("eth2", "deleted")):
            with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
                conn.execute(insert, values)
