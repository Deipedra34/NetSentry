"""Tests for the live stream's event tail queries (src/database.py) and its
read-only tail reader (src/live_stream/tail.py)."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, List

import pytest

from src.database import Database, Event, ThreatIntelResult
from src.live_stream.tail import TailReader


def _log(db: Database, count: int, event_type: str = "PORT_SCAN", source_ip: str = "10.0.0.1") -> List[int]:
    ids = []
    for i in range(count):
        event = db.log_event(Event(event_type=event_type, source_ip=source_ip, details=f"event {i}"))
        assert event.id is not None
        ids.append(event.id)
    return ids


@pytest.fixture()
def file_db(tmp_path: Path) -> Any:
    db = Database(tmp_path / "events.db")
    yield db
    db.close()


def test_tail_of_an_empty_table(in_memory_db: Database) -> None:
    batch = in_memory_db.events_after(0, 100)
    assert batch.rows == []
    assert batch.max_id == 0
    assert batch.last_id is None


def test_tail_returns_only_newer_events_oldest_first(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 5)
    batch = in_memory_db.events_after(ids[1], 100)
    assert [event.id for event, _ in batch.rows] == ids[2:]
    assert batch.max_id == ids[-1]
    assert batch.last_id == ids[-1]


def test_tail_with_nothing_new_still_reports_the_max_id(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 3)
    batch = in_memory_db.events_after(ids[-1], 100)
    assert batch.rows == []
    assert batch.max_id == ids[-1]


def test_tail_batch_limit_keeps_the_oldest(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 10)
    batch = in_memory_db.events_after(0, 3)
    assert [event.id for event, _ in batch.rows] == ids[:3]
    assert batch.max_id == ids[-1]


def test_tail_upper_bound(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 6)
    batch = in_memory_db.events_after(ids[0], 100, up_to_id=ids[3])
    assert [event.id for event, _ in batch.rows] == ids[1:4]


def test_tail_with_a_zero_or_negative_limit_is_empty(in_memory_db: Database) -> None:
    _log(in_memory_db, 2)
    assert in_memory_db.events_after(0, 0).rows == []
    assert in_memory_db.events_after(0, -5).rows == []


def test_tail_rows_carry_the_event_fields_and_threat_intel(in_memory_db: Database) -> None:
    in_memory_db.log_event(Event(event_type="SYN_FLOOD", source_ip="203.0.113.9", details="flood"))
    in_memory_db.log_event(Event(event_type="PORT_SCAN", source_ip="198.51.100.4", details="scan"))
    in_memory_db.save_threat_intel(ThreatIntelResult(source_ip="203.0.113.9", abuseipdb_score=97))
    batch = in_memory_db.events_after(0, 10)
    (first, first_intel), (second, second_intel) = batch.rows
    assert (first.event_type, first.source_ip, first.details) == ("SYN_FLOOD", "203.0.113.9", "flood")
    assert first_intel is not None and first_intel.abuseipdb_score == 97
    assert second_intel is None
    # same shape the events API builds from the shared connection
    assert first.to_dict() == in_memory_db.get_events(limit=10)[1].to_dict()


def test_latest_events_keeps_the_newest_returned_oldest_first(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 10)
    batch = in_memory_db.latest_events(ids[7], 3)
    assert [event.id for event, _ in batch.rows] == ids[5:8]
    assert batch.max_id == ids[-1]


def test_latest_events_respects_the_lower_bound(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 5)
    batch = in_memory_db.latest_events(ids[-1], 100, after_id=ids[2])
    assert [event.id for event, _ in batch.rows] == ids[3:]


def test_type_counts_between(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 3, "PORT_SCAN") + _log(in_memory_db, 2, "SYN_FLOOD")
    assert in_memory_db.event_type_counts_between(ids[0], ids[-1]) == {"PORT_SCAN": 2, "SYN_FLOOD": 2}
    assert in_memory_db.event_type_counts_between(ids[-1], ids[-1]) == {}


def test_reader_uses_the_shared_connection_for_in_memory_databases(in_memory_db: Database) -> None:
    ids = _log(in_memory_db, 3)
    reader = TailReader(in_memory_db)
    assert reader.uses_shared_connection
    assert [event.id for event, _ in reader.events_after(0, 10).rows] == ids
    assert [event.id for event, _ in reader.latest_events(ids[-1], 1).rows] == ids[-1:]
    assert reader.type_counts_between(0, ids[-1]) == {"PORT_SCAN": 3}
    assert reader.wal_enabled is None


def test_reader_opens_a_short_lived_read_only_connection(file_db: Database) -> None:
    ids = _log(file_db, 4)
    opened: List[sqlite3.Connection] = []

    def connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        conn = sqlite3.connect(*args, **kwargs)
        opened.append(conn)
        return conn

    reader = TailReader(file_db, connect=connect)
    assert not reader.uses_shared_connection
    batch = reader.events_after(ids[0], 10)
    assert [event.id for event, _ in batch.rows] == ids[1:]
    assert len(opened) == 1
    # closed again after the read
    with pytest.raises(sqlite3.ProgrammingError):
        opened[0].execute("SELECT 1")
    assert [event.id for event, _ in reader.latest_events(ids[-1], 2).rows] == ids[2:]
    assert reader.type_counts_between(0, ids[-1]) == {"PORT_SCAN": 4}
    assert len(opened) == 3


def test_reader_connection_cannot_write(file_db: Database) -> None:
    reader = TailReader(file_db)
    conn = reader._open()
    try:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM events")
    finally:
        conn.close()


def test_reader_reports_wal_mode(tmp_path: Path) -> None:
    path = tmp_path / "wal.db"
    db = Database(path)
    _log(db, 1)
    reader = TailReader(db)
    reader.events_after(0, 10)
    assert reader.wal_enabled is False
    db.close()

    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode = WAL")
    raw.close()
    wal_db = Database(path)
    wal_reader = TailReader(wal_db)
    wal_reader.events_after(0, 10)
    assert wal_reader.wal_enabled is True
    wal_db.close()


def test_reader_does_not_change_the_journal_mode(file_db: Database) -> None:
    TailReader(file_db).events_after(0, 10)
    with closing(sqlite3.connect(file_db.path)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"


def test_locked_database_raises_for_the_caller_to_retry(file_db: Database) -> None:
    _log(file_db, 1)
    blocker = sqlite3.connect(file_db.path, timeout=0)
    blocker.execute("BEGIN EXCLUSIVE")
    try:
        reader = TailReader(file_db, busy_timeout_ms=0)
        with pytest.raises(sqlite3.OperationalError):
            reader.events_after(0, 10)
    finally:
        blocker.rollback()
        blocker.close()
    assert len(TailReader(file_db, busy_timeout_ms=0).events_after(0, 10).rows) == 1


def test_reader_handles_paths_with_uri_special_characters(tmp_path: Path) -> None:
    # characters a file: URI must escape; "?" can't be in a Windows file name
    name = "odd name #1 %41&.db" if os.name == "nt" else "odd name #1 %41&?.db"
    db = Database(tmp_path / name)
    _log(db, 2)
    assert len(TailReader(db).events_after(0, 10).rows) == 2
    db.close()
