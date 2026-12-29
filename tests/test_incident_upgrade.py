"""Upgrading a database from before incidents: nothing happens to its
events, and one rebuild gives them their incidents."""

from __future__ import annotations

from pathlib import Path

import pytest

import main
from src.database import Database
from src.incidents.store import IncidentStore
from tests.incident_helpers import correlator, feed, log

INCIDENT_TABLES = ("incident_events", "incident_audit", "incident_lease", "incidents")


def _old_database(path: Path) -> None:
    """A database as 3.7.0 left it: events, and none of the new tables."""
    database = Database(path)
    log(database, "PORT_SCAN", "203.0.113.9", 0, "20 ports in 10s")
    log(database, "BRUTE_FORCE", "203.0.113.9", 60, "5 connection attempts to 192.0.2.20:22")
    # floods named no target then
    log(database, "SYN_FLOOD", "198.51.100.7", 90, "150 SYN packets in 10s")
    with database.transaction() as conn:
        for table in INCIDENT_TABLES:
            conn.execute(f"DROP TABLE {table}")
    database.close()


def test_old_events_get_incidents_from_one_rebuild(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "netsentry.db"
    _old_database(path)
    config = tmp_path / "config.yaml"
    config.write_text(f"database: {{path: {path.as_posix()}}}\nincidents: {{keep_days: 0}}\n", encoding="utf-8")
    # it would configure the logger for every test after this one
    monkeypatch.setattr(main, "setup_logging", lambda **settings: None)
    monkeypatch.setattr("sys.argv", ["main.py", "-c", str(config), "--rebuild-incidents"])
    assert main.main() == 0
    assert "Rebuilt 2 incident(s) from 3 event(s)" in capsys.readouterr().out

    database = Database(path)
    items, _ = IncidentStore(database).list()
    assert {item.actor_key: (item.event_count, item.status) for item in items} == {
        "ip:203.0.113.9": (2, "closed"), "ip:198.51.100.7": (1, "closed")}
    assert [event.details for event in database.get_events()][-1] == "20 ports in 10s"
    database.close()


def test_new_events_correlate_without_a_rebuild(tmp_path: Path) -> None:
    path = tmp_path / "netsentry.db"
    _old_database(path)
    database = Database(path)
    changes = feed(correlator(database), "PING_SWEEP", "203.0.113.9", 120)
    assert [(change.kind, change.incident.event_count) for change in changes] == [("opened", 1)]
    assert database.count_events() == 4
    database.close()
