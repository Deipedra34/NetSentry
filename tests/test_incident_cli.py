"""The incident commands of main.py (src/incidents/cli.py)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import pytest

import main
from src.database import Database, Event
from src.incidents import store
from src.incidents.lease import CorrelatorLease
from src.incidents.scoring import Score
from tests.incident_helpers import at, incident, log


@pytest.fixture()
def config_file(tmp_path: Path) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(f"database:\n  path: '{(tmp_path / 'netsentry.db').as_posix()}'\n", encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def no_capture() -> Iterator[None]:
    with patch("main.NetworkSniffer") as sniffer, patch("main.setup_logging"):
        yield
        sniffer.assert_not_called()


def run(config_file: Path, *args: str) -> int:
    return main.main(["-c", str(config_file), *args])


def database(config_file: Path) -> Database:
    return Database(config_file.parent / "netsentry.db")


@pytest.fixture()
def filled(config_file: Path) -> Path:
    """Two incidents: #1 open and critical, #2 closed and low."""
    with database(config_file) as db, db.transaction() as conn:
        store.insert_incident(conn, incident(actor_key="ip:203.0.113.5", score=Score(base=75), last_seen=at(60)))
        store.insert_incident(conn, incident(actor_key="ip:203.0.113.6", score=Score(base=10), status="closed",
                                             closed_at=at(100)))
    return config_file


def test_list(filled: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(filled, "--list-incidents") == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("#1") and "critical" in lines[0] and "host 203.0.113.5" in lines[0]


def test_list_filters(filled: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(filled, "--list-incidents", "--status", "closed") == 0
    assert "203.0.113.6" in (out := capsys.readouterr().out) and "203.0.113.5" not in out
    assert run(filled, "--list-incidents", "--severity", "critical") == 0
    assert "203.0.113.5" in (out := capsys.readouterr().out) and "203.0.113.6" not in out
    assert run(filled, "--list-incidents", "--severity", "high") == 0
    assert "No incidents." in capsys.readouterr().out


def test_list_limit(filled: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(filled, "--list-incidents", "--limit", "1") == 0
    assert "1 more" in capsys.readouterr().out
    assert run(filled, "--list-incidents", "--limit", "0") == 1
    assert "--limit must be" in capsys.readouterr().err


def test_filters_without_the_list_are_an_error(config_file: Path) -> None:
    assert run(config_file, "--status", "open") == 1


def test_an_unknown_status_is_a_usage_error(config_file: Path) -> None:
    with pytest.raises(SystemExit) as exit_info:
        run(config_file, "--list-incidents", "--status", "deleted")
    assert exit_info.value.code == 2


def test_show(config_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with database(config_file) as db:
        events = [log(db, "PORT_SCAN", "203.0.113.5", i, "20 ports\x1b[2J" if i == 0 else "x") for i in range(25)]
        with db.transaction() as conn:
            item = store.insert_incident(conn, incident(
                actor_key="ip:203.0.113.5", score=Score(base=55, volume=8), event_count=25, note="line 1\nline 2",
                status="closed", closed_at=at(500),
            ))
            for event in events:
                store.attach_event(conn, item.id, event.id, "reconnaissance")
            store.insert_incident(conn, incident(actor_key="ip:10.0.0.5", pivot_from=item.id))
            store.add_audit(conn, store.IncidentAuditEntry(at(9), "alice", "set_note", "1", "13 characters", "ok"))
    assert run(config_file, "--show-incident", "1") == 0
    out = capsys.readouterr().out
    for text in ("Reconnaissance by host 203.0.113.5", "score 63/100", "base 55", "Closed:", "Led to:    incident #2",
                 "25 linked", "... 5 more", "    line 2", "alice  set_note"):
        assert text in out
    # terminal control sequences from event text never reach the terminal
    assert "\x1b" not in out
    assert run(config_file, "--show-incident", "2") == 0
    assert "Follows:   incident #1" in capsys.readouterr().out


def test_show_an_unknown_incident(config_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(config_file, "--show-incident", "0") == 1
    assert "there is no incident 0" in capsys.readouterr().err


def test_set_status(filled: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(filled, "--set-incident-status", "1", "resolved") == 0
    assert "Incident #1 is now resolved." in capsys.readouterr().out
    with database(filled) as db:
        assert store.IncidentStore(db).get(1).analyst_status == "resolved"
        assert [entry.actor for entry in store.IncidentStore(db).audit(1)] == ["cli"]


@pytest.mark.parametrize(
    "number, status, message",
    [("1", "closed", "must be one of"), ("99", "resolved", "no incident 99"), ("x", "resolved", "not an incident id"),
     ("-1", "resolved", "not an incident id")],
)
def test_set_status_errors(
    filled: Path, capsys: pytest.CaptureFixture[str], number: str, status: str, message: str
) -> None:
    assert run(filled, "--set-incident-status", number, status) == 1
    assert message in capsys.readouterr().err


def test_rebuild(config_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with database(config_file) as db:
        db.log_event(Event(event_type="PORT_SCAN", source_ip="203.0.113.5", details="x"))
        db.log_event(Event(event_type="PORT_SCAN", source_ip="203.0.113.5", details="x"))
    assert run(config_file, "--rebuild-incidents") == 0
    assert "Rebuilt 1 incident(s) from 2 event(s)" in capsys.readouterr().out


def test_rebuild_is_refused_while_netsentry_runs(config_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with database(config_file) as db:
        CorrelatorLease(db).acquire(datetime.now(timezone.utc))
        assert run(config_file, "--rebuild-incidents") == 1
    assert "stop it first" in capsys.readouterr().err


def test_rebuild_loads_the_plugins_it_needs(config_file: Path) -> None:
    config_file.write_text(config_file.read_text() + "plugins:\n  enabled: true\n", encoding="utf-8")
    with patch("src.plugins.host.build_plugin_host") as build:
        assert run(config_file, "--rebuild-incidents") == 0
    build.return_value.teardown.assert_called_once()
