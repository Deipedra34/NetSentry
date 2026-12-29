"""The incident commands of main.py (src/incidents/cli.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import pytest

import main
from src.database import Database
from src.incidents import store
from src.incidents.scoring import Score
from tests.incident_helpers import at, incident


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
