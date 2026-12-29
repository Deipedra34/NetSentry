"""The PDF report's Incidents section (src/reports/)."""

from __future__ import annotations

from datetime import date, timezone
from typing import Any

import pytest
from reportlab import rl_config

from src.database import Database
from src.incidents import store
from src.incidents.scoring import Score
from src.reports import daily_period, report_bytes
from src.reports.data import MAX_INCIDENTS, collect_report_data
from src.reports.pdf import build_story
from tests.incident_helpers import at, incident
from tests.test_report_pdf import _texts

PERIOD = daily_period(date(2026, 1, 1), timezone.utc)


def _database(*items: Any) -> Database:
    database = Database(":memory:")
    with database.transaction() as conn:
        for item in items:
            store.insert_incident(conn, item)
    return database


def test_the_section_lists_the_periods_incidents_by_score() -> None:
    day = 86400
    database = _database(
        incident(score=Score(base=30), last_seen=at(10)),
        incident(score=Score(base=75), first_seen=at(-2 * day), last_seen=at(10)),
        incident(score=Score(base=75), first_seen=at(-2 * day), last_seen=at(-day)),
        incident(score=Score(base=75), analyst_status="false_positive"),
    )
    data = collect_report_data(database, PERIOD)
    assert [item.id for item in data.incidents] == [2, 1]
    texts = " ".join(_texts(build_story(data)))
    assert "Incidents" in texts
    assert "#2 Reconnaissance by host 192.0.2.1" in texts
    assert "The 2 highest-scoring of 2 incidents" in texts


def test_without_incidents_there_is_no_section() -> None:
    assert "Incidents" not in _texts(build_story(collect_report_data(Database(":memory:"), PERIOD)))


def test_long_lists_are_cut() -> None:
    data = collect_report_data(_database(*[incident() for _ in range(40)]), PERIOD)
    assert (len(data.incidents), data.total_incidents) == (MAX_INCIDENTS, 40)


def test_the_pdf_escapes_text_and_leaves_out_the_note(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    # no real actor key can hold markup; the report would survive one
    pdf = report_bytes(_database(incident(actor_key="ip:<b>&x", note="private remark")), PERIOD)
    assert pdf.startswith(b"%PDF")
    assert b"private remark" not in pdf
