"""Tests for plugin events in the PDF reports."""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterator

import pytest

from src.database import Database, Event
from src.plugins import registry
from src.plugins.validation import validate_event_types
from src.reports import daily_period, report_bytes
from src.reports.data import critical_types
from src.reports.generator import build_report_data
from src.reports.pdf import build_story
from tests.test_report_pdf import _texts

PERIOD = daily_period(date(2026, 11, 11), timezone.utc)
AT = datetime(2026, 11, 11, 12, 0, tzinfo=timezone.utc)
HOSTILE = '<font color="red">boom</font> & <b>bold</b>'


@pytest.fixture(autouse=True)
def _types() -> Iterator[None]:
    registry.clear()
    declared = {"hit": {"label": "Login <burst>", "default_severity": "high"}}
    registry.register(validate_event_types("loud_one", declared).values(), critical=True)
    registry.register(validate_event_types("plain_one", declared).values())
    yield
    registry.clear()


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "events.db")
    for event_type in ("plugin_loud_one_hit", "plugin_plain_one_hit", "plugin_gone_hit"):
        database.log_event(Event(event_type=event_type, source_ip="203.0.113.5", details=HOSTILE, timestamp=AT))
    yield database
    database.close()


def test_critical_plugin_types_count_as_critical() -> None:
    types = critical_types()
    assert "plugin_loud_one_hit" in types and "SYN_FLOOD" in types
    assert "plugin_plain_one_hit" not in types


def test_report_figures_include_plugin_events(db: Database) -> None:
    data = build_report_data(db, PERIOD, generated_at=AT)
    assert data.by_type["plugin_loud_one_hit"] == 1
    assert data.by_type["plugin_gone_hit"] == 1  # a plugin no longer loaded still counts
    assert data.summary.total_events == 3
    assert data.summary.critical_events == 1
    assert [e.event_type for e in data.notable_events][0] == "plugin_loud_one_hit"


def test_plugin_types_are_labeled_and_details_escaped(db: Database) -> None:
    story = build_story(build_report_data(db, PERIOD, generated_at=AT))
    texts = " ".join(_texts(story))
    # cell text goes through the report's escaping: shown, never parsed as markup
    assert "Login &lt;burst&gt; (plugin_loud_one_hit)" in texts
    assert "plugin_gone_hit" in texts
    assert "&lt;font" in texts
    assert '<font color="red">' not in texts and "<burst>" not in texts


def test_the_report_still_renders(db: Database) -> None:
    assert report_bytes(db, PERIOD, generated_at=AT).startswith(b"%PDF-")
