"""Tests for the SIEM severity of plugin events."""

from __future__ import annotations

from typing import Iterator

import pytest

from src.database import Event
from src.plugins import registry
from src.plugins.validation import validate_event_types
from src.siem.normalize import normalize_event
from src.siem.severity import event_severity

DECLARED = {"hit": {"label": "Hit", "default_severity": "high"}}


@pytest.fixture(autouse=True)
def _types() -> Iterator[None]:
    registry.clear()
    registry.register(validate_event_types("plain_one", DECLARED).values(), critical=False)
    registry.register(validate_event_types("loud_one", DECLARED).values(), critical=True)
    yield
    registry.clear()


def test_non_critical_plugin_events_are_low() -> None:
    assert event_severity("plugin_plain_one_hit") == "low"
    assert event_severity("plugin_plain_one_hit", "critical") == "low"


def test_critical_plugin_events_use_their_severity() -> None:
    assert event_severity("plugin_loud_one_hit") == "high"
    assert event_severity("plugin_loud_one_hit", "critical") == "critical"


def test_built_in_severities_are_unchanged() -> None:
    assert event_severity("SYN_FLOOD") == "critical"
    assert event_severity("SYN_FLOOD", "low") == "critical"
    assert event_severity("ICMP_OVERSIZED") == "low"


def test_normalized_records_carry_the_plugin_level() -> None:
    event = Event(event_type="plugin_loud_one_hit", source_ip="203.0.113.5", details="x", severity="critical")
    record = normalize_event(event)
    assert record["severity"] == "critical" and record["severity_score"] == 100
    plain = normalize_event(Event(event_type="plugin_plain_one_hit", source_ip="203.0.113.5", details="x"))
    assert plain["severity"] == "low"
