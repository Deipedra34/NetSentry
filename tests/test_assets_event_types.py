"""The two inventory event types wherever event types are listed."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.incidents.stages import BUILTIN_STAGES
from src.notifications import event_level, is_critical_type
from src.siem.normalize import event_name
from src.web import EVENT_TYPES

DASHBOARD = Path(__file__).parents[1] / "src" / "templates" / "dashboard.html"


@pytest.mark.parametrize("event_type, name, level, stage", [
    ("NEW_DEVICE", "New device", "medium", "other"),
    ("MAC_FLOODING", "MAC flooding", "high", "network_manipulation"),
])
def test_known_everywhere(event_type: str, name: str, level: str, stage: str) -> None:
    assert event_type in EVENT_TYPES and is_critical_type(event_type)
    assert event_name(event_type) == name
    assert event_level(event_type) == level
    assert BUILTIN_STAGES[event_type] == stage
    html = DASHBOARD.read_text(encoding="utf-8")
    assert f".badge.{event_type} " in html
    assert html.count(f"{event_type}: ") == 2  # its color and its label


def test_only_a_new_device_has_a_configurable_severity() -> None:
    assert event_level("NEW_DEVICE", "critical") == "critical"
    assert event_level("NEW_DEVICE", "nonsense") == "medium"
    assert event_level("MAC_FLOODING", "low") == "high"
