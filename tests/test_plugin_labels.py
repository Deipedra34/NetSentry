"""Tests for plugin event type labels in SIEM records and chat alerts."""

from __future__ import annotations

from typing import Iterator

import pytest

from src.database import Event
from src.plugins import registry
from src.plugins.validation import validate_event_types
from src.siem.cef import format_cef
from src.siem.formatting import FormatSettings
from src.siem.normalize import event_name, normalize_event
from src.webhooks.alert import event_title


@pytest.fixture(autouse=True)
def _types() -> Iterator[None]:
    registry.clear()
    declared = {"connection_attempt": {"label": "Telnet | connection = attempt", "default_severity": "medium"}}
    registry.register(validate_event_types("telnet_watch", declared).values())
    yield
    registry.clear()


def test_registered_plugin_types_use_their_label() -> None:
    assert event_name("plugin_telnet_watch_connection_attempt") == "Telnet | connection = attempt"
    assert event_title("plugin_telnet_watch_connection_attempt") == "Telnet | connection = attempt"


def test_unloaded_plugin_types_get_a_name_from_the_type() -> None:
    assert event_name("plugin_gone_login_burst") == "Plugin gone login burst"


def test_built_in_names_are_unchanged() -> None:
    assert event_name("PORT_SCAN") == "Port scan"
    assert event_name("DNS_TUNNEL") == "DNS tunnel"


def test_cef_escapes_the_label() -> None:
    event = Event(event_type="plugin_telnet_watch_connection_attempt", source_ip="203.0.113.5", details="x")
    line = format_cef(normalize_event(event), FormatSettings()).decode()
    assert "Telnet \\| connection = attempt" in line
