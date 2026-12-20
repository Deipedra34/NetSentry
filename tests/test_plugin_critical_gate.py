"""Tests for the treat_as_critical opt-in: plugin events are not critical
unless their plugin is configured so."""

from __future__ import annotations

from typing import Iterator
from unittest.mock import MagicMock

import pytest

from src.config import Config
from src.database import Event
from src.notifications import NotificationDispatcher, event_level, is_critical_type
from src.pcap_export import PcapExporter
from src.plugins import registry
from src.plugins.validation import validate_event_types
from src.threat_intel import ThreatIntelLookup

DECLARED = {"hit": {"label": "Hit", "default_severity": "high"}}


@pytest.fixture(autouse=True)
def _types() -> Iterator[None]:
    registry.clear()
    registry.register(validate_event_types("plain_one", DECLARED).values(), critical=False)
    registry.register(validate_event_types("loud_one", DECLARED).values(), critical=True)
    yield
    registry.clear()


def _event(event_type: str, severity: str | None = None) -> Event:
    return Event(event_type=event_type, source_ip="203.0.113.5", details="x", severity=severity)


def test_plugin_events_are_not_critical_by_default() -> None:
    assert not is_critical_type("plugin_plain_one_hit")
    assert not is_critical_type("plugin_unloaded_hit")
    assert is_critical_type("plugin_loud_one_hit")
    assert is_critical_type("PORT_SCAN") and not is_critical_type("ICMP_OVERSIZED")


def test_levels_of_plugin_events() -> None:
    # not critical: "low", whatever the plugin declared or asked for
    assert event_level("plugin_plain_one_hit") == "low"
    assert event_level("plugin_plain_one_hit", "critical") == "low"
    # critical: the event's severity, else the declared default
    assert event_level("plugin_loud_one_hit") == "high"
    assert event_level("plugin_loud_one_hit", "critical") == "critical"
    assert event_level("plugin_loud_one_hit", "bogus") == "high"
    assert event_level("plugin_unloaded_hit") == "low"
    assert event_level("SYN_FLOOD") == "critical" and event_level("ICMP_OVERSIZED") == "low"


def _dispatcher() -> NotificationDispatcher:
    config = Config()
    config.notifications.discord.enabled = True
    config.notifications.discord.webhook_url = "https://discord.example/webhook"
    dispatcher = NotificationDispatcher(config, background=False)
    dispatcher._send_discord = MagicMock()  # type: ignore[method-assign]
    return dispatcher


def test_notifications_only_for_critical_plugins() -> None:
    dispatcher = _dispatcher()
    dispatcher.notify(_event("plugin_plain_one_hit"))
    assert dispatcher._send_discord.call_count == 0  # type: ignore[attr-defined]
    dispatcher.notify(_event("plugin_loud_one_hit"))
    assert dispatcher._send_discord.call_count == 1  # type: ignore[attr-defined]


def test_chat_alerts_carry_the_plugin_level() -> None:
    dispatcher = _dispatcher()
    assert dispatcher.alert_for(_event("plugin_loud_one_hit", "critical")).severity == "critical"
    assert dispatcher.alert_for(_event("plugin_plain_one_hit", "critical")).severity == "low"


def test_pcap_export_only_for_critical_plugins() -> None:
    config = Config()
    config.pcap_export.enabled = True
    exporter = PcapExporter(config)
    exporter._should_export = MagicMock(return_value=False)  # type: ignore[method-assign]
    exporter.export(_event("plugin_plain_one_hit"), MagicMock())
    assert exporter._should_export.call_count == 0  # type: ignore[attr-defined]
    exporter.export(_event("plugin_loud_one_hit"), MagicMock())
    assert exporter._should_export.call_count == 1  # type: ignore[attr-defined]


def test_threat_intel_only_for_critical_plugins() -> None:
    config = Config()
    config.threat_intel.min_severity = "high"
    lookup = ThreatIntelLookup(config, MagicMock())
    assert not lookup._meets_min_severity("plugin_plain_one_hit", "critical")
    assert lookup._meets_min_severity("plugin_loud_one_hit")
    assert not lookup._meets_min_severity("plugin_loud_one_hit", "medium")
    assert lookup._meets_min_severity("SYN_FLOOD")
