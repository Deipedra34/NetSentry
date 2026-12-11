"""IPv6 sources in chat notifications: the dispatcher shows the canonical
address, and the Slack and Teams payloads keep it whole. Synthetic events
only; nothing is sent."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.config import Config
from src.database import Event
from src.notifications import NotificationDispatcher, _shown_source
from src.webhooks.alert import Alert
from src.webhooks.slack import build_slack_message
from src.webhooks.teams import build_teams_message

WHEN = datetime(2026, 11, 30, 9, 15, 2, tzinfo=timezone.utc)
SOURCE = "2606:4700:abcd:1234:5678:9abc:def0:1234"


@pytest.mark.parametrize(
    "raw, shown",
    [
        ("2606:4700:0000::0001", "2606:4700::1"),
        ("2606:4700::1%eth0", "2606:4700::1"),
        ("::ffff:45.33.12.9", "45.33.12.9"),
        ("::", ""),
        ("0:0::0", ""),
        ("45.33.12.9", "45.33.12.9"),
    ],
)
def test_shown_source(raw: str, shown: str) -> None:
    assert _shown_source(raw) == shown


def test_alert_for_an_ipv6_event_has_the_canonical_source() -> None:
    dispatcher = NotificationDispatcher(Config())
    event = Event(event_type="SYN_FLOOD", source_ip="2606:4700:0::1", details="x", timestamp=WHEN)
    assert dispatcher.alert_for(event).source_ip == "2606:4700::1"


def _alert() -> Alert:
    return Alert(event_type="SYN_FLOOD", title="SYN flood", severity="high", source_ip=SOURCE, timestamp=WHEN)


def test_slack_message_keeps_the_whole_ipv6_address() -> None:
    assert SOURCE in json.dumps(build_slack_message(_alert()))


def test_teams_message_keeps_the_whole_ipv6_address() -> None:
    assert SOURCE in json.dumps(build_teams_message(_alert()))
