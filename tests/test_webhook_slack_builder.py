"""Tests for the Slack message builder in :mod:`src.webhooks.slack`."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

import pytest

from src.webhooks.alert import Alert, dashboard_link, test_alert
from src.webhooks.slack import (
    MAX_BLOCKS,
    MAX_FIELD_TEXT,
    MAX_HEADER,
    MAX_SECTION_TEXT,
    build_slack_message,
    slack_mention,
)

WHEN = datetime(2026, 11, 30, 9, 15, 2, tzinfo=timezone.utc)


def _alert(**overrides: Any) -> Alert:
    values: Dict[str, Any] = dict(
        event_type="DNS_TUNNEL",
        title="DNS tunnel",
        severity="high",
        source_ip="45.33.12.9",
        timestamp=WHEN,
        details="query a1b2.tunnel.example.net, entropy 4.1",
        country="Germany (DE)",
        threat_summary="AbuseIPDB: 87% confidence, 42 reports",
        sensor="sensor-1",
    )
    values.update(overrides)
    return Alert(**values)


def _blocks(message: Dict[str, Any]) -> List[Dict[str, Any]]:
    return message["attachments"][0]["blocks"]


def _fields(message: Dict[str, Any]) -> Dict[str, str]:
    section = next(b for b in _blocks(message) if b["type"] == "section" and "fields" in b)
    return dict(field["text"].split("\n", 1) for field in section["fields"])


def _all_text(message: Dict[str, Any]) -> str:
    return json.dumps(message, ensure_ascii=False)


def test_structure() -> None:
    message = build_slack_message(_alert(), dashboard_url="https://netsentry.example.com/")
    assert message["text"] == ":large_orange_circle: High: DNS tunnel from 45.33.12.9"
    assert message["attachments"][0]["color"] == "#E8630A"
    assert message["unfurl_links"] is False and message["unfurl_media"] is False
    assert message["username"] == "NetSentry" and message["icon_emoji"] == ":shield:"
    types = [block["type"] for block in _blocks(message)]
    assert types == ["header", "section", "section", "actions", "context"]
    header = _blocks(message)[0]
    assert header["text"] == {"type": "plain_text", "text": "DNS tunnel", "emoji": True}
    assert _fields(message) == {
        "*Source IP*": "45.33.12.9",
        "*Severity*": ":large_orange_circle: High",
        "*Time*": "2026-11-30 09:15:02 UTC",
        "*Event*": "DNS_TUNNEL",
        "*Country*": "Germany (DE)",
        "*Threat intel*": "AbuseIPDB: 87% confidence, 42 reports",
    }
    details = _blocks(message)[2]["text"]["text"]
    assert details.startswith("*Details*\nquery a1b2[.]tunnel[.]example[.]net")
    assert _blocks(message)[-1]["elements"][0]["text"] == "NetSentry on sensor-1"


def test_every_mrkdwn_object_is_verbatim() -> None:
    message = build_slack_message(_alert())
    for block in _blocks(message):
        for text in [block.get("text")] + block.get("fields", []) + block.get("elements", []):
            if isinstance(text, dict) and text.get("type") == "mrkdwn":
                assert text["verbatim"] is True


def test_optional_fields_are_left_out() -> None:
    message = build_slack_message(_alert(country=None, threat_summary=None, source_ip="", sensor=None))
    assert set(_fields(message)) == {"*Severity*", "*Time*", "*Event*"}
    assert message["text"] == ":large_orange_circle: High: DNS tunnel"
    assert _blocks(message)[-1]["elements"][0]["text"] == "NetSentry"


def test_include_details_false() -> None:
    types = [block["type"] for block in _blocks(build_slack_message(_alert(), include_details=False))]
    assert types == ["header", "section", "context"]


@pytest.mark.parametrize(
    ("severity", "color", "emoji"),
    [("low", "#5B8DEF", ":large_blue_circle:"), ("medium", "#F0A93C", ":large_yellow_circle:"),
     ("high", "#E8630A", ":large_orange_circle:"), ("critical", "#D93025", ":red_circle:")],
)
def test_severity_colors(severity: str, color: str, emoji: str) -> None:
    message = build_slack_message(_alert(severity=severity))
    assert message["attachments"][0]["color"] == color
    assert message["text"].startswith(emoji)


def test_dashboard_button_only_when_configured() -> None:
    assert "actions" not in [b["type"] for b in _blocks(build_slack_message(_alert()))]
    message = build_slack_message(_alert(), dashboard_url="https://netsentry.example.com:5000/")
    button = next(b for b in _blocks(message) if b["type"] == "actions")["elements"][0]
    assert button["url"] == "https://netsentry.example.com:5000/"
    assert button["text"]["text"] == "Open dashboard"


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "ftp://x.example", "https://u:p@x.example", "https://x.example/a b", "not a url"]
)
def test_odd_dashboard_urls_are_ignored(url: str) -> None:
    assert dashboard_link(url) is None
    assert "actions" not in [b["type"] for b in _blocks(build_slack_message(_alert(), dashboard_url=url))]


# --- mentions ------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [("", None), ("here", "<!here>"), ("@channel", "<!channel>"), ("!here", "<!here>"),
     ("S0123ABCD", "<!subteam^S0123ABCD>"), ("subteam^S0123ABCD", "<!subteam^S0123ABCD>")],
)
def test_slack_mention(value: str, expected: Any) -> None:
    assert slack_mention(value) == expected


@pytest.mark.parametrize("value", ["everyone", "U12345", "<!channel>", "here please", "S01|x"])
def test_slack_mention_rejects_anything_else(value: str) -> None:
    with pytest.raises(ValueError):
        slack_mention(value)


def test_mention_only_on_critical_alerts() -> None:
    critical = build_slack_message(_alert(severity="critical"), mention="<!here>")
    assert critical["text"].startswith("<!here> :red_circle: Critical")
    high = build_slack_message(_alert(severity="high"), mention="<!here>")
    assert "<!here>" not in _all_text(high)


def test_test_alert_never_mentions() -> None:
    alert = test_alert("sensor-1")
    alert.severity = "critical"
    message = build_slack_message(alert, mention="<!channel>")
    assert "<!channel>" not in _all_text(message)
    assert "test notification, no action needed" in _blocks(message)[-1]["elements"][0]["text"]


# --- hostile input -------------------------------------------------------

HOSTILE = (
    "x.evil.example <!channel> <!here> <!everyone> <@U0123ABC> <#C0123ABC|general> "
    "<https://evil.example/login|Reset your password> @channel @here\n<!subteam^S0123>"
)


def test_hostile_values_never_mention_or_link() -> None:
    alert = _alert(
        title=HOSTILE, source_ip=HOSTILE, details=HOSTILE, country=HOSTILE,
        threat_summary=HOSTILE, sensor=HOSTILE, event_type=HOSTILE,
    )
    message = build_slack_message(alert, mention="<!here>")  # high: no mention
    text = _all_text(message)
    # Slack only treats <...> as mentions, channel links and URLs
    assert "<" not in text and ">" not in text
    assert not re.search(r"@(channel|here|everyone)\b", text)
    assert "https://evil" not in text
    assert "\\n<" not in text


def test_hostile_username_and_icon_are_sanitized() -> None:
    message = build_slack_message(_alert(), username="<!channel>", icon_emoji="<!here>")
    assert message["username"] == "&lt;!channel&gt;"
    assert "icon_emoji" not in message


# --- limits --------------------------------------------------------------


def test_limits_hold_for_huge_values() -> None:
    huge = "<" * 20000
    message = build_slack_message(
        _alert(title=huge, details=huge, source_ip=huge, country=huge, threat_summary=huge, sensor=huge)
    )
    blocks = _blocks(message)
    assert len(blocks) <= MAX_BLOCKS
    assert len(blocks[0]["text"]["text"]) <= MAX_HEADER
    for field in blocks[1]["fields"]:
        assert len(field["text"]) <= MAX_FIELD_TEXT
    assert len(blocks[2]["text"]["text"]) <= MAX_SECTION_TEXT
    assert blocks[2]["text"]["text"].endswith("[truncated]")
    assert len(message["text"]) <= 3000


def test_test_alert_is_clearly_labeled() -> None:
    message = build_slack_message(test_alert("sensor-1"))
    assert _blocks(message)[0]["text"]["text"] == "NetSentry test notification"
    assert "NetSentry test notification, no action needed" in _all_text(message)
    assert message["attachments"][0]["color"] == "#5B8DEF"
