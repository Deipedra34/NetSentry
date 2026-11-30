"""Tests for the Teams Adaptive Card builder in :mod:`src.webhooks.teams`."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

import pytest

from src.webhooks.alert import Alert, test_alert
from src.webhooks.teams import (
    CARD_CONTENT_TYPE,
    MAX_MESSAGE_BYTES,
    build_teams_message,
)

WHEN = datetime(2026, 11, 30, 9, 15, 2, tzinfo=timezone.utc)


def _alert(**overrides: Any) -> Alert:
    values: Dict[str, Any] = dict(
        event_type="TLS_ANOMALY",
        title="TLS anomaly",
        severity="high",
        source_ip="45.33.12.9",
        timestamp=WHEN,
        details="self-signed certificate for c2.evil.example",
        country="Germany (DE)",
        threat_summary="AbuseIPDB: 87% confidence, 42 reports",
        sensor="sensor-1",
    )
    values.update(overrides)
    return Alert(**values)


def _card(message: Dict[str, Any]) -> Dict[str, Any]:
    return message["attachments"][0]["content"]


def _body(message: Dict[str, Any]) -> List[Dict[str, Any]]:
    return _card(message)["body"]


def _facts(message: Dict[str, Any]) -> Dict[str, str]:
    factset = next(item for item in _body(message) if item["type"] == "FactSet")
    return {fact["title"]: fact["value"] for fact in factset["facts"]}


def _strings(value: Any) -> List[str]:
    """Every string anywhere in a message."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return []


def _size(message: Dict[str, Any]) -> int:
    return len(json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def test_workflows_envelope_not_a_legacy_messagecard() -> None:
    message = build_teams_message(_alert())
    assert message["type"] == "message"
    assert len(message["attachments"]) == 1
    attachment = message["attachments"][0]
    assert attachment["contentType"] == CARD_CONTENT_TYPE == "application/vnd.microsoft.card.adaptive"
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
    assert card["$schema"] == "http://adaptivecards.io/schemas/adaptive-card.json"
    # nothing of the retired Office 365 connector format
    text = json.dumps(message)
    assert "MessageCard" not in text and "@type" not in text and "themeColor" not in text


def test_card_contents() -> None:
    message = build_teams_message(_alert(), dashboard_url="https://netsentry.example.com/")
    body = _body(message)
    assert [item["type"] for item in body] == ["TextBlock", "FactSet", "TextBlock", "TextBlock"]
    title = body[0]
    assert title["text"] == "\U0001f7e0 TLS anomaly"
    assert (title["weight"], title["size"], title["color"], title["wrap"]) == ("Bolder", "Large", "Attention", True)
    assert _facts(message) == {
        "Source IP": "45.33.12.9",
        "Severity": "\U0001f7e0 High",
        "Time": "2026-11-30 09:15:02 UTC",
        "Event": "TLS_ANOMALY",
        "Country": "Germany (DE)",
        "Threat intel": "AbuseIPDB: 87% confidence, 42 reports",
    }
    assert body[2]["text"] == "self-signed certificate for c2[.]evil[.]example"
    assert body[3]["text"] == "NetSentry on sensor-1" and body[3]["isSubtle"] is True
    assert _card(message)["actions"] == [
        {"type": "Action.OpenUrl", "title": "Open dashboard", "url": "https://netsentry.example.com/"}
    ]


def test_no_dashboard_action_unless_configured() -> None:
    assert "actions" not in _card(build_teams_message(_alert()))
    assert "actions" not in _card(build_teams_message(_alert(), dashboard_url="javascript:alert(1)"))


def test_optional_parts_are_left_out() -> None:
    message = build_teams_message(_alert(country=None, threat_summary=None, source_ip="", sensor=None),
                                  include_details=False)
    assert set(_facts(message)) == {"Severity", "Time", "Event"}
    assert [item["type"] for item in _body(message)] == ["TextBlock", "FactSet", "TextBlock"]
    assert _body(message)[-1]["text"] == "NetSentry"


@pytest.mark.parametrize(
    ("severity", "color"), [("low", "Accent"), ("medium", "Warning"), ("high", "Attention"), ("critical", "Attention")]
)
def test_title_color_follows_severity(severity: str, color: str) -> None:
    assert _body(build_teams_message(_alert(severity=severity)))[0]["color"] == color


def test_mention_name_only_on_critical_and_never_an_entity() -> None:
    critical = build_teams_message(_alert(severity="critical"), mention_name="SecOps on-call")
    assert _body(critical)[1]["text"] == "Attention: SecOps on-call"
    high = build_teams_message(_alert(severity="high"), mention_name="SecOps on-call")
    assert "SecOps" not in json.dumps(high)
    for message in (critical, high):
        assert "entities" not in json.dumps(message)
        assert "<at>" not in json.dumps(message)


def test_test_alert_never_mentions_and_is_labeled() -> None:
    alert = test_alert("sensor-1")
    alert.severity = "critical"
    message = build_teams_message(alert, mention_name="SecOps")
    text = json.dumps(message, ensure_ascii=False)
    assert "Attention: SecOps" not in text
    assert _body(message)[0]["text"].endswith("NetSentry test notification")
    assert "NetSentry test notification, no action needed" in text
    assert "test notification, no action needed" in _body(message)[-1]["text"]


HOSTILE = (
    "[Reset your password](https://evil.example/login) <at>Alice</at> &lt;at&gt;Bob&lt;/at&gt; "
    "<b>x</b><script>alert(1)</script> @channel\nsecond line"
)


def test_hostile_values_never_link_tag_or_mention() -> None:
    alert = _alert(title=HOSTILE, source_ip=HOSTILE, details=HOSTILE, country=HOSTILE,
                   threat_summary=HOSTILE, sensor=HOSTILE, event_type=HOSTILE, severity="critical")
    message = build_teams_message(alert, mention_name=HOSTILE)
    text = json.dumps(message, ensure_ascii=False)
    assert "<" not in text.replace("\\u003c", "")  # no tags of any kind
    assert not re.search(r"\]\s*\(", text)
    assert not re.search(r"&#?[a-z0-9]+;", text, re.IGNORECASE)
    assert "https://evil" not in text
    assert not re.search(r"@(channel)\b", text)
    assert "entities" not in text
    # the newline became visible text, never a real line break
    assert not any("\n" in value for value in _strings(message))


def test_huge_details_are_truncated_first_to_fit() -> None:
    message = build_teams_message(_alert(details="é" * 50000), max_bytes=6000)
    assert _size(message) <= 6000
    details = _body(message)[2]["text"]
    assert details.endswith("[truncated]") and len(details) > 1000
    assert _facts(message)["Source IP"] == "45.33.12.9"


def test_default_limit_is_respected() -> None:
    huge = "<" * 100000
    message = build_teams_message(_alert(title=huge, details=huge, country=huge, threat_summary=huge,
                                          sensor=huge, source_ip=huge))
    assert _size(message) <= MAX_MESSAGE_BYTES


def test_without_room_for_details_the_facts_are_shortened() -> None:
    long = "x" * 450
    message = build_teams_message(_alert(details="y" * 5000, country=long, threat_summary=long), max_bytes=1600)
    assert _size(message) <= 1600
    assert "TextBlock" in [item["type"] for item in _body(message)]
    assert len(_facts(message)["Country"]) <= 100
