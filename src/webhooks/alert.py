"""The alert a chat message is built from, shared by Slack and Teams."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlsplit

TEST_TITLE = "NetSentry test notification"
TEST_DETAILS = "NetSentry test notification, no action needed"


@dataclass
class Alert:
    """What a chat message shows. Everything except severity, test and the
    timestamp may contain attacker-influenced text and is sanitized by the
    message builders, never here."""

    event_type: str
    title: str
    severity: str
    source_ip: str
    timestamp: datetime
    details: str = ""
    country: Optional[str] = None
    threat_summary: Optional[str] = None
    sensor: Optional[str] = None
    test: bool = False


def event_title(event_type: str) -> str:
    """"Port scan" for "PORT_SCAN" -- the same naming as SIEM forwarding."""
    # imported here: src/siem imports src/notifications, which imports this package
    from src.siem.normalize import event_name

    return event_name(event_type)


def test_alert(sensor: Optional[str] = None) -> Alert:
    """The clearly labeled message --notify-test sends."""
    return Alert(
        event_type="NOTIFY_TEST",
        title=TEST_TITLE,
        severity="low",
        source_ip="",
        timestamp=datetime.now(timezone.utc),
        details=TEST_DETAILS,
        sensor=sensor,
        test=True,
    )


test_alert.__test__ = False  # type: ignore[attr-defined]  # not a pytest test


def format_time(moment: datetime) -> str:
    """"2026-11-30 09:15:02 UTC"."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def dashboard_link(url: Any) -> Optional[str]:
    """dashboard_url if it's a plain http(s) link with a host and no
    credentials -- it comes from config.yaml, but it ends up as a button
    in a chat, so nothing odd gets through. None otherwise."""
    if not isinstance(url, str) or not url.strip():
        return None
    url = url.strip()
    if len(url) > 2000 or any(char.isspace() or ord(char) < 0x20 for char in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or "@" in parts.netloc:
        return None
    return url
