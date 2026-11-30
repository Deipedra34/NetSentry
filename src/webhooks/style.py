"""How a severity looks in a chat message, shared by Slack and Teams so an
alert reads the same on both. The levels are NetSentry's own (low, medium,
high, critical -- EVENT_SEVERITY in src/notifications.py); anything else is
shown as low."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class SeverityStyle:
    """color: hex color for Slack's attachment bar; slack_emoji: a Slack
    shortcode; emoji: the same as a Unicode character, for Teams;
    teams_color: an Adaptive Card TextBlock color name."""

    label: str
    color: str
    slack_emoji: str
    emoji: str
    teams_color: str


SEVERITY_STYLES: Dict[str, SeverityStyle] = {
    "low": SeverityStyle("Low", "#5B8DEF", ":large_blue_circle:", "\U0001f535", "Accent"),
    "medium": SeverityStyle("Medium", "#F0A93C", ":large_yellow_circle:", "\U0001f7e1", "Warning"),
    "high": SeverityStyle("High", "#E8630A", ":large_orange_circle:", "\U0001f7e0", "Attention"),
    "critical": SeverityStyle("Critical", "#D93025", ":red_circle:", "\U0001f534", "Attention"),
}


def severity_style(severity: str) -> SeverityStyle:
    """The style for a NetSentry severity level."""
    return SEVERITY_STYLES.get(str(severity).lower(), SEVERITY_STYLES["low"])
