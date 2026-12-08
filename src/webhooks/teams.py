"""Microsoft Teams alerts through a Teams Workflows webhook, as an Adaptive
Card.

The payload is the Workflows format ("When a Teams webhook request is
received" trigger): a `message` whose `attachments` hold one
application/vnd.microsoft.card.adaptive card. The legacy Office 365
connector MessageCard format is deliberately not used -- Microsoft is
retiring those connectors.

The card has a title in the severity's color, a FactSet (source IP,
severity, time, event type, country and threat intel when known), the
details, a footer naming the sensor, and an "Open dashboard" action when
dashboard_url is set. Every value from the event is sanitized (see
sanitize.py), and no msteams.entities mention is ever built: the optional
mention is a display name from config.yaml shown as plain text. The whole
message stays under Teams' ~28 KB limit; the details are shortened first.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from src.webhooks.alert import Alert, dashboard_link, format_time
from src.webhooks.channel import WebhookChannel
from src.webhooks.sanitize import teams_text
from src.webhooks.style import severity_style
from src.webhooks.urls import TEAMS_HOSTS

CARD_CONTENT_TYPE = "application/vnd.microsoft.card.adaptive"
CARD_SCHEMA = "http://adaptivecards.io/schemas/adaptive-card.json"
CARD_VERSION = "1.4"
# Teams rejects messages over about 28 KB; keep some headroom
MAX_MESSAGE_BYTES = 27_000
MAX_TITLE = 200
MAX_FACT = 500
MAX_DETAILS = 10_000
_SHRUNK_FACT = 100


def _size(message: Dict[str, Any]) -> int:
    return len(json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _card(
    alert: Alert,
    details: Optional[str],
    fact_length: int,
    mention_name: str,
    link: Optional[str],
) -> Dict[str, Any]:
    style = severity_style(alert.severity)
    body: List[Dict[str, Any]] = [
        {
            "type": "TextBlock",
            "text": f"{style.emoji} {teams_text(alert.title, MAX_TITLE)}",
            "weight": "Bolder",
            "size": "Large",
            "color": style.teams_color,
            "wrap": True,
        }
    ]
    if mention_name and alert.severity == "critical" and not alert.test:
        body.append(
            {
                "type": "TextBlock",
                "text": f"Attention: {teams_text(mention_name, 100)}",
                "weight": "Bolder",
                "color": "Attention",
                "wrap": True,
            }
        )

    facts = []
    if alert.source_ip:
        facts.append(("Source IP", alert.source_ip))
    facts.append(("Severity", f"{style.emoji} {style.label}"))
    facts.append(("Time", format_time(alert.timestamp)))
    facts.append(("Event", alert.event_type))
    if alert.country:
        facts.append(("Country", alert.country))
    if alert.threat_summary:
        facts.append(("Threat intel", alert.threat_summary))
    body.append(
        {
            "type": "FactSet",
            "facts": [{"title": title, "value": teams_text(value, fact_length)} for title, value in facts],
        }
    )
    if details:
        body.append({"type": "TextBlock", "text": details, "wrap": True})
    footer = "NetSentry"
    if alert.sensor:
        footer += f" on {teams_text(alert.sensor, _SHRUNK_FACT)}"
    if alert.test:
        footer += " | test notification, no action needed"
    body.append({"type": "TextBlock", "text": footer, "isSubtle": True, "size": "Small", "wrap": True})

    content: Dict[str, Any] = {
        "$schema": CARD_SCHEMA,
        "type": "AdaptiveCard",
        "version": CARD_VERSION,
        "msteams": {"width": "Full"},
        "body": body,
    }
    if link:
        content["actions"] = [{"type": "Action.OpenUrl", "title": "Open dashboard", "url": link}]
    return {
        "type": "message",
        "attachments": [{"contentType": CARD_CONTENT_TYPE, "contentUrl": None, "content": content}],
    }


def build_teams_message(
    alert: Alert,
    include_details: bool = True,
    mention_name: str = "",
    dashboard_url: str = "",
    max_bytes: int = MAX_MESSAGE_BYTES,
) -> Dict[str, Any]:
    """The Workflows webhook payload for alert, at most max_bytes as JSON.
    mention_name is only shown on critical-severity alerts."""
    link = dashboard_link(dashboard_url)
    mention_name = str(mention_name or "").strip()
    details_limit = MAX_DETAILS
    details = teams_text(alert.details, details_limit) if include_details and alert.details else None
    message = _card(alert, details, MAX_FACT, mention_name, link)

    # shorten the details first, in proportion to the overflow
    while details and _size(message) > max_bytes:
        overflow = _size(message) - max_bytes
        details_bytes = len(details.encode("utf-8"))
        details_limit = int(len(details) * max(details_bytes - overflow, 0) / details_bytes) - 1
        details = teams_text(alert.details, details_limit) if details_limit > len("...[truncated]") else None
        message = _card(alert, details, MAX_FACT, mention_name, link)
    if _size(message) > max_bytes:
        message = _card(alert, None, _SHRUNK_FACT, mention_name[:_SHRUNK_FACT], link)
    return message


class TeamsChannel(WebhookChannel):
    """Microsoft Teams Workflows webhook alerts (config.yaml
    notifications.teams). 400, 401, 403 and 404 -- a malformed card, an
    expired or revoked workflow, a deleted flow -- are configuration
    errors; 429 and 5xx are retried like Slack's."""

    name = "teams"
    label = "Teams"
    allowed_hosts = TEAMS_HOSTS
    CONFIG_ERROR_STATUSES = frozenset({400, 401, 403, 404})

    def build(self, alert: Alert) -> Dict[str, Any]:
        settings = self.settings
        return build_teams_message(
            alert,
            include_details=bool(settings.include_details),
            mention_name=settings.mention,
            dashboard_url=settings.dashboard_url,
        )

    def is_config_error(self, status: int) -> bool:
        return status in self.CONFIG_ERROR_STATUSES
