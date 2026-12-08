"""Slack alerts through an incoming webhook, as Block Kit.

The message has a top-level `text` (what notifications and clients that
don't render blocks show, and where the optional mention goes) and one
attachment whose color bar shows the severity, holding the blocks: a
header, the facts as section fields, the details, an optional "Open
dashboard" button and a context line naming the sensor.

Every value from the event is sanitized (see sanitize.py), the mrkdwn
text objects are marked verbatim so Slack doesn't auto-link or parse
anything in them, and link unfurling is off. Slack's limits are kept:
at most 50 blocks, 150 characters in the header, 3000 in a section's
text and 2000 in a field.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from src.webhooks.alert import Alert, dashboard_link, format_time
from src.webhooks.channel import WebhookChannel, logger
from src.webhooks.sanitize import slack_text
from src.webhooks.style import severity_style
from src.webhooks.urls import SLACK_HOSTS

MAX_BLOCKS = 50
MAX_HEADER = 150
MAX_SECTION_TEXT = 3000
MAX_FIELD_TEXT = 2000
MAX_FALLBACK_TEXT = 3000

_USER_GROUP = re.compile(r"^(?:subteam\^)?(S[A-Z0-9]{2,30})$")


def slack_mention(value: Any) -> Optional[str]:
    """The mention syntax for siem.slack.mention: "here" -> <!here>,
    "channel" -> <!channel>, a user group ID (S0123ABCD, or
    subteam^S0123ABCD) -> <!subteam^S0123ABCD>, "" -> None. Raises
    ValueError for anything else, so a typo can't turn into a broadcast."""
    text = str(value or "").strip().lstrip("@!")
    if not text:
        return None
    if text.lower() in ("here", "channel"):
        return f"<!{text.lower()}>"
    match = _USER_GROUP.match(text)
    if match:
        return f"<!subteam^{match.group(1)}>"
    raise ValueError(
        "mention must be here, channel or a user group ID like S0123ABCD"
    )


def _mrkdwn(text: str) -> Dict[str, Any]:
    # verbatim: no automatic links, channel names or mentions
    return {"type": "mrkdwn", "text": text, "verbatim": True}


def _field(label: str, value: Any) -> Dict[str, Any]:
    prefix = f"*{label}*\n"
    return _mrkdwn(prefix + slack_text(value, MAX_FIELD_TEXT - len(prefix)))


def build_slack_message(
    alert: Alert,
    include_details: bool = True,
    mention: Optional[str] = None,
    dashboard_url: str = "",
    username: str = "NetSentry",
    icon_emoji: str = ":shield:",
) -> Dict[str, Any]:
    """The webhook payload for alert. mention is the result of
    slack_mention() and is only used for critical-severity alerts."""
    style = severity_style(alert.severity)
    title = slack_text(alert.title, MAX_HEADER)
    origin = f" from {slack_text(alert.source_ip, 100)}" if alert.source_ip else ""

    fallback = f"{style.slack_emoji} {style.label}: {title}{origin}"
    if mention and alert.severity == "critical" and not alert.test:
        fallback = f"{mention} {fallback}"

    fields: List[Dict[str, Any]] = []
    if alert.source_ip:
        fields.append(_field("Source IP", alert.source_ip))
    fields.append(_mrkdwn(f"*Severity*\n{style.slack_emoji} {style.label}"))
    fields.append(_field("Time", format_time(alert.timestamp)))
    fields.append(_field("Event", alert.event_type))
    if alert.country:
        fields.append(_field("Country", alert.country))
    if alert.threat_summary:
        fields.append(_field("Threat intel", alert.threat_summary))

    blocks: List[Dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": title, "emoji": True}},
        {"type": "section", "fields": fields[:10]},
    ]
    if include_details and alert.details:
        prefix = "*Details*\n"
        blocks.append(
            {"type": "section", "text": _mrkdwn(prefix + slack_text(alert.details, MAX_SECTION_TEXT - len(prefix)))}
        )
    link = dashboard_link(dashboard_url)
    if link:
        blocks.append(
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Open dashboard"},
                        "url": link,
                        "action_id": "open_dashboard",
                    }
                ],
            }
        )
    context = "NetSentry"
    if alert.sensor:
        context += f" on {slack_text(alert.sensor, 200)}"
    if alert.test:
        context += " | test notification, no action needed"
    blocks.append({"type": "context", "elements": [_mrkdwn(context)]})

    message: Dict[str, Any] = {
        "text": fallback[:MAX_FALLBACK_TEXT],
        "attachments": [
            {"color": style.color, "fallback": fallback[:MAX_FALLBACK_TEXT], "blocks": blocks[:MAX_BLOCKS]}
        ],
        "unfurl_links": False,
        "unfurl_media": False,
    }
    if username:
        message["username"] = slack_text(username, 80)
    if icon_emoji and re.fullmatch(r":[a-z0-9_+-]{1,60}:", icon_emoji):
        message["icon_emoji"] = icon_emoji
    return message


class SlackChannel(WebhookChannel):
    """Slack incoming webhook alerts (config.yaml notifications.slack).
    Every 4xx answer except 429 -- invalid_token, no_service,
    channel_not_found, channel_is_archived, ... -- is a configuration
    error."""

    name = "slack"
    label = "Slack"
    allowed_hosts = SLACK_HOSTS

    mention: Optional[str] = None

    def _check_settings(self) -> None:
        try:
            self.mention = slack_mention(self.settings.mention)
        except ValueError as exc:
            logger.warning("notifications.slack.mention is ignored: %s", exc)
            self.mention = None

    def build(self, alert: Alert) -> Dict[str, Any]:
        settings = self.settings
        return build_slack_message(
            alert,
            include_details=bool(settings.include_details),
            mention=self.mention,
            dashboard_url=settings.dashboard_url,
            username=settings.username,
            icon_emoji=settings.icon_emoji,
        )

    def is_config_error(self, status: int) -> bool:
        return 400 <= status < 500 and status != 429
