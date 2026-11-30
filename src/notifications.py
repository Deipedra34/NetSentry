"""Multi-channel notifications for critical NetSentry events.

NotificationDispatcher fires Discord/Telegram/email alerts for events the
engine decides are worth waking someone up for. Each channel is best-effort
-- a bad webhook URL, wrong bot token, or no internet shouldn't take down
packet capture, so every send is wrapped and just logs a warning on failure.
"""

from __future__ import annotations

import json
import logging
import re
import smtplib
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Dict, Optional, Tuple

from src.config import Config
from src.database import Event

logger = logging.getLogger("netsentry.notifications")

# Event types severe enough to page someone. SYN floods and ARP spoofing are
# inherently critical, traffic anomalies flag volumetric spikes, port scans
# are included too since Event doesn't carry a severity/priority field to
# distinguish "probing" from "worse", DNS tunneling points at active
# exfiltration / C2, TLS anomalies (blocklisted JA3 fingerprints, suspicious
# certificates) point at the same thing over HTTPS, and ML anomalies flag
# traffic patterns the model wasn't trained on -- a statistical cousin of
# TRAFFIC_ANOMALY, so it's ranked the same. Brute-force login attempts are
# treated like port scans: headers only, so it's repeated connection
# attempts, not confirmed failed logins. ICMP floods and ping sweeps are
# treated like port scans too; oversized pings (ICMP_OVERSIZED) aren't
# critical at all -- a single big ping is often just a path-MTU test. DHCP
# starvation and rogue DHCP servers are layer-2 attacks like ARP spoofing
# (denial of service / a malicious gateway or DNS for MITM), ranked the same.
# Beaconing (regular callbacks to one destination) points at C2 traffic like
# DNS tunneling and TLS anomalies do, and is ranked the same. Data
# exfiltration (an internal host uploading far more than normal) is the bulk
# counterpart of DNS tunneling's covert exfil, ranked the same too.
CRITICAL_EVENT_TYPES = {
    "SYN_FLOOD",
    "ARP_SPOOF",
    "TRAFFIC_ANOMALY",
    "PORT_SCAN",
    "DNS_TUNNEL",
    "TLS_ANOMALY",
    "ML_ANOMALY",
    "BRUTE_FORCE",
    "ICMP_FLOOD",
    "PING_SWEEP",
    "DHCP_STARVATION",
    "ROGUE_DHCP_SERVER",
    "BEACONING",
    "DATA_EXFILTRATION",
}

# Relative ranking within CRITICAL_EVENT_TYPES, low to high -- formalizes the
# informal ordering described above. Used by AutoBlocker's min_severity gate
# (src/auto_block.py) to decide which critical events are worth an automatic
# firewall block, not just a notification.
SEVERITY_LEVELS = ["low", "medium", "high", "critical"]
EVENT_SEVERITY: Dict[str, str] = {
    "PORT_SCAN": "low",
    "BRUTE_FORCE": "low",
    "ICMP_FLOOD": "low",
    "PING_SWEEP": "low",
    "TRAFFIC_ANOMALY": "medium",
    "ML_ANOMALY": "medium",
    "ARP_SPOOF": "high",
    "DHCP_STARVATION": "high",
    "ROGUE_DHCP_SERVER": "high",
    "DNS_TUNNEL": "high",
    "TLS_ANOMALY": "high",
    "BEACONING": "high",
    "DATA_EXFILTRATION": "high",
    "SYN_FLOOD": "critical",
}


def _reason(exc: BaseException) -> str:
    """A short failure reason for --notify-test. The exception text of
    urllib/smtplib errors names the status or SMTP reply, not the URL, but
    the Telegram bot token is part of its URL, so it's masked anyway."""
    text = str(exc) or exc.__class__.__name__
    text = re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot<token>", text)
    return text[:200]


class NotificationDispatcher:
    """Fans a critical Event out to whichever channels are enabled.

    Each channel keeps its own per-(event_type, source_ip) cooldown so a
    sustained attack doesn't spam Discord/Telegram/email once per packet --
    mirrors the per-IP cooldown pattern the detectors already use.
    """

    def __init__(self, config: Config) -> None:
        self.config = config
        # (channel, event_type, source_ip) -> last sent timestamp
        self._last_sent: Dict[Tuple[str, str, str], float] = {}

    def notify(self, event: Event) -> None:
        """Sends `event` to every enabled channel, provided it's critical
        and not currently on cooldown for that channel. Never raises --
        each channel's send is wrapped so one bad channel can't block the
        others or crash the caller."""
        if event.event_type not in CRITICAL_EVENT_TYPES:
            return

        notifications = self.config.notifications
        if notifications.discord.enabled and self._should_send("discord", event):
            self._send_discord(event)
        if notifications.telegram.enabled and self._should_send("telegram", event):
            self._send_telegram(event)
        if notifications.email.enabled and self._should_send("email", event):
            self._send_email(event)

    def _should_send(self, channel: str, event: Event) -> bool:
        """True if `channel` hasn't alerted for this event_type/source_ip
        combo within the configured cooldown window. Records the send
        attempt immediately (not just on success) so a channel that's
        currently erroring out doesn't get hammered every single event."""
        key = (channel, event.event_type, event.source_ip)
        now = time.time()
        last = self._last_sent.get(key, float("-inf"))
        if now - last < self.config.notifications.cooldown:
            return False
        self._last_sent[key] = now
        return True

    @staticmethod
    def _format_body(event: Event) -> str:
        """Plain-text event summary shared by the Telegram and email sends."""
        return (
            f"Event: {event.event_type}\n"
            f"Source IP: {event.source_ip}\n"
            f"Time: {event.timestamp.isoformat()}\n"
            f"Details: {event.details}"
        )

    def _send_discord(self, event: Event) -> Optional[str]:
        """Sends one Discord alert. None if it went out, otherwise why not
        (also logged) -- the same for the Telegram and email sends."""
        webhook_url = self.config.notifications.discord.webhook_url
        payload = {
            "embeds": [
                {
                    "title": f"NetSentry Alert: {event.event_type}",
                    "color": 15158332,  # red
                    "fields": [
                        {"name": "Source IP", "value": event.source_ip, "inline": True},
                        {"name": "Timestamp", "value": event.timestamp.isoformat(), "inline": True},
                        {"name": "Details", "value": event.details, "inline": False},
                    ],
                }
            ]
        }
        try:
            request = urllib.request.Request(
                webhook_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(request, timeout=10)
        except Exception as exc:  # noqa: BLE001 - a bad webhook must not take down the engine
            logger.warning("Discord notification failed: %s", exc)
            return _reason(exc)
        return None

    def _send_telegram(self, event: Event) -> Optional[str]:
        telegram = self.config.notifications.telegram
        url = f"https://api.telegram.org/bot{telegram.bot_token}/sendMessage"
        payload = {"chat_id": telegram.chat_id, "text": f"NetSentry Alert\n\n{self._format_body(event)}"}
        try:
            request = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(request, timeout=10)
        except Exception as exc:  # noqa: BLE001 - a bad token/chat id must not take down the engine
            logger.warning("Telegram notification failed: %s", exc)
            return _reason(exc)
        return None

    def _send_email(self, event: Event) -> Optional[str]:
        email_config = self.config.notifications.email
        message = EmailMessage()
        message["Subject"] = f"NetSentry Alert: {event.event_type} from {event.source_ip}"
        message["From"] = email_config.from_addr
        message["To"] = email_config.to_addr
        message.set_content(self._format_body(event))
        try:
            with smtplib.SMTP(email_config.smtp_host, email_config.smtp_port, timeout=10) as smtp:
                if email_config.use_tls:
                    smtp.starttls()
                if email_config.username:
                    smtp.login(email_config.username, email_config.password)
                smtp.send_message(message)
        except Exception as exc:  # noqa: BLE001 - bad creds/unreachable smtp must not take down the engine
            logger.warning("Email notification failed: %s", exc)
            return _reason(exc)
        return None
