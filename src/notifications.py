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
import socket
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple

from src.addresses import parse_address
from src.config import Config
from src.database import Event
from src.incidents.actors import describe
from src.incidents.models import Incident
from src.incidents.stages import stage_label
from src.webhooks.alert import TEST_DETAILS, Alert, event_title, test_alert
from src.webhooks.channel import WebhookChannel
from src.webhooks.http import describe_result
from src.webhooks.slack import SlackChannel
from src.webhooks.teams import TeamsChannel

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
# counterpart of DNS tunneling's covert exfil, ranked the same too. MAC
# flooding is a layer-2 attack like ARP spoofing. A new device is no attack,
# but the alert only exists to tell someone; it is raised once per device and
# assets.alert_on_new_device turns it off.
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
    "NDP_SPOOF",
    "ROGUE_RA",
    "RA_FLOOD",
    "ROGUE_DHCPV6_SERVER",
    "NEW_DEVICE",
    "MAC_FLOODING",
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
    "NDP_SPOOF": "high",
    "ROGUE_RA": "high",
    "RA_FLOOD": "high",
    "ROGUE_DHCPV6_SERVER": "high",
    "NEW_DEVICE": "medium",  # the default; assets.new_device_severity decides
    "MAC_FLOODING": "high",
    "SYN_FLOOD": "critical",
}


# the event type notifications about incidents carry
INCIDENT_TYPE = "INCIDENT"


def _reason(exc: BaseException) -> str:
    """A short failure reason for --notify-test. The exception text of
    urllib/smtplib errors names the status or SMTP reply, not the URL, but
    the Telegram bot token is part of its URL, so it's masked anyway."""
    text = str(exc) or exc.__class__.__name__
    text = re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot<token>", text)
    return text[:200]


def _shown_source(source_ip: str) -> str:
    """The source address as chat messages show it: canonical (so IPv6 is
    compressed lower case), or nothing for an unspecified address (0.0.0.0,
    ::, in any spelling) that detectors use when an event has no real
    source. Text that isn't an address is passed through."""
    address = parse_address(source_ip)
    if address is None:
        return (source_ip or "").strip()
    return "" if address.is_unspecified else str(address)


def _plugin_type(event_type: str) -> Any:
    """The registered plugin event type (src/plugins/registry.py), or None
    for built-in and unknown types. The plugin package is only imported
    for plugin type names, so nothing changes with plugins disabled."""
    if not isinstance(event_type, str) or not event_type.startswith("plugin_"):
        return None
    from src.plugins import registry

    return registry.lookup(event_type)


def is_critical_type(event_type: str) -> bool:
    """True for the built-in critical types, and for the types of plugins
    configured with treat_as_critical: true -- plugin events are never
    critical by default."""
    if event_type in CRITICAL_EVENT_TYPES:
        return True
    plugin_type = _plugin_type(event_type)
    return plugin_type is not None and plugin_type.critical


def event_level(event_type: str, severity: Optional[str] = None) -> str:
    """The level (low ... critical) an event counts as. Built-in types:
    EVENT_SEVERITY, "low" if not listed; a new device has the severity
    assets.new_device_severity gave its event. Plugin types: the event's own
    severity (or the type's declared default) only when the plugin is
    configured as critical, "low" otherwise -- a plugin can't make its
    events more important on its own."""
    plugin_type = _plugin_type(event_type)
    if plugin_type is None:
        if event_type == "NEW_DEVICE" and severity in SEVERITY_LEVELS:
            return str(severity)
        return EVENT_SEVERITY.get(event_type, SEVERITY_LEVELS[0])
    if not plugin_type.critical:
        return SEVERITY_LEVELS[0]
    return severity if severity in SEVERITY_LEVELS else plugin_type.default_severity


def _meets_min_severity(event_type: str, min_severity: str, severity: Optional[str] = None) -> bool:
    """Same ranking as AutoBlocker's min_severity gate; an unknown
    min_severity lets every critical event through."""
    level = event_level(event_type, severity)
    minimum = min_severity if min_severity in SEVERITY_LEVELS else SEVERITY_LEVELS[0]
    return SEVERITY_LEVELS.index(level) >= SEVERITY_LEVELS.index(minimum)


class NotificationDispatcher:
    """Fans a critical Event out to whichever channels are enabled.

    Each channel keeps its own per-(event_type, source_ip) cooldown so a
    sustained attack doesn't spam Discord/Telegram/email once per packet --
    mirrors the per-IP cooldown pattern the detectors already use.

    Slack and Teams (src/webhooks/) plug in the same way, with their own
    min_severity on top. Their messages are delivered on each channel's
    own background thread, so a slow webhook never holds up capture.
    database and geoip, when given, add the source IP's cached threat
    intel and country to those messages as separate fields.
    """

    def __init__(
        self,
        config: Config,
        database: Optional[Any] = None,
        geoip: Optional[Any] = None,
        background: bool = True,
    ) -> None:
        self.config = config
        self.database = database
        self.geoip = geoip
        # (channel, event_type, source_ip) -> last sent timestamp
        self._last_sent: Dict[Tuple[str, str, str], float] = {}
        self.sensor = str(config.siem.hostname or "").strip() or socket.gethostname()
        notifications = config.notifications
        self.webhook_channels: List[WebhookChannel] = []
        for channel_class, settings in ((SlackChannel, notifications.slack), (TeamsChannel, notifications.teams)):
            if not settings.enabled:
                continue
            if str(settings.min_severity).lower() not in SEVERITY_LEVELS:
                logger.warning(
                    "notifications.%s.min_severity=%r is not one of %s; sending every critical event",
                    channel_class.name, settings.min_severity, SEVERITY_LEVELS,
                )
            self.webhook_channels.append(channel_class(settings, sensor=self.sensor, background=background))

    def notify(self, event: Event) -> None:
        """Sends `event` to every enabled channel, provided it's critical
        and not currently on cooldown for that channel. Never raises --
        each channel's send is wrapped so one bad channel can't block the
        others or crash the caller."""
        if not is_critical_type(event.event_type):
            return

        notifications = self.config.notifications
        if notifications.discord.enabled and self._should_send("discord", event):
            self._send_discord(event)
        if notifications.telegram.enabled and self._should_send("telegram", event):
            self._send_telegram(event)
        if notifications.email.enabled and self._should_send("email", event):
            self._send_email(event)
        alert = None
        for channel in self.webhook_channels:
            if not channel.usable or not _meets_min_severity(event.event_type, channel.min_severity, event.severity):
                continue
            if not self._should_send(channel.name, event):
                continue
            try:
                alert = alert or self.alert_for(event)
                channel.notify(alert)
            except Exception:  # noqa: BLE001 - one bad channel must not affect the others
                logger.warning("%s notification failed", channel.label, exc_info=True)

    def notify_incident(self, incident: Incident) -> None:
        """Announces an incident on every enabled channel. The caller
        (src/incidents/notify.py) has applied incidents.notifications;
        Slack and Teams also apply their own min_severity. The text is the
        incident's template title and numbers, never event details or the
        analyst's note, and is sanitized like any alert. Never raises."""
        stages = ", ".join(stage_label(stage) for stage in incident.stages)
        event = Event(
            event_type=INCIDENT_TYPE,
            source_ip=describe(incident.actor_key),
            details=(
                f"{incident.title}. Severity {incident.severity}, score {incident.score.total}/100, "
                f"{incident.event_count} event(s). Stages: {stages}. Incident #{incident.id}"
            ),
            timestamp=incident.last_seen,
            severity=incident.severity,
        )
        notifications = self.config.notifications
        for enabled, send in (
            (notifications.discord.enabled, self._send_discord),
            (notifications.telegram.enabled, self._send_telegram),
            (notifications.email.enabled, self._send_email),
        ):
            if enabled:
                send(event)
        alert = Alert(
            event_type=INCIDENT_TYPE,
            title=f"Incident #{incident.id}: {incident.severity}",
            severity=incident.severity,
            source_ip=event.source_ip,
            timestamp=event.timestamp,
            details=event.details,
            sensor=self.sensor,
        )
        for channel in self.webhook_channels:
            wanted = str(channel.min_severity).lower()
            if not channel.usable or (
                wanted in SEVERITY_LEVELS and SEVERITY_LEVELS.index(incident.severity) < SEVERITY_LEVELS.index(wanted)
            ):
                continue
            try:
                channel.notify(alert)
            except Exception:  # noqa: BLE001 - one bad channel must not affect the others
                logger.warning("%s notification failed", channel.label, exc_info=True)

    def alert_for(self, event: Event) -> Alert:
        """The chat message content for event (src/webhooks/alert.py)."""
        return Alert(
            event_type=event.event_type,
            title=event_title(event.event_type),
            severity=event_level(event.event_type, event.severity),
            source_ip=_shown_source(event.source_ip),
            timestamp=event.timestamp,
            details=event.details,
            country=self._country(event.source_ip),
            threat_summary=self._threat_summary(event.source_ip),
            sensor=self.sensor,
        )

    def _country(self, ip: str) -> Optional[str]:
        """"Germany (DE)" from GeoIP, when it's enabled and knows the IP."""
        if self.geoip is None or not ip:
            return None
        try:
            located = self.geoip.locate(ip)
        except Exception:  # noqa: BLE001 - enrichment is optional
            return None
        name, code = located.get("country_name"), located.get("country_iso_code")
        if name and code:
            return f"{name} ({code})"
        return name or code or None

    def _threat_summary(self, ip: str) -> Optional[str]:
        """The cached AbuseIPDB/VirusTotal summary for ip, if any. Read
        from the database, where ThreatIntelLookup stored it just before
        this event's notification -- never parsed out of the details text,
        which attackers can influence."""
        if self.database is None or not ip:
            return None
        from src.threat_intel import format_summary

        try:
            result = self.database.get_threat_intel(ip)
        except Exception:  # noqa: BLE001 - enrichment is optional
            return None
        return (format_summary(result) or None) if result is not None else None

    def send_test(self) -> List[Tuple[str, bool, str]]:
        """--notify-test: sends one clearly labeled test message to every
        enabled channel straight away -- no critical-event check, no
        cooldown -- and returns (channel, delivered, result) for each.
        Results never contain a webhook URL or token."""
        results: List[Tuple[str, bool, str]] = []
        event = Event(event_type="NOTIFY_TEST", source_ip="n/a", details=TEST_DETAILS)
        notifications = self.config.notifications
        for label, enabled, send in (
            ("Discord", notifications.discord.enabled, self._send_discord),
            ("Telegram", notifications.telegram.enabled, self._send_telegram),
            ("Email", notifications.email.enabled, self._send_email),
        ):
            if enabled:
                failure = send(event)
                results.append((label, failure is None, "sent" if failure is None else f"failed: {failure}"))
        alert = test_alert(self.sensor)
        for channel in self.webhook_channels:
            result = channel.send_test(alert)
            results.append((f"{channel.label} ({channel.masked_url})", result.ok, describe_result(result)))
        return results

    def close(self, timeout: float = 2.0) -> None:
        """Sends what the Slack/Teams channels still have queued for about
        timeout seconds, then stops their threads."""
        for channel in self.webhook_channels:
            channel.close(timeout)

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
        # urlopen would also open file:// and other schemes; Discord webhooks are https
        if not webhook_url.lower().startswith("https://"):
            logger.warning("Discord notification skipped: notifications.discord.webhook_url must start with https://")
            return "the webhook URL must start with https://"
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
            # bandit B310: https only, checked above
            urllib.request.urlopen(request, timeout=10)  # nosec B310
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
            # bandit B310: a fixed https://api.telegram.org URL
            urllib.request.urlopen(request, timeout=10)  # nosec B310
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
