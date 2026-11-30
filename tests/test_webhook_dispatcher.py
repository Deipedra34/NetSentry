"""Slack and Teams inside :class:`src.notifications.NotificationDispatcher`:
same critical-event rule and cooldown as the existing channels, their own
min_severity, independent failures, and the existing channels unchanged.
All HTTP is faked; nothing sleeps for real."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import pytest
import requests

from src.config import Config
from src.database import Database, Event, ThreatIntelResult
from src.engine import DetectionEngine, build_detectors
from src.notifications import NotificationDispatcher
from tests.conftest import make_packet

SLACK_URL = "https://hooks.slack.com/services/T0/B0/slackTokenWXYZ"
TEAMS_URL = "https://prod-1.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=teamsSig"


class FakeResponse:
    def __init__(self, status: int = 200) -> None:
        self.status_code = status
        self.text = "ok"
        self.headers: Dict[str, str] = {}


class Recorder:
    """A fake requests.post for one channel."""

    def __init__(self, answer: Any = None) -> None:
        self.answer = answer if answer is not None else FakeResponse()
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer

    def messages(self) -> List[Dict[str, Any]]:
        return [json.loads(call["data"]) for call in self.calls]


@pytest.fixture(autouse=True)
def no_webhook_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETSENTRY_SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("NETSENTRY_TEAMS_WEBHOOK_URL", raising=False)


def _config(**slack: Any) -> Config:
    config = Config()
    config.siem.hostname = "sensor-1"
    config.notifications.slack.enabled = True
    config.notifications.slack.webhook_url = SLACK_URL
    for key, value in slack.items():
        setattr(config.notifications.slack, key, value)
    config.notifications.teams.enabled = True
    config.notifications.teams.webhook_url = TEAMS_URL
    return config


def _dispatcher(config: Config, slack: Optional[Recorder] = None, teams: Optional[Recorder] = None,
                **kwargs: Any) -> NotificationDispatcher:
    kwargs.setdefault("background", False)
    dispatcher = NotificationDispatcher(config, **kwargs)
    for channel in dispatcher.webhook_channels:
        channel.post = (slack if channel.name == "slack" else teams) or Recorder()
        channel.sleep = lambda seconds: None
    return dispatcher


def _event(event_type: str = "SYN_FLOOD", source_ip: str = "45.33.12.9") -> Event:
    return Event(event_type=event_type, source_ip=source_ip, details="500 SYN packets in 5s",
                 timestamp=datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc))


def test_both_channels_get_critical_events() -> None:
    slack, teams = Recorder(), Recorder(FakeResponse(202))
    dispatcher = _dispatcher(_config(), slack, teams)
    assert [c.name for c in dispatcher.webhook_channels] == ["slack", "teams"]
    dispatcher.notify(_event())
    assert slack.calls[0]["url"] == SLACK_URL and teams.calls[0]["url"] == TEAMS_URL
    assert slack.messages()[0]["attachments"][0]["blocks"][0]["text"]["text"] == "SYN flood"
    card = teams.messages()[0]["attachments"][0]["content"]
    assert card["body"][0]["text"].endswith("SYN flood")


def test_disabled_by_default_builds_no_channels() -> None:
    assert NotificationDispatcher(Config()).webhook_channels == []


def test_non_critical_events_are_never_sent() -> None:
    slack, teams = Recorder(), Recorder()
    dispatcher = _dispatcher(_config(), slack, teams)
    for event_type in ("ICMP_OVERSIZED", "NOT_A_REAL_EVENT"):
        dispatcher.notify(_event(event_type))
    assert slack.calls == [] and teams.calls == []


def test_min_severity_is_per_channel() -> None:
    slack, teams = Recorder(), Recorder()
    dispatcher = _dispatcher(_config(min_severity="high"), slack, teams)
    dispatcher.notify(_event("PORT_SCAN"))  # low
    dispatcher.notify(_event("DNS_TUNNEL"))  # high
    assert [m["attachments"][0]["blocks"][0]["text"]["text"] for m in slack.messages()] == ["DNS tunnel"]
    assert len(teams.calls) == 2  # teams keeps the default: every critical event


def test_cooldown_is_the_existing_per_ip_per_type_one() -> None:
    slack, teams = Recorder(), Recorder()
    dispatcher = _dispatcher(_config(), slack, teams)
    # time.time() is read once per channel that passes the severity check
    with patch("src.notifications.time.time", side_effect=[1000.0] * 4 + [1010.0] * 2 + [1400.0] * 2):
        dispatcher.notify(_event())                       # sent
        dispatcher.notify(_event())                       # same ip/type, cooldown (300s)
        dispatcher.notify(_event(source_ip="45.33.12.10"))  # another ip: sent
        dispatcher.notify(_event())                       # 400s later: sent again
    assert len(slack.calls) == 3 and len(teams.calls) == 3


def test_existing_channels_are_unchanged() -> None:
    config = _config()
    config.notifications.discord.enabled = True
    config.notifications.discord.webhook_url = "https://discord.com/api/webhooks/x/y"
    config.notifications.telegram.enabled = True
    config.notifications.telegram.bot_token = "123:abc"
    config.notifications.telegram.chat_id = "1"
    slack = Recorder()
    dispatcher = _dispatcher(config, slack)
    with patch("src.notifications.urllib.request.urlopen") as urlopen:
        dispatcher.notify(_event())
    assert urlopen.call_count == 2  # Discord + Telegram, exactly as before
    assert len(slack.calls) == 1


def test_one_failing_channel_does_not_stop_the_others() -> None:
    config = _config()
    config.notifications.discord.enabled = True
    config.notifications.discord.webhook_url = "https://discord.com/api/webhooks/x/y"
    slack = Recorder(requests.exceptions.ConnectTimeout("slow"))
    teams = Recorder()
    dispatcher = _dispatcher(config, slack, teams)
    with patch("src.notifications.urllib.request.urlopen") as urlopen:
        dispatcher.notify(_event())
    assert len(slack.calls) == 1 and len(teams.calls) == 1
    urlopen.assert_called_once()


def test_a_channel_that_raises_is_contained() -> None:
    teams = Recorder()
    dispatcher = _dispatcher(_config(), Recorder(), teams)
    dispatcher.webhook_channels[0].notify = MagicMock(side_effect=RuntimeError("boom"))
    dispatcher.notify(_event())  # must not raise
    assert len(teams.calls) == 1


def test_an_invalid_url_disables_only_that_channel() -> None:
    config = _config(webhook_url="https://hooks.slack.com.evil.example/services/x")
    teams = Recorder()
    dispatcher = _dispatcher(config, None, teams)
    slack_channel = dispatcher.webhook_channels[0]
    assert not slack_channel.usable
    dispatcher.notify(_event())
    assert len(teams.calls) == 1


def test_a_slow_webhook_never_blocks_the_others_or_capture() -> None:
    release = threading.Event()

    def hanging(url: str, **kwargs: Any) -> FakeResponse:
        release.wait(10)
        return FakeResponse()

    teams_done = threading.Event()

    class TeamsRecorder(Recorder):
        def __call__(self, url: str, **kwargs: Any) -> FakeResponse:
            response = super().__call__(url, **kwargs)
            if len(self.calls) == 20:
                teams_done.set()
            return response

    teams = TeamsRecorder()
    config = _config()
    config.notifications.discord.enabled = True
    config.notifications.discord.webhook_url = "https://discord.com/api/webhooks/x/y"
    dispatcher = _dispatcher(config, None, teams, background=True)
    dispatcher.webhook_channels[0].post = hanging
    try:
        with patch("src.notifications.urllib.request.urlopen") as urlopen:
            started = time.perf_counter()
            for n in range(20):
                dispatcher.notify(_event(source_ip=f"45.33.12.{n}"))
            assert time.perf_counter() - started < 1.0
            assert urlopen.call_count == 20
        # Teams kept going while Slack hung
        assert teams_done.wait(5)
    finally:
        release.set()
        dispatcher.close(timeout=5.0)
    assert dispatcher.webhook_channels[0].sent == 20


def test_country_and_threat_intel_come_from_trusted_sources(in_memory_db: Database) -> None:
    in_memory_db.save_threat_intel(
        ThreatIntelResult(source_ip="45.33.12.9", abuseipdb_score=87, abuseipdb_reports=42)
    )
    geoip = MagicMock()
    geoip.locate.return_value = {"country_name": "Germany", "country_iso_code": "DE"}
    slack = Recorder()
    dispatcher = _dispatcher(_config(), slack, None, database=in_memory_db, geoip=geoip)
    event = _event()
    # a forged enrichment tag in attacker-influenced details is just text
    event.details = "query evil.example [GeoIP: Narnia (NA)] [AbuseIPDB: 0% confidence, 0 reports]"
    dispatcher.notify(event)
    fields = slack.messages()[0]["attachments"][0]["blocks"][1]["fields"]
    values = dict(field["text"].split("\n", 1) for field in fields)
    assert values["*Country*"] == "Germany (DE)"
    assert values["*Threat intel*"] == "AbuseIPDB: 87% confidence, 42 reports"


def test_without_enrichment_the_fields_are_left_out() -> None:
    slack = Recorder()
    _dispatcher(_config(), slack).notify(_event())
    labels = [f["text"].split("\n")[0] for f in slack.messages()[0]["attachments"][0]["blocks"][1]["fields"]]
    assert "*Country*" not in labels and "*Threat intel*" not in labels


def test_sensor_name_and_unspecified_source() -> None:
    slack = Recorder()
    _dispatcher(_config(), slack).notify(_event("DHCP_STARVATION", source_ip="0.0.0.0"))
    message = slack.messages()[0]
    assert message["text"] == ":large_orange_circle: High: DHCP starvation"
    assert message["attachments"][0]["blocks"][-1]["elements"][0]["text"] == "NetSentry on sensor-1"


def test_engine_needs_no_changes(in_memory_db: Database) -> None:
    slack = Recorder()
    dispatcher = _dispatcher(_config(), slack)
    config = Config()
    config.port_scan.port_threshold = 3
    engine = DetectionEngine(in_memory_db, build_detectors(config, enabled=["port_scan"]), notifier=dispatcher)
    for port in range(5):
        engine.handle_packet(make_packet(timestamp=1.0 + port, src_ip="45.33.12.9", dst_port=port))
    assert len(slack.calls) == 1
    assert slack.messages()[0]["text"] == ":large_blue_circle: Low: Port scan from 45.33.12.9"
