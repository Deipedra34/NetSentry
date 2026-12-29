"""Incident messages on the notification channels (src/notifications.py)."""

from __future__ import annotations

import json
from typing import Any, List, Tuple
from unittest.mock import MagicMock

import pytest

from src.config import Config
from src.incidents.scoring import Score
from src.notifications import NotificationDispatcher
from tests.incident_helpers import incident


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> List[Tuple[str, Any]]:
    """What each direct channel would have sent."""
    calls: List[Tuple[str, Any]] = []
    for name in ("discord", "telegram", "email"):
        monkeypatch.setattr(
            NotificationDispatcher, f"_send_{name}", lambda self, event, name=name: calls.append((name, event))
        )
    return calls


def _dispatcher(*channels: str) -> NotificationDispatcher:
    config = Config()
    for name in channels:
        getattr(config.notifications, name).enabled = True
    return NotificationDispatcher(config)


def test_every_enabled_channel_gets_the_incident(sent: List[Tuple[str, Any]]) -> None:
    item = incident(id=7, stages=["reconnaissance", "impact"], score=Score(base=75, stages=8), event_count=12)
    _dispatcher("discord", "email").notify_incident(item)
    assert [name for name, _ in sent] == ["discord", "email"]
    event = sent[0][1]
    assert event.event_type == "INCIDENT"
    assert event.source_ip == "host 192.0.2.1"
    assert event.details == (
        "2-stage activity by host 192.0.2.1, up to Impact. Severity critical, score 83/100, 12 event(s). "
        "Stages: Reconnaissance, Impact. Incident #7"
    )


def test_the_note_is_never_sent(sent: List[Tuple[str, Any]]) -> None:
    _dispatcher("telegram").notify_incident(incident(id=7, note="private remark"))
    assert "private remark" not in str(sent)


def test_chat_channels_apply_their_own_min_severity() -> None:
    dispatcher = _dispatcher()
    wants_critical = MagicMock(usable=True, min_severity="critical", label="Slack")
    broken = MagicMock(usable=True, min_severity="low", label="Teams")
    broken.notify.side_effect = RuntimeError("boom")
    unusable = MagicMock(usable=False)
    dispatcher.webhook_channels = [broken, wants_critical, unusable]
    dispatcher.notify_incident(incident(id=7, score=Score(base=55)))
    broken.notify.assert_called_once()
    wants_critical.notify.assert_not_called()
    unusable.notify.assert_not_called()
    dispatcher.notify_incident(incident(id=7, score=Score(base=75)))
    assert wants_critical.notify.call_args.args[0].title == "Incident #7: critical"


def test_slack_and_teams_sanitize_the_message() -> None:
    from src.webhooks.slack import build_slack_message
    from src.webhooks.teams import build_teams_message

    dispatcher = _dispatcher()
    channel = MagicMock(usable=True, min_severity="low")
    dispatcher.webhook_channels = [channel]
    # an actor key can't hold such text; the message would be safe even if
    dispatcher.notify_incident(incident(id=7, actor_key="ip:<!channel> <https://evil.example|x>"))
    alert = channel.notify.call_args.args[0]
    slack = json.dumps(build_slack_message(alert))
    assert "<!channel>" not in slack and "<https://evil.example" not in slack
    assert "https://evil.example" not in json.dumps(build_teams_message(alert))
