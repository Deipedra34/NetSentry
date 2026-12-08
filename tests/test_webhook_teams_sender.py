"""Tests for :class:`src.webhooks.teams.TeamsChannel` delivery. All HTTP goes
to a fake post function, all waiting to a fake sleep."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pytest
import requests

from src.config import TeamsConfig
from src.webhooks.alert import Alert
from src.webhooks.teams import TeamsChannel
from tests.siem_helpers import FakeClock

URL = ("https://prod-12.westus.logic.azure.com:443/workflows/0123456789abcdef/triggers/manual/paths/invoke"
       "?api-version=2016-06-01&sig=SuperSecretSignature")


class FakeResponse:
    def __init__(self, status: int, text: str = "", headers: Optional[Dict[str, str]] = None) -> None:
        self.status_code = status
        self.text = text
        self.headers = headers or {}


class FakePost:
    def __init__(self, *answers: Any, default: Any = None) -> None:
        self.answers = list(answers)
        self.default = default if default is not None else FakeResponse(202)
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        answer = self.answers.pop(0) if self.answers else self.default
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _alert() -> Alert:
    return Alert("ARP_SPOOF", "ARP spoof", "high", "10.0.0.7",
                 datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc), "10.0.0.1 claimed by two MACs")


def _channel(post: FakePost, waits: Optional[List[float]] = None, **settings: Any) -> TeamsChannel:
    values: Dict[str, Any] = {"enabled": True, "webhook_url": URL}
    values.update(settings)
    return TeamsChannel(TeamsConfig(**values), post=post, sleep=(waits.append if waits is not None else lambda s: None),
                        clock=FakeClock(), background=False)


def test_posts_the_adaptive_card() -> None:
    post = FakePost()
    channel = _channel(post, dashboard_url="https://netsentry.example.com/")
    channel.notify(_alert())
    assert len(post.calls) == 1 and channel.sent == 1
    call = post.calls[0]
    assert call["url"] == URL
    assert call["allow_redirects"] is False and call["verify"] is True
    message = json.loads(call["data"])
    assert message["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert message["attachments"][0]["content"]["actions"][0]["url"] == "https://netsentry.example.com/"


def test_202_accepted_counts_as_sent() -> None:
    channel = _channel(FakePost(FakeResponse(202)))
    assert channel.send_test(_alert()).ok


@pytest.mark.parametrize("url", [
    "https://teams.example.org/hook",            # not a Microsoft host
    "http://prod-12.westus.logic.azure.com/x",   # not https
    "https://10.0.0.5/workflows/x",              # private address
])
def test_invalid_urls_disable_the_channel(url: str, caplog: pytest.LogCaptureFixture) -> None:
    post = FakePost()
    with caplog.at_level(logging.ERROR, logger="netsentry.notifications"):
        channel = _channel(post, webhook_url=url)
    channel.notify(_alert())
    assert not channel.usable and post.calls == []
    assert "Teams notifications are disabled: invalid webhook URL" in caplog.text


def test_429_and_5xx_are_retried_within_bounds() -> None:
    waits: List[float] = []
    post = FakePost(FakeResponse(429, headers={"Retry-After": "3"}), FakeResponse(503), FakeResponse(202))
    channel = _channel(post, waits)
    assert channel.send_test(_alert()).ok
    assert waits == [3.0, 2.0]
    assert len(post.calls) == 3


def test_gives_up_after_the_retries(caplog: pytest.LogCaptureFixture) -> None:
    waits: List[float] = []
    post = FakePost(default=FakeResponse(502))
    channel = _channel(post, waits)
    with caplog.at_level(logging.WARNING, logger="netsentry.notifications"):
        result = channel.send_test(_alert())
    assert result.outcome == "server_error" and len(post.calls) == 3
    assert waits == [1.0, 2.0]
    assert (
        "Teams notification to prod-12.westus.logic.azure.com/...voke failed: HTTP 502 after 2 retries"
        in caplog.text
    )
    assert channel.config_error is None


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_config_errors_log_once_and_stop(status: int, caplog: pytest.LogCaptureFixture) -> None:
    post = FakePost(FakeResponse(status))
    channel = _channel(post)
    with caplog.at_level(logging.WARNING, logger="netsentry.notifications"):
        for _ in range(4):
            channel.notify(_alert())
    assert len(post.calls) == 1
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(messages) == 1
    assert f"Teams webhook prod-12.westus.logic.azure.com/...voke rejected the message (HTTP {status})" in messages[0]
    assert "SuperSecretSignature" not in caplog.text and "0123456789abcdef" not in caplog.text


def test_other_4xx_is_a_plain_failure_and_is_tried_again() -> None:
    post = FakePost(FakeResponse(413), FakeResponse(202))
    channel = _channel(post)
    channel.notify(_alert())
    channel.notify(_alert())
    assert len(post.calls) == 2
    assert channel.config_error is None and channel.sent == 1 and channel.failed == 1


def test_timeout_is_reported_without_the_url() -> None:
    channel = _channel(FakePost(default=requests.exceptions.ReadTimeout(f"timed out reading {URL}")))
    result = channel.send_test(_alert())
    assert result.outcome == "timeout" and result.detail == "timed out"
