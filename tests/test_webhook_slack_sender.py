"""Tests for :class:`src.webhooks.slack.SlackChannel` delivery. All HTTP goes
to a fake post function, all waiting to a fake sleep and a fake clock."""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pytest
import requests

from src.config import SlackConfig
from src.webhooks.alert import Alert
from src.webhooks.slack import SlackChannel
from tests.siem_helpers import FakeClock

URL = "https://hooks.slack.com/services/T0SECRET/B0SECRET/xoxSecretTokenWXYZ"
SECRET_PARTS = ("T0SECRET", "B0SECRET", "xoxSecretToken")


class FakeResponse:
    def __init__(self, status: int, text: str = "ok", headers: Optional[Dict[str, str]] = None) -> None:
        self.status_code = status
        self.text = text
        self.headers = headers or {}


class FakePost:
    def __init__(self, *answers: Any, default: Any = None) -> None:
        self.answers = list(answers)
        self.default = default if default is not None else FakeResponse(200)
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        answer = self.answers.pop(0) if self.answers else self.default
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _alert(severity: str = "high") -> Alert:
    return Alert("BEACONING", "Beaconing", severity, "45.33.12.9",
                 datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc), "every 60s")


def _channel(post: FakePost, clock: Optional[FakeClock] = None, **settings: Any) -> SlackChannel:
    values: Dict[str, Any] = {"enabled": True, "webhook_url": URL}
    values.update(settings)
    return SlackChannel(SlackConfig(**values), post=post, sleep=lambda s: None,
                        clock=clock or FakeClock(), background=False)


def _no_secret(text: str) -> None:
    for part in SECRET_PARTS:
        assert part not in text


def test_sends_the_block_kit_message() -> None:
    post = FakePost()
    channel = _channel(post)
    channel.notify(_alert())
    assert len(post.calls) == 1
    call = post.calls[0]
    assert call["url"] == URL
    assert call["allow_redirects"] is False and call["verify"] is True
    message = json.loads(call["data"])
    assert message["attachments"][0]["blocks"][0]["text"]["text"] == "Beaconing"
    assert channel.sent == 1


def test_invalid_url_disables_only_this_channel(caplog: pytest.LogCaptureFixture) -> None:
    post = FakePost()
    with caplog.at_level(logging.ERROR, logger="netsentry.notifications"):
        channel = _channel(post, webhook_url="http://hooks.slack.com/services/T0SECRET/B0SECRET/xoxSecretTokenWXYZ")
    assert not channel.usable
    assert channel.error == "invalid webhook URL: the webhook URL must use https"
    channel.notify(_alert())
    assert post.calls == []
    assert "Slack notifications are disabled: invalid webhook URL" in caplog.text
    assert "hooks.slack.com/...WXYZ" in caplog.text
    _no_secret(caplog.text)


def test_disabled_channel_does_nothing() -> None:
    post = FakePost()
    channel = _channel(post, enabled=False)
    channel.notify(_alert())
    assert post.calls == [] and not channel.usable and channel.error is None


def test_custom_host_logs_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="netsentry.notifications"):
        channel = SlackChannel(
            SlackConfig(enabled=True, webhook_url="https://chat.example.org/hooks/abc", allow_custom_host=True),
            post=FakePost(), resolver=lambda host: ["93.184.216.34"], background=False,
        )
    assert channel.usable
    assert "custom webhook host chat.example.org (allow_custom_host: true)" in caplog.text


def test_wrong_host_without_allow_custom_host_is_disabled() -> None:
    channel = _channel(FakePost(), webhook_url="https://chat.example.org/hooks/abc")
    assert not channel.usable and "allow_custom_host" in (channel.error or "")


def test_429_retries_within_bounds_then_warns(caplog: pytest.LogCaptureFixture) -> None:
    waits: List[float] = []
    post = FakePost(default=FakeResponse(429, "rate_limited", {"Retry-After": "90"}))
    channel = SlackChannel(SlackConfig(enabled=True, webhook_url=URL), post=post, sleep=waits.append,
                           clock=FakeClock(), background=False)
    with caplog.at_level(logging.WARNING, logger="netsentry.notifications"):
        result = channel.deliver(channel.encode(_alert()))
    assert result.outcome == "rate_limited"
    assert len(post.calls) == 3 and waits == [30.0, 30.0]
    assert (
        "Slack notification to hooks.slack.com/...WXYZ failed: HTTP 429 (rate_limited) after 2 retries"
        in caplog.text
    )
    # a rate limit is not a config error: the next alert is tried again
    channel.notify(_alert())
    assert len(post.calls) == 6


@pytest.mark.parametrize(("status", "code"), [(404, "no_service"), (403, "invalid_token"),
                                             (404, "channel_not_found"), (410, "channel_is_archived")])
def test_config_errors_are_logged_once_and_not_retried(
    caplog: pytest.LogCaptureFixture, status: int, code: str
) -> None:
    post = FakePost(FakeResponse(status, code))
    channel = _channel(post)
    with caplog.at_level(logging.WARNING, logger="netsentry.notifications"):
        for _ in range(5):
            channel.notify(_alert())
    assert len(post.calls) == 1  # never hammered again
    errors = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(errors) == 1
    assert f"rejected the message (HTTP {status} ({code}))" in errors[0].getMessage()
    assert "until NetSentry restarts" in errors[0].getMessage()
    assert channel.config_error == f"HTTP {status} ({code})"
    _no_secret(caplog.text)


def test_other_failures_are_warned_at_most_once_a_minute(caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    post = FakePost(default=requests.exceptions.ConnectTimeout(f"timed out: {URL}"))
    channel = _channel(post, clock)
    with caplog.at_level(logging.WARNING, logger="netsentry.notifications"):
        for _ in range(4):
            channel.notify(_alert())
            clock.advance(10)
        clock.advance(60)
        channel.notify(_alert())
    warnings = [r.getMessage() for r in caplog.records]
    assert len(warnings) == 2
    assert warnings[0].endswith("failed: timed out")
    assert warnings[1].endswith("failed: timed out (3 more failure(s) since the last warning)")
    assert channel.failed == 5 and channel.config_error is None
    _no_secret(caplog.text)


def test_a_redirect_is_a_config_error() -> None:
    post = FakePost(FakeResponse(301, "", {"Location": "https://evil.example/"}))
    channel = _channel(post)
    channel.notify(_alert())
    assert channel.config_error == "HTTP 301 redirect, not followed"
    assert len(post.calls) == 1


def test_an_unexpected_error_never_escapes() -> None:
    channel = _channel(FakePost(default=RuntimeError("boom")))
    result = channel.deliver(channel.encode(_alert()))
    assert result.outcome == "error"


def test_invalid_mention_is_ignored_with_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="netsentry.notifications"):
        channel = _channel(FakePost(), mention="everyone")
    assert channel.mention is None and channel.usable
    assert "notifications.slack.mention is ignored" in caplog.text


def test_background_delivery_never_blocks_the_caller() -> None:
    release = threading.Event()
    calls: List[bytes] = []

    def slow_post(url: str, **kwargs: Any) -> FakeResponse:
        release.wait(10)
        calls.append(kwargs["data"])
        return FakeResponse(200)

    channel = SlackChannel(SlackConfig(enabled=True, webhook_url=URL), post=slow_post, sleep=lambda s: None)
    try:
        started = time.perf_counter()
        for _ in range(20):
            channel.notify(_alert())
        assert time.perf_counter() - started < 1.0  # the webhook is still "hanging"
    finally:
        release.set()
        channel.close(timeout=5.0)
    assert len(calls) == 20
    assert channel.sent == 20
