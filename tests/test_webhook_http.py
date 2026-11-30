"""Tests for :mod:`src.webhooks.http`. Every request goes to a fake post
function and every wait to a fake sleep: no network, no real sleeping."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pytest
import requests

from src.webhooks import http
from src.webhooks.http import PostResult, post_json, retry_after, status_class

URL = "https://hooks.slack.com/services/T0/B0/secretTOKEN"


class FakeResponse:
    def __init__(self, status: int, text: str = "", headers: Optional[Dict[str, str]] = None) -> None:
        self.status_code = status
        self.text = text
        self.headers = headers or {}


class FakePost:
    """Answers with the queued responses (or raises queued exceptions) and
    records every call."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


class FakeSleep:
    def __init__(self) -> None:
        self.waits: List[float] = []

    def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)


def _post(fake: FakePost, sleep: Optional[FakeSleep] = None, config_error=lambda s: 400 <= s < 500) -> PostResult:
    return post_json(URL, b'{"text":"x"}', config_error, post=fake, sleep=sleep or FakeSleep())


def test_success() -> None:
    fake = FakePost(FakeResponse(200, "ok"))
    result = _post(fake)
    assert result == PostResult("sent", 200, "HTTP 200")
    assert result.ok


def test_request_safeguards() -> None:
    fake = FakePost(FakeResponse(202))
    _post(fake)
    call = fake.calls[0]
    assert call["allow_redirects"] is False
    assert call["verify"] is True
    assert call["timeout"] == (http.CONNECT_TIMEOUT, http.READ_TIMEOUT)
    assert call["data"] == b'{"text":"x"}'
    assert call["headers"]["Content-Type"].startswith("application/json")


def test_redirects_are_not_followed_and_count_as_config_errors() -> None:
    fake = FakePost(FakeResponse(302, headers={"Location": "https://evil.example/"}))
    result = _post(fake)
    assert result.outcome == "config_error"
    assert "redirect, not followed" in result.detail
    assert len(fake.calls) == 1


def test_429_retries_with_retry_after_then_succeeds() -> None:
    sleep = FakeSleep()
    fake = FakePost(FakeResponse(429, headers={"Retry-After": "7"}), FakeResponse(200))
    assert _post(fake, sleep).ok
    assert sleep.waits == [7.0]
    assert len(fake.calls) == 2


def test_429_gives_up_after_the_bounded_retries() -> None:
    sleep = FakeSleep()
    fake = FakePost(*[FakeResponse(429, "rate_limited", {"Retry-After": "120"}) for _ in range(3)])
    result = _post(fake, sleep)
    assert result.outcome == "rate_limited"
    assert result.detail == "HTTP 429 (rate_limited) after 2 retries"
    assert len(fake.calls) == 1 + http.MAX_RETRIES
    assert sleep.waits == [30.0, 30.0]  # capped


def test_5xx_retries_with_backoff_when_no_retry_after() -> None:
    sleep = FakeSleep()
    fake = FakePost(FakeResponse(503), FakeResponse(502), FakeResponse(500))
    result = _post(fake, sleep)
    assert result.outcome == "server_error"
    assert sleep.waits == [1.0, 2.0]


def test_5xx_then_success() -> None:
    fake = FakePost(FakeResponse(500), FakeResponse(200))
    assert _post(fake).ok


@pytest.mark.parametrize(("status", "body"), [(400, "invalid_payload"), (403, "invalid_token"),
                                             (404, "no_service"), (404, "channel_not_found")])
def test_4xx_is_a_config_error_without_retry(status: int, body: str) -> None:
    sleep = FakeSleep()
    fake = FakePost(FakeResponse(status, body))
    result = _post(fake, sleep)
    assert result == PostResult("config_error", status, f"HTTP {status} ({body})")
    assert len(fake.calls) == 1 and sleep.waits == []


def test_statuses_the_caller_does_not_call_config_errors() -> None:
    fake = FakePost(FakeResponse(413, "too big"))
    result = _post(fake, config_error=lambda s: s in (400, 401, 403, 404))
    assert result.outcome == "http_error"
    assert result.detail == "HTTP 413"  # odd bodies are left out


def test_error_bodies_that_are_not_codes_are_left_out() -> None:
    fake = FakePost(FakeResponse(404, "<html>" + URL + "</html>"))
    assert _post(fake).detail == "HTTP 404"


@pytest.mark.parametrize(
    ("error", "outcome"),
    [
        (requests.exceptions.ConnectTimeout(f"timeout connecting to {URL}"), "timeout"),
        (requests.exceptions.ReadTimeout(f"read timeout {URL}"), "timeout"),
        (requests.exceptions.SSLError(f"certificate verify failed for {URL}"), "tls_error"),
        (requests.exceptions.ConnectionError(f"Max retries exceeded with url: {URL}"), "connection_error"),
        (requests.exceptions.InvalidURL(URL), "connection_error"),
    ],
)
def test_network_errors_never_leak_the_url(error: Exception, outcome: str) -> None:
    sleep = FakeSleep()
    result = _post(FakePost(error), sleep)
    assert result.outcome == outcome
    assert "secretTOKEN" not in result.detail and "hooks.slack.com" not in result.detail
    assert sleep.waits == []  # no retry on network errors


def test_retry_after() -> None:
    now = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
    assert retry_after("5") == 5.0
    assert retry_after("1.5") == 1.5
    assert retry_after("-3") == 0.0
    assert retry_after("Mon, 30 Nov 2026 12:00:20 GMT", now) == 20.0
    assert retry_after("Mon, 30 Nov 2026 11:00:00 GMT", now) == 0.0
    assert retry_after("soon") is None
    assert retry_after(None) is None


def test_status_class() -> None:
    assert [status_class(s) for s in (200, 302, 404, 503)] == ["2xx", "3xx", "4xx", "5xx"]
