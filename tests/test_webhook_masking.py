"""Tests for :func:`src.webhooks.urls.mask_url`: a webhook URL is a secret
and only its host and the last 4 characters of its path may be shown."""

from __future__ import annotations

import pytest

from src.webhooks.urls import mask_url

SLACK = "https://hooks.slack.com/services/T0SECRET/B0SECRET/xoxSecretTokenWXYZ"
TEAMS = (
    "https://prod-12.westus.logic.azure.com:443/workflows/0123456789abcdef/triggers/manual/"
    "paths/invoke?api-version=2016-06-01&sp=%2Ftriggers&sv=1.0&sig=SuperSecretSignature"
)


def test_slack_url_keeps_only_host_and_last_four() -> None:
    masked = mask_url(SLACK)
    assert masked == "hooks.slack.com/...WXYZ"
    for secret in ("T0SECRET", "B0SECRET", "xoxSecretToken", "https"):
        assert secret not in masked


def test_teams_url_never_shows_the_signature() -> None:
    masked = mask_url(TEAMS)
    assert masked == "prod-12.westus.logic.azure.com/...voke"
    assert "SuperSecretSignature" not in masked
    assert "0123456789abcdef" not in masked
    assert "443" not in masked


def test_credentials_are_never_shown() -> None:
    masked = mask_url("https://admin:hunter2@chat.example.org/hooks/abcdefgh1234")
    assert masked == "chat.example.org/...1234"
    assert "hunter2" not in masked and "admin" not in masked


def test_a_trailing_slash_is_ignored() -> None:
    assert mask_url("https://hooks.slack.com/services/T/B/abcdefgh/") == "hooks.slack.com/...efgh"


def test_short_paths_show_nothing_of_the_path() -> None:
    assert mask_url("https://hooks.slack.com/abcd") == "hooks.slack.com/..."
    assert mask_url("https://hooks.slack.com") == "hooks.slack.com/..."


@pytest.mark.parametrize(
    ("value", "expected"),
    [("", "(no URL)"), ("   ", "(no URL)"), (None, "(no URL)"), ("not a url", "(invalid URL)"),
     ("https://[::1/x", "(invalid URL)")],
)
def test_unusable_values(value: object, expected: str) -> None:
    assert mask_url(value) == expected


def test_host_is_lower_cased() -> None:
    assert mask_url("https://HOOKS.Slack.COM/services/T/B/abcdEFGH") == "hooks.slack.com/...EFGH"
