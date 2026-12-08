"""Tests for :mod:`src.webhooks.sanitize`: hostile event text must never
become a Slack/Teams mention, link, tag or extra line."""

from __future__ import annotations

import re

import pytest

from src.webhooks.sanitize import (
    ZERO_WIDTH_SPACE as ZWSP,
)
from src.webhooks.sanitize import (
    defang,
    neutralize_broadcast_mentions,
    slack_text,
    teams_text,
)

# what a crafted DNS name / certificate field might carry
HOSTILE = [
    "<!channel> urgent",
    "<!here|here>",
    "<!everyone>",
    "<!subteam^S0123ABCD>",
    "<@U12345678>",
    "<#C12345678|general>",
    "<https://evil.example/login|Reset your password>",
    "<mailto:a@evil.example|mail>",
    "@channel @here @everyone @all",
    "[Reset your password](https://evil.example/login)",
    "[x] (https://evil.example)",
    "<at>Alice</at>",
    "&lt;at&gt;Alice&lt;/at&gt;",
    "<b>bold</b><script>alert(1)</script>",
    "evil.example.com\n<!channel>",
]


@pytest.mark.parametrize("payload", HOSTILE)
def test_slack_output_has_no_angle_brackets_or_live_mentions(payload: str) -> None:
    text = slack_text(payload)
    assert "<" not in text and ">" not in text  # Slack's only link/mention syntax
    assert not re.search(r"@(channel|here|everyone|all)\b", text)
    assert "://" not in text
    assert "\n" not in text


@pytest.mark.parametrize("payload", HOSTILE)
def test_teams_output_has_no_tags_links_or_live_mentions(payload: str) -> None:
    text = teams_text(payload)
    assert "<" not in text and ">" not in text
    assert "<at>" not in text.lower()
    assert not re.search(r"\]\s*\(", text)  # no markdown link
    assert not re.search(r"&#?[a-z0-9]+;", text, re.IGNORECASE)  # no decodable entity
    assert not re.search(r"@(channel|here|everyone|all)\b", text)
    assert "://" not in text
    assert "\n" not in text


def test_slack_escapes_the_three_special_characters() -> None:
    assert slack_text("a & b < c > d") == "a &amp; b &lt; c &gt; d"
    assert slack_text("<!channel>") == "&lt;!channel&gt;"
    assert slack_text("<@U123>") == "&lt;@U123&gt;"


def test_slack_link_injection_is_shown_as_inert_text() -> None:
    assert slack_text("<https://evil.example/login|Reset password>") == (
        "&lt;hxxps[:]//evil[.]example/login|Reset password&gt;"
    )


def test_teams_markdown_link_is_broken() -> None:
    assert teams_text("[Reset](https://evil.example)") == f"[Reset]{ZWSP}(hxxps[:]//evil[.]example)"


def test_teams_at_mention_tags_become_harmless_brackets() -> None:
    assert teams_text("<at>Alice</at>") == "‹at›Alice‹/at›"


def test_teams_entities_cannot_be_decoded_into_tags() -> None:
    assert teams_text("&lt;at&gt;") == f"&{ZWSP}lt;at&{ZWSP}gt;"
    assert teams_text("salt & pepper") == "salt & pepper"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://evil.example/x", "hxxps[:]//evil[.]example/x"),
        ("HTTP://Evil.Example", "HxxP[:]//Evil[.]Example"),
        ("ftp://files.example.org/a", "ftp[:]//files[.]example[.]org/a"),
        ("query for a1b2c3.tunnel.example.net", "query for a1b2c3[.]tunnel[.]example[.]net"),
        ("10.0.0.5:22 and 2001:db8::1", "10.0.0.5:22 and 2001:db8::1"),
        ("entropy 3.5 > 3.2", "entropy 3.5 > 3.2"),
        ("xn--80ak6aa92e.com", "xn--80ak6aa92e[.]com"),
    ],
)
def test_defang(raw: str, expected: str) -> None:
    assert defang(raw) == expected


def test_broadcast_mentions_get_a_zero_width_space() -> None:
    assert neutralize_broadcast_mentions("@channel @Here @everyone @all") == (
        f"@{ZWSP}channel @{ZWSP}Here @{ZWSP}everyone @{ZWSP}all"
    )
    # ordinary @ text is untouched
    assert neutralize_broadcast_mentions("user@example @channels") == "user@example @channels"


@pytest.mark.parametrize("sanitize", [slack_text, teams_text])
def test_control_characters_are_made_visible(sanitize) -> None:
    text = sanitize("line1\r\nline2\x00\x1b[31m end")
    assert text.startswith("line1\\r\\nline2\\x00\\x1b[31m\\u2028end")
    assert not any(ord(char) < 0x20 for char in text)


@pytest.mark.parametrize("sanitize", [slack_text, teams_text])
def test_overlong_fields_are_capped(sanitize) -> None:
    text = sanitize("a" * 10000, 500)
    assert len(text) == 500
    assert text.endswith("[truncated]")


def test_escaping_never_pushes_slack_text_over_the_limit() -> None:
    text = slack_text("<" * 5000, 3000)
    assert 2900 <= len(text) <= 3000
    # an escape sequence is never cut in half before the truncation mark
    assert re.search(r"&lt;\.\.\.\[truncated\]$", text)


def test_invalid_utf8_is_safe() -> None:
    raw = b"\xff\xfe.evil.example".decode("utf-8", errors="surrogateescape")
    for sanitize in (slack_text, teams_text):
        sanitize(raw).encode("utf-8")  # must not raise


def test_non_string_values() -> None:
    assert slack_text(42) == "42"
    assert teams_text(None) == "None"
