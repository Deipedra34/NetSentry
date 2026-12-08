"""Tests for main.py's --notify-test: one labeled test message per enabled
channel, a result line for each that never shows a webhook URL, and no
packet capture. All HTTP is faked."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterator, List
from unittest.mock import MagicMock, patch

import pytest
import requests
import yaml

import main

SLACK_URL = "https://hooks.slack.com/services/T0SECRET/B0SECRET/xoxSecretTokenWXYZ"
TEAMS_URL = ("https://prod-1.westus.logic.azure.com:443/workflows/0123456789abcdef/triggers/manual/paths/invoke"
             "?api-version=2016-06-01&sig=SuperSecretSignature")
SECRETS = ("T0SECRET", "B0SECRET", "xoxSecretToken", "SuperSecretSignature", "0123456789abcdef")


class FakeResponse:
    def __init__(self, status: int, text: str = "", headers: Dict[str, str] | None = None) -> None:
        self.status_code = status
        self.text = text
        self.headers = headers or {}


@pytest.fixture(autouse=True)
def fake_sleep(monkeypatch: pytest.MonkeyPatch) -> Iterator[MagicMock]:
    """Fails loudly if anything starts capture, opens the database or
    builds detectors. Webhook retries wait on this fake sleep (channels
    look time.sleep up when they're created), never for real."""
    monkeypatch.delenv("NETSENTRY_SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("NETSENTRY_TEAMS_WEBHOOK_URL", raising=False)
    with patch("main.NetworkSniffer") as sniffer, patch("main.build_detectors") as detectors, \
            patch("main.Database") as database, patch("main.setup_logging"), \
            patch("src.webhooks.channel.time.sleep") as sleep:
        yield sleep
        sniffer.assert_not_called()
        detectors.assert_not_called()
        database.assert_not_called()


def _config(tmp_path: Path, notifications: Dict[str, Any]) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"notifications": notifications}), encoding="utf-8")
    return path


def _run(config: Path, post: Any, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    with patch("requests.post", side_effect=post):
        code = main.main(["-c", str(config), "--notify-test"])
    return code, capsys.readouterr().out


def _lines(output: str) -> List[str]:
    return [line.strip() for line in output.splitlines() if line.strip().startswith("[")]


def test_sends_a_labeled_test_to_slack_and_teams(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sent: List[Dict[str, Any]] = []

    def post(url: str, **kwargs: Any) -> FakeResponse:
        sent.append({"url": url, "message": json.loads(kwargs["data"])})
        return FakeResponse(200 if "slack" in url else 202, "ok")

    config = _config(tmp_path, {
        "slack": {"enabled": True, "webhook_url": SLACK_URL, "mention": "channel"},
        "teams": {"enabled": True, "webhook_url": TEAMS_URL, "mention": "SecOps"},
    })
    code, output = _run(config, post, capsys)
    assert code == 0
    assert "Sending a test notification (no action needed) to 2 channel(s):" in output
    assert _lines(output) == [
        "[OK] Slack (hooks.slack.com/...WXYZ): sent (HTTP 2xx)",
        "[OK] Teams (prod-1.westus.logic.azure.com/...voke): sent (HTTP 2xx)",
    ]
    for secret in SECRETS:
        assert secret not in output

    slack, teams = sent[0]["message"], sent[1]["message"]
    slack_text = json.dumps(slack)
    assert "NetSentry test notification, no action needed" in slack_text
    assert "<!channel>" not in slack_text  # a test never pings anyone
    teams_text = json.dumps(teams, ensure_ascii=False)
    assert "NetSentry test notification, no action needed" in teams_text
    assert "Attention: SecOps" not in teams_text


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (
            FakeResponse(404, "no_service"),
            "[FAILED] Slack (hooks.slack.com/...WXYZ): rejected (HTTP 4xx): HTTP 404 (no_service)",
        ),
        (
            FakeResponse(403, "invalid_token"),
            "[FAILED] Slack (hooks.slack.com/...WXYZ): rejected (HTTP 4xx): HTTP 403 (invalid_token)",
        ),
        (
            requests.exceptions.ConnectTimeout(f"timed out {SLACK_URL}"),
            "[FAILED] Slack (hooks.slack.com/...WXYZ): failed: timed out",
        ),
        (requests.exceptions.ConnectionError(f"Max retries exceeded with url: {SLACK_URL}"),
         "[FAILED] Slack (hooks.slack.com/...WXYZ): failed: could not connect"),
    ],
)
def test_failures_are_reported_without_the_url(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], answer: Any, expected: str
) -> None:
    def post(url: str, **kwargs: Any) -> FakeResponse:
        if isinstance(answer, BaseException):
            raise answer
        return answer

    config = _config(tmp_path, {"slack": {"enabled": True, "webhook_url": SLACK_URL}})
    code, output = _run(config, post, capsys)
    assert code == 1
    assert _lines(output) == [expected]
    for secret in SECRETS:
        assert secret not in output


def test_server_errors_show_the_status_class(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fake_sleep: MagicMock
) -> None:
    config = _config(tmp_path, {"teams": {"enabled": True, "webhook_url": TEAMS_URL}})
    code, output = _run(config, lambda url, **kw: FakeResponse(500, headers={"Retry-After": "4"}), capsys)
    assert code == 1
    assert [call.args[0] for call in fake_sleep.call_args_list] == [4.0, 4.0]
    assert _lines(output) == [
        "[FAILED] Teams (prod-1.westus.logic.azure.com/...voke): failed (HTTP 5xx): HTTP 500 after 2 retries"
    ]


def test_invalid_url_is_reported_and_nothing_is_sent(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    post = MagicMock()
    config = _config(tmp_path, {"slack": {"enabled": True, "webhook_url": "http://hooks.slack.com/services/T0SECRET/x"}})
    code, output = _run(config, post, capsys)
    assert code == 1
    assert _lines(output) == [
        "[FAILED] Slack (hooks.slack.com/...ET/x): not sent: invalid webhook URL: the webhook URL must use https"
    ]
    post.assert_not_called()
    assert "T0SECRET" not in output


def test_the_existing_channels_are_tested_too(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = _config(tmp_path, {
        "discord": {"enabled": True, "webhook_url": "https://discord.com/api/webhooks/1/discordSecret"},
        "telegram": {"enabled": True, "bot_token": "123456:telegramSecret", "chat_id": "42"},
    })
    with patch("src.notifications.urllib.request.urlopen",
               side_effect=[
                   None, OSError("<urlopen error https://api.telegram.org/bot123456:telegramSecret/x>")
               ]) as urlopen:
        code, output = _run(config, MagicMock(), capsys)
    assert code == 1
    lines = _lines(output)
    assert lines[0] == "[OK] Discord: sent"
    assert lines[1].startswith("[FAILED] Telegram: failed:")
    assert "telegramSecret" not in output and "discordSecret" not in output
    discord_payload = json.loads(urlopen.call_args_list[0].args[0].data)
    assert "NetSentry test notification, no action needed" in json.dumps(discord_payload)


def test_no_channel_enabled(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, output = _run(_config(tmp_path, {}), MagicMock(), capsys)
    assert code == 1
    assert "No notification channels are enabled" in output


def test_environment_url_is_used_and_still_masked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NETSENTRY_SLACK_WEBHOOK_URL", SLACK_URL)
    urls: List[str] = []

    def post(url: str, **kwargs: Any) -> FakeResponse:
        urls.append(url)
        return FakeResponse(200, "ok")

    config = _config(tmp_path, {"slack": {"enabled": True, "webhook_url": "https://hooks.slack.com/services/file/x/yyyy"}})
    code, output = _run(config, post, capsys)
    assert code == 0
    assert urls == [SLACK_URL]
    assert "hooks.slack.com/...WXYZ" in output and "xoxSecretToken" not in output
