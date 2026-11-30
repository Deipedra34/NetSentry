"""Tests for the slack and teams sections of :mod:`src.config`."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.config import Config, load_config

SLACK_ENV = "NETSENTRY_SLACK_WEBHOOK_URL"
TEAMS_ENV = "NETSENTRY_TEAMS_WEBHOOK_URL"


@pytest.fixture(autouse=True)
def no_webhook_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SLACK_ENV, raising=False)
    monkeypatch.delenv(TEAMS_ENV, raising=False)


def test_defaults() -> None:
    slack = Config().notifications.slack
    assert (slack.enabled, slack.webhook_url, slack.min_severity) == (False, "", "low")
    assert (slack.include_details, slack.mention, slack.dashboard_url) == (True, "", "")
    assert (slack.username, slack.icon_emoji, slack.allow_custom_host) == ("NetSentry", ":shield:", False)
    teams = Config().notifications.teams
    assert (teams.enabled, teams.webhook_url, teams.min_severity) == (False, "", "low")
    assert (teams.include_details, teams.mention, teams.dashboard_url, teams.allow_custom_host) == (True, "", "", False)


def test_shipped_config_yaml_keeps_both_off() -> None:
    config = load_config(Path(__file__).resolve().parent.parent / "config.yaml")
    assert config.notifications.slack.enabled is False
    assert config.notifications.teams.enabled is False
    assert config.notifications.slack.webhook_url == ""


def test_overrides_from_yaml(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        """
notifications:
  slack:
    enabled: true
    webhook_url: "https://hooks.slack.com/services/T000/B000/file-secret"
    min_severity: high
    mention: here
    dashboard_url: "https://netsentry.example.com"
  teams:
    enabled: true
    include_details: false
    allow_custom_host: true
""",
        encoding="utf-8",
    )
    config = load_config(config_file)
    slack = config.notifications.slack
    assert slack.enabled and slack.min_severity == "high" and slack.mention == "here"
    assert slack.webhook_url.endswith("file-secret")
    assert slack.dashboard_url == "https://netsentry.example.com"
    assert slack.username == "NetSentry"  # untouched keys keep their defaults
    teams = config.notifications.teams
    assert teams.enabled and teams.include_details is False and teams.allow_custom_host is True
    # the existing channels are unaffected
    assert config.notifications.discord.enabled is False
    assert config.notifications.cooldown == 300.0


def test_environment_variables_win_over_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        'notifications:\n  slack:\n    webhook_url: "https://hooks.slack.com/services/file"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv(SLACK_ENV, "  https://hooks.slack.com/services/T1/B1/from-env  ")
    monkeypatch.setenv(TEAMS_ENV, "https://prod-01.westus.logic.azure.com/workflows/abc")
    config = load_config(config_file)
    assert config.notifications.slack.webhook_url == "https://hooks.slack.com/services/T1/B1/from-env"
    assert config.notifications.teams.webhook_url == "https://prod-01.westus.logic.azure.com/workflows/abc"


def test_empty_environment_variable_is_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        'notifications:\n  teams:\n    webhook_url: "https://x.logic.azure.com/file"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv(TEAMS_ENV, "")
    assert load_config(config_file).notifications.teams.webhook_url == "https://x.logic.azure.com/file"


def test_environment_variable_without_a_config_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SLACK_ENV, "https://hooks.slack.com/services/T/B/env-only")
    assert load_config(None).notifications.slack.webhook_url.endswith("env-only")


def test_other_environment_overrides_still_work(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETSENTRY_WEB_HOST", "0.0.0.0")
    assert load_config(None).web.host == "0.0.0.0"
