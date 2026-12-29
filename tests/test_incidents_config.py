"""The incidents section of config.yaml (src/config.py)."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import yaml

from src.config import (
    IncidentNotificationsConfig,
    IncidentsConfig,
    check_incidents_config,
    load_config,
    validate_incidents,
)


def test_defaults() -> None:
    settings = IncidentsConfig()
    assert settings.enabled is True
    assert settings.window_seconds == 900
    assert settings.idle_close_seconds == 1800
    assert settings.max_open_incidents == 5000
    assert settings.max_events_per_incident == 5000
    assert settings.link_by_host is True
    assert settings.pivot_window_seconds == 3600
    assert settings.keep_days == 365
    assert settings.stage_overrides == {}
    assert settings.notifications.enabled is False
    assert settings.notifications.min_severity == "high"
    assert settings.notifications.notify_on_escalation is True
    assert settings.notifications.cooldown_seconds == 600
    assert settings.siem_summary is False


def test_loaded_from_yaml(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        "incidents:\n"
        "  window_seconds: 60\n"
        "  stage_overrides: {PORT_SCAN: anomaly}\n"
        "  notifications: {enabled: true, cooldown_seconds: 5}\n",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.incidents.window_seconds == 60
    assert config.incidents.stage_overrides == {"PORT_SCAN": "anomaly"}
    assert config.incidents.notifications.enabled is True
    assert config.incidents.notifications.cooldown_seconds == 5
    assert config.incidents.notifications.min_severity == "high"


def _validated(**values: object) -> tuple[IncidentsConfig, list[str]]:
    settings = IncidentsConfig()
    for name, value in values.items():
        setattr(settings, name, value)
    return settings, validate_incidents(settings)


def test_valid_defaults_give_no_warnings() -> None:
    assert validate_incidents(IncidentsConfig()) == []


def test_numbers_are_clamped() -> None:
    settings, warnings = _validated(window_seconds=1, max_open_incidents=10**9, keep_days=-5)
    assert settings.window_seconds == 10
    assert settings.max_open_incidents == 100_000
    assert settings.keep_days == 0
    assert len(warnings) == 3


def test_non_numbers_fall_back_to_defaults() -> None:
    settings, warnings = _validated(idle_close_seconds="soon", max_events_per_incident=True)
    assert settings.idle_close_seconds == 1800
    assert settings.max_events_per_incident == 5000
    assert len(warnings) == 2


def test_flags_must_be_booleans() -> None:
    settings, warnings = _validated(enabled="yes", link_by_host=1, siem_summary=None)
    assert (settings.enabled, settings.link_by_host, settings.siem_summary) == (True, True, False)
    assert len(warnings) == 3


def test_stage_overrides_keep_only_known_stages() -> None:
    settings, warnings = _validated(stage_overrides={"PORT_SCAN": "impact", "X": "<script>", 5: "other"})
    assert settings.stage_overrides == {"PORT_SCAN": "impact"}
    assert len(warnings) == 2


def test_stage_overrides_must_be_a_mapping() -> None:
    settings, warnings = _validated(stage_overrides=["PORT_SCAN"])
    assert settings.stage_overrides == {}
    assert len(warnings) == 1


def test_notification_settings() -> None:
    settings = IncidentsConfig()
    settings.notifications.min_severity = "CRITICAL"
    assert validate_incidents(settings) == []
    assert settings.notifications.min_severity == "critical"
    settings.notifications.min_severity = "urgent"
    settings.notifications.cooldown_seconds = -1
    settings.notifications.enabled = "on"
    warnings = validate_incidents(settings)
    assert settings.notifications.min_severity == "high"
    assert settings.notifications.cooldown_seconds == 0
    assert settings.notifications.enabled is False
    assert len(warnings) == 3


def test_notifications_not_a_mapping() -> None:
    settings, warnings = _validated(notifications="loud")
    assert isinstance(settings.notifications, IncidentNotificationsConfig)
    assert len(warnings) == 1


def test_check_incidents_config() -> None:
    config = load_config(None)
    config.incidents.window_seconds = 0
    assert len(check_incidents_config(config)) == 1


def test_the_shipped_config_lists_every_setting_with_its_default() -> None:
    path = Path(__file__).resolve().parent.parent / "config.yaml"
    section = yaml.safe_load(path.read_text(encoding="utf-8"))["incidents"]
    assert section == dataclasses.asdict(IncidentsConfig())
