"""The incidents section of config.yaml (src/config.py)."""

from __future__ import annotations

from pathlib import Path

from src.config import IncidentsConfig, load_config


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
