"""The assets section of config.yaml (src/config.py)."""

from __future__ import annotations

from pathlib import Path

from src.config import AssetsConfig, load_config


def test_defaults() -> None:
    settings = load_config(None).assets
    assert settings == AssetsConfig()
    assert settings.enabled and settings.alert_on_new_device and settings.os_hints
    assert (settings.learning_hours, settings.new_device_severity) == (24, "medium")
    assert (settings.max_assets, settings.max_ips_per_asset, settings.max_services_per_asset) == (5000, 32, 256)
    assert (settings.flush_interval_seconds, settings.online_threshold_minutes, settings.stale_after_days) == (
        10, 15, 90)
    assert (settings.mac_flood.enabled, settings.mac_flood.max_new_macs, settings.mac_flood.window_seconds) == (
        True, 30, 60)
    assert settings.oui_paths == ["data/oui.csv"] and settings.local_networks == []


def test_anything_that_reveals_names_is_off_by_default() -> None:
    settings = AssetsConfig()
    assert not settings.collect_hostnames
    assert not settings.include_hostname_in_alerts
    assert not settings.alert_on_randomized_mac


def test_values_are_read_from_yaml(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("assets:\n  learning_hours: 2\n  local_networks: [10.0.0.0/24]\n"
                    "  mac_flood:\n    max_new_macs: 9\n")
    settings = load_config(path).assets
    assert settings.learning_hours == 2
    assert settings.local_networks == ["10.0.0.0/24"]
    assert settings.mac_flood.max_new_macs == 9
    assert settings.mac_flood.window_seconds == 60
