"""The assets section of config.yaml (src/config.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.config import ASSETS_LIMITS, AssetsConfig, Config, check_assets_config, load_config, validate_assets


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


def test_valid_settings_give_no_warnings() -> None:
    settings = AssetsConfig(local_networks=["192.0.2.0/24", "2001:db8::/64"])
    assert validate_assets(settings) == []
    assert settings.local_networks == ["192.0.2.0/24", "2001:db8::/64"]


@pytest.mark.parametrize("name", sorted(ASSETS_LIMITS))
def test_numbers_are_clamped(name: str) -> None:
    low, high = ASSETS_LIMITS[name]
    for value, expected in ((low - 1, low), (high + 1, high)):
        settings = AssetsConfig(**{name: value})
        warnings = validate_assets(settings)
        assert getattr(settings, name) == expected
        assert len(warnings) == 1 and name in warnings[0]


@pytest.mark.parametrize("value", ["many", 1.5, True, None])
def test_non_numbers_fall_back_to_the_default(value: object) -> None:
    settings = AssetsConfig(max_assets=value)  # type: ignore[arg-type]
    assert len(validate_assets(settings)) == 1
    assert settings.max_assets == 5000


def test_bad_flags_severity_and_flood_section() -> None:
    settings = AssetsConfig(collect_hostnames="yes", new_device_severity="urgent", mac_flood=5)  # type: ignore[arg-type]
    assert len(validate_assets(settings)) == 3
    assert settings.collect_hostnames is False
    assert settings.new_device_severity == "medium"
    assert settings.mac_flood.max_new_macs == 30


def test_severity_case_is_normalized() -> None:
    settings = AssetsConfig(new_device_severity=" High ")
    assert validate_assets(settings) == []
    assert settings.new_device_severity == "high"


def test_unusable_networks_are_dropped() -> None:
    settings = AssetsConfig(local_networks=["10.0.0.0/8", "nonsense", "0.0.0.0/0", "::/0", 7])  # type: ignore[list-item]
    assert len(validate_assets(settings)) == 4
    assert settings.local_networks == ["10.0.0.0/8"]


def test_text_lists_accept_one_string_and_refuse_a_mapping() -> None:
    settings = AssetsConfig(oui_paths="data/mine.csv", local_networks={"a": 1})  # type: ignore[arg-type]
    warnings = validate_assets(settings)
    assert settings.oui_paths == ["data/mine.csv"]
    assert settings.local_networks == [] and len(warnings) == 1


def test_an_empty_oui_list_is_allowed() -> None:
    settings = AssetsConfig(oui_paths=None)  # type: ignore[arg-type]
    assert validate_assets(settings) == []
    assert settings.oui_paths == []


def test_check_assets_config_uses_the_config_section() -> None:
    config = Config()
    config.assets.max_assets = 1
    assert check_assets_config(config) and config.assets.max_assets == 10


def test_shipped_config_file_matches_the_defaults() -> None:
    config = load_config(Path(__file__).resolve().parent.parent / "config.yaml")
    assert config.assets == AssetsConfig()
    assert check_assets_config(config) == []
