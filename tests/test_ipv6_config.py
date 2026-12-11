"""Tests for the ipv6 section of the configuration (src/config.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.config import Config, Ipv6Config, check_ipv6_config, load_config

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_ipv6_defaults() -> None:
    ipv6 = Config().ipv6
    assert ipv6.enabled is True
    assert ipv6.aggregate_prefix_length == 64
    assert ipv6.block_prefix is False
    assert ipv6.ndp_spoofing.enabled is True
    assert ipv6.ndp_spoofing.max_mac_changes == 1
    assert ipv6.ndp_spoofing.window_seconds == 300
    assert ipv6.rogue_ra.enabled is True
    assert ipv6.rogue_ra.trusted_routers == []
    assert ipv6.rogue_ra.learn_trusted_router is True
    assert ipv6.rogue_ra.learning_seconds == 120
    assert ipv6.rogue_ra.ra_flood_max == 30
    assert ipv6.rogue_ra.ra_flood_window_seconds == 10
    assert ipv6.rogue_dhcpv6.enabled is True
    assert ipv6.rogue_dhcpv6.trusted_servers == []
    assert ipv6.rogue_dhcpv6.learn_trusted_server is True
    assert ipv6.rogue_dhcpv6.learning_seconds == 120


def test_ipv6_overrides_from_yaml(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        "ipv6:\n"
        "  enabled: false\n"
        "  aggregate_prefix_length: 56\n"
        "  block_prefix: true\n"
        "  ndp_spoofing:\n"
        "    max_mac_changes: 3\n"
        "  rogue_ra:\n"
        "    trusted_routers: ['fe80::1', 'aa:bb:cc:dd:ee:ff']\n"
        "    ra_flood_max: 100\n"
        "  rogue_dhcpv6:\n"
        "    trusted_servers: ['fe80::2']\n"
        "    learn_trusted_server: false\n",
        encoding="utf-8",
    )
    ipv6 = load_config(config_file).ipv6
    assert ipv6.enabled is False
    assert ipv6.aggregate_prefix_length == 56
    assert ipv6.block_prefix is True
    assert ipv6.ndp_spoofing.max_mac_changes == 3
    # untouched nested values keep their defaults
    assert ipv6.ndp_spoofing.window_seconds == 300
    assert ipv6.rogue_ra.trusted_routers == ["fe80::1", "aa:bb:cc:dd:ee:ff"]
    assert ipv6.rogue_ra.ra_flood_max == 100
    assert ipv6.rogue_dhcpv6.trusted_servers == ["fe80::2"]
    assert ipv6.rogue_dhcpv6.learn_trusted_server is False


def test_shipped_config_ipv6_section_matches_defaults() -> None:
    assert load_config(REPO_ROOT / "config.yaml").ipv6 == Ipv6Config()


@pytest.mark.parametrize("value", [0, 129, -1, "64", 6.5, True, None])
def test_invalid_aggregate_prefix_length_is_reset(value: object) -> None:
    config = Config()
    config.ipv6.aggregate_prefix_length = value  # type: ignore[assignment]
    warnings = check_ipv6_config(config)
    assert len(warnings) == 1
    assert "aggregate_prefix_length" in warnings[0]
    assert config.ipv6.aggregate_prefix_length == 64


@pytest.mark.parametrize("value", [1, 48, 64, 128])
def test_valid_aggregate_prefix_length_is_kept(value: int) -> None:
    config = Config()
    config.ipv6.aggregate_prefix_length = value
    assert check_ipv6_config(config) == []
    assert config.ipv6.aggregate_prefix_length == value
