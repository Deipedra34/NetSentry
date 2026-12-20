"""Tests for the plugins section of the configuration (src/config.py)."""

from __future__ import annotations

from pathlib import Path

from src.config import Config, PluginsConfig, load_config

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_plugins_defaults() -> None:
    settings = Config().plugins
    assert settings.enabled is False
    assert settings.directory == "plugins/"
    assert settings.require_hash is False
    assert settings.max_events_per_second == 50
    assert settings.default_cooldown_seconds == 60
    assert settings.load == []


def test_each_config_gets_its_own_load_list() -> None:
    first, second = PluginsConfig(), PluginsConfig()
    first.load.append({"name": "abc"})
    assert second.load == []


def test_shipped_config_yaml_keeps_plugins_off() -> None:
    settings = load_config(REPO_ROOT / "config.yaml").plugins
    assert settings == PluginsConfig()


def test_plugins_section_is_merged_from_yaml(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        "plugins:\n"
        "  enabled: true\n"
        "  directory: /opt/netsentry/plugins\n"
        "  require_hash: true\n"
        "  max_events_per_second: 5\n"
        "  default_cooldown_seconds: 30\n"
        "  load:\n"
        "    - name: telnet_watch\n"
        "      config: {ports: [23]}\n",
        encoding="utf-8",
    )
    settings = load_config(path).plugins
    assert settings.enabled is True
    assert settings.directory == "/opt/netsentry/plugins"
    assert settings.require_hash is True
    assert settings.max_events_per_second == 5
    assert settings.default_cooldown_seconds == 30
    assert settings.load == [{"name": "telnet_watch", "config": {"ports": [23]}}]


def test_a_partial_plugins_section_keeps_the_other_defaults(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("plugins:\n  enabled: true\n", encoding="utf-8")
    settings = load_config(path).plugins
    assert settings.enabled is True
    assert settings.directory == "plugins/"
    assert settings.load == []
