"""Tests for the plugins section of the configuration (src/config.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.config import (
    PLUGIN_ENTRY_LIMITS,
    Config,
    PluginEntryConfig,
    PluginsConfig,
    load_config,
    parse_plugin_entries,
    validate_plugins,
)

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


PIN = "ab" * 32


def test_a_minimal_entry_gets_the_defaults() -> None:
    plugins, errors = parse_plugin_entries([{"name": "telnet_watch"}])
    assert errors == []
    assert plugins == [PluginEntryConfig(name="telnet_watch")]
    entry = plugins[0]
    assert entry.sha256 == ""
    assert entry.config == {}
    assert entry.treat_as_critical is False
    assert entry.allow_auto_block is False
    assert entry.max_avg_ms_per_packet == 1.0
    assert entry.max_errors == 10
    assert entry.error_window_seconds == 300


def test_a_full_entry_is_parsed() -> None:
    plugins, errors = parse_plugin_entries(
        [
            {
                "name": "rare_port_watch",
                "sha256": PIN.upper(),
                "config": {"allowed_ports": [80, 443]},
                "treat_as_critical": True,
                "allow_auto_block": True,
                "max_avg_ms_per_packet": 0.5,
                "max_errors": 3,
                "error_window_seconds": 60,
            }
        ]
    )
    assert errors == []
    entry = plugins[0]
    assert entry.sha256 == PIN  # normalized to lower case
    assert entry.config == {"allowed_ports": [80, 443]}
    assert entry.treat_as_critical is True
    assert entry.allow_auto_block is True
    assert entry.max_avg_ms_per_packet == 0.5


def test_null_sha256_and_config_mean_unset() -> None:
    plugins, errors = parse_plugin_entries([{"name": "abc", "sha256": None, "config": None}])
    assert errors == []
    assert plugins[0].sha256 == ""
    assert plugins[0].config == {}


@pytest.mark.parametrize(
    "entry, reason",
    [
        ("telnet_watch", "must be a mapping"),
        ({}, "name must be"),
        ({"name": "ab"}, "name must be"),
        ({"name": "Telnet"}, "name must be"),
        ({"name": "1abc"}, "name must be"),
        ({"name": "../evil"}, "name must be"),
        ({"name": "a.b.c"}, "name must be"),
        ({"name": "abc\n"}, "name must be"),
        ({"name": "a" * 33}, "name must be"),
        ({"name": 123}, "name must be"),
        ({"name": "abc", "path": "/tmp/x.py"}, "unknown setting(s) ['path']"),
        ({"name": "abc", "sha256": "1234"}, "64 hexadecimal"),
        ({"name": "abc", "sha256": "g" * 64}, "64 hexadecimal"),
        ({"name": "abc", "sha256": 5}, "sha256 must be a string"),
        ({"name": "abc", "config": ["a"]}, "config must be a mapping"),
        ({"name": "abc", "treat_as_critical": "yes"}, "treat_as_critical must be true or false"),
        ({"name": "abc", "allow_auto_block": 1}, "allow_auto_block must be true or false"),
    ],
)
def test_an_invalid_entry_is_reported_and_skipped(entry: Any, reason: str) -> None:
    plugins, errors = parse_plugin_entries([entry, {"name": "good_one"}])
    assert [p.name for p in plugins] == ["good_one"]
    assert len(errors) == 1
    assert "is invalid and skipped" in errors[0]
    assert reason in errors[0]


def test_a_duplicate_name_is_skipped() -> None:
    plugins, errors = parse_plugin_entries([{"name": "abc"}, {"name": "abc", "max_errors": 1}])
    assert [p.max_errors for p in plugins] == [10]
    assert errors == ["plugin 'abc' in plugins.load is invalid and skipped: the name is already used"]


def test_load_must_be_a_list() -> None:
    assert parse_plugin_entries(None) == ([], [])
    assert parse_plugin_entries({"name": "abc"}) == ([], ["plugins.load must be a list of plugins"])


def test_a_long_bogus_name_is_cut_in_the_message() -> None:
    _, errors = parse_plugin_entries([{"name": "x" * 500}])
    assert "x" * 41 not in errors[0]


def test_the_defaults_pass_validation_unchanged() -> None:
    settings = PluginsConfig()
    assert validate_plugins(settings) == ([], [])
    assert settings == PluginsConfig()


@pytest.mark.parametrize(
    "name, value, expected",
    [
        ("max_events_per_second", 0, 1),
        ("max_events_per_second", -5, 1),
        ("max_events_per_second", 10**9, 10_000),
        ("max_events_per_second", "fast", 50),
        ("max_events_per_second", True, 50),
        ("default_cooldown_seconds", -1, 0),
        ("default_cooldown_seconds", 10**9, 86_400),
        ("default_cooldown_seconds", 1.5, 60),
    ],
)
def test_unsafe_global_values_are_clamped(name: str, value: Any, expected: int) -> None:
    settings = PluginsConfig()
    setattr(settings, name, value)
    _, problems = validate_plugins(settings)
    assert getattr(settings, name) == expected
    assert len(problems) == 1 and f"plugins.{name}" in problems[0]


def test_a_bad_enabled_value_turns_plugins_off() -> None:
    settings = PluginsConfig(enabled="yes")  # type: ignore[arg-type]
    _, problems = validate_plugins(settings)
    assert settings.enabled is False
    assert "plugins.enabled" in problems[0]


def test_a_bad_require_hash_value_fails_safe() -> None:
    settings = PluginsConfig(require_hash="no")  # type: ignore[arg-type]
    _, problems = validate_plugins(settings)
    assert settings.require_hash is True
    assert "plugins.require_hash" in problems[0]


@pytest.mark.parametrize("directory", ["", "   ", None, 5])
def test_a_bad_directory_falls_back_to_the_default(directory: Any) -> None:
    settings = PluginsConfig(directory=directory)
    _, problems = validate_plugins(settings)
    assert settings.directory == "plugins/"
    assert "plugins.directory" in problems[0]


@pytest.mark.parametrize(
    "name, value, expected",
    [
        ("max_avg_ms_per_packet", 0, 0.01),
        ("max_avg_ms_per_packet", 10**6, 1000.0),
        ("max_avg_ms_per_packet", "slow", 1.0),
        ("max_avg_ms_per_packet", float("nan"), 1.0),
        ("max_errors", 0, 1),
        ("max_errors", 10**9, 10_000),
        ("max_errors", 2.5, 10),
        ("error_window_seconds", 0, 1),
        ("error_window_seconds", 10**9, 86_400),
        ("error_window_seconds", None, 300),
    ],
)
def test_unsafe_entry_values_are_clamped(name: str, value: Any, expected: float) -> None:
    settings = PluginsConfig(load=[{"name": "abc", name: value}])
    entries, problems = validate_plugins(settings)
    assert getattr(entries[0], name) == expected
    assert len(problems) == 1 and name in problems[0] and "plugin 'abc'" in problems[0]


def test_entry_limits_cover_the_circuit_breaker_settings() -> None:
    assert set(PLUGIN_ENTRY_LIMITS) == {"max_avg_ms_per_packet", "max_errors", "error_window_seconds"}


def test_validation_reports_invalid_entries_and_keeps_the_rest() -> None:
    settings = PluginsConfig(load=[{"name": "../x"}, {"name": "good_one", "max_errors": 0}])
    entries, problems = validate_plugins(settings)
    assert [e.name for e in entries] == ["good_one"]
    assert entries[0].max_errors == 1
    assert len(problems) == 2
