"""Tests for the live_stream section of the configuration (src/config.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.config import (
    LIVE_STREAM_LIMITS,
    Config,
    LiveStreamConfig,
    check_live_stream_config,
    load_config,
    validate_live_stream,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_live_stream_defaults() -> None:
    settings = Config().live_stream
    assert settings.enabled is True
    assert settings.poll_interval_ms == 1000
    assert settings.heartbeat_seconds == 15
    assert settings.max_clients == 50
    assert settings.max_clients_per_user == 5
    assert settings.max_clients_per_ip == 10
    assert settings.client_queue_size == 500
    assert settings.max_events_per_second == 20
    assert settings.batch_size == 100
    assert settings.replay_on_connect == 25
    assert settings.session_recheck_seconds == 30


def test_the_defaults_pass_validation_unchanged() -> None:
    settings = LiveStreamConfig()
    assert validate_live_stream(settings) == []
    assert settings == LiveStreamConfig()


def test_shipped_config_yaml_uses_the_defaults() -> None:
    assert load_config(REPO_ROOT / "config.yaml").live_stream == LiveStreamConfig()


def test_live_stream_overrides_from_yaml(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        "live_stream:\n"
        "  enabled: false\n"
        "  poll_interval_ms: 500\n"
        "  max_clients: 8\n"
        "  replay_on_connect: 0\n",
        encoding="utf-8",
    )
    settings = load_config(config_file).live_stream
    assert settings.enabled is False
    assert settings.poll_interval_ms == 500
    assert settings.max_clients == 8
    assert settings.replay_on_connect == 0
    # untouched values keep their defaults
    assert settings.heartbeat_seconds == 15
    assert settings.batch_size == 100


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("poll_interval_ms", 10, 250),
        ("poll_interval_ms", 0, 250),
        ("poll_interval_ms", -5, 250),
        ("poll_interval_ms", 10_000_000, 60_000),
        ("heartbeat_seconds", 0, 5),
        ("max_clients", 0, 1),
        ("max_clients", 1_000_000, 1000),
        ("max_clients_per_user", -1, 1),
        ("max_clients_per_ip", 0, 1),
        ("client_queue_size", 1, 10),
        ("max_events_per_second", 0, 1),
        ("batch_size", 100_000, 1000),
        ("replay_on_connect", -3, 0),
        ("replay_on_connect", 5000, 200),
        ("session_recheck_seconds", 0, 1),
    ],
)
def test_unsafe_values_are_clamped_with_a_warning(name: str, value: int, expected: int) -> None:
    # replay_on_connect 0 keeps the replay-fits-the-queue rule out of the way
    overrides = {"replay_on_connect": 0, name: value}
    settings = LiveStreamConfig(**overrides)
    warnings = validate_live_stream(settings)
    assert getattr(settings, name) == expected
    assert len(warnings) == 1
    assert f"live_stream.{name}" in warnings[0]
    assert str(expected) in warnings[0]


@pytest.mark.parametrize("value", ["fast", 1.5, None, True, [1]])
def test_non_integer_values_fall_back_to_the_default(value: Any) -> None:
    settings = LiveStreamConfig(poll_interval_ms=value)
    warnings = validate_live_stream(settings)
    assert settings.poll_interval_ms == 1000
    assert len(warnings) == 1 and "whole number" in warnings[0]


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_enabled_must_be_a_bool(value: Any) -> None:
    settings = LiveStreamConfig(enabled=value)
    warnings = validate_live_stream(settings)
    assert settings.enabled is True
    assert "live_stream.enabled" in warnings[0]


def test_replay_never_exceeds_the_client_queue() -> None:
    settings = LiveStreamConfig(client_queue_size=50, replay_on_connect=150)
    warnings = validate_live_stream(settings)
    assert settings.replay_on_connect == 50
    assert any("replay_on_connect" in warning for warning in warnings)


def test_every_limit_names_a_real_setting() -> None:
    names = set(vars(LiveStreamConfig()))
    assert set(LIVE_STREAM_LIMITS) <= names
    for low, high in LIVE_STREAM_LIMITS.values():
        assert low <= high


def test_check_live_stream_config_validates_the_section_in_place(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yaml"
    config_file.write_text("live_stream:\n  poll_interval_ms: 1\n  batch_size: 0\n", encoding="utf-8")
    config = load_config(config_file)
    warnings = check_live_stream_config(config)
    assert config.live_stream.poll_interval_ms == 250
    assert config.live_stream.batch_size == 1
    assert len(warnings) == 2
