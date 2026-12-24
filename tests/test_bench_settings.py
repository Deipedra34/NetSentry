"""Tests for the benchmark run settings (benchmarks/settings.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from benchmarks import DEFAULT_SEED
from benchmarks.settings import SCALES, RunSettings, SettingsError, make_settings


def test_presets_grow_from_quick_to_full() -> None:
    quick, default, full = SCALES["quick"], SCALES["default"], SCALES["full"]
    assert quick.packets < default.packets < full.packets
    assert quick.flood_packets < default.flood_packets < full.flood_packets
    assert quick.insert_events < default.insert_events < full.insert_events
    # the quick flood still gives each of the 13 flood kinds more sources than a 10,000 cap
    assert quick.flood_packets / 13 > 10_000
    assert full.database_sizes == (10_000, 100_000, 1_000_000)
    assert full.flood_packets >= 2_000_000  # "several million" spoofed packets


def test_defaults() -> None:
    settings = make_settings()
    assert settings.scale == "default"
    assert settings.seed == DEFAULT_SEED
    assert settings.repetitions == 5 and settings.warmup == 1
    assert settings.noisy_threshold == 0.10
    assert settings.profile == "benign_mix"
    assert settings.warnings == ()


def test_overrides_win_and_none_keeps_the_preset() -> None:
    settings = make_settings("quick", packets=123, hosts=None, seed=7, only=["detectors"], output_dir="out")
    assert settings.packets == 123
    assert settings.hosts == SCALES["quick"].hosts
    assert settings.seed == 7
    assert settings.only == ("detectors",)
    assert settings.output_dir == Path("out")


@pytest.mark.parametrize("overrides, message", [
    ({"packets": 5}, "packets must be between"),
    ({"packets": 1.5}, "packets must be a whole number"),
    ({"repetitions": 0}, "repetitions must be between"),
    ({"warmup": True}, "warmup must be a whole number"),
    ({"noisy_threshold": 0}, "noisy_threshold must be between"),
    ({"event_share": 0.9}, "event_share must be between"),
    ({"seed": -1}, "seed must be"),
    ({"database_sizes": ()}, "database_sizes"),
    ({"database_sizes": (0,)}, "database_sizes"),
    ({"colour": "red"}, "unknown setting"),
])
def test_bad_values_are_refused(overrides: dict, message: str) -> None:
    with pytest.raises(SettingsError, match=message):
        make_settings("quick", **overrides)


def test_unknown_scale() -> None:
    with pytest.raises(SettingsError, match="unknown scale"):
        make_settings("huge")


def test_few_repetitions_are_allowed_with_a_warning() -> None:
    assert "statistics weak" in make_settings("quick", repetitions=2).warnings[0]


def test_to_dict_is_json_ready_and_leaves_out_the_output_dir() -> None:
    data = make_settings("quick", output_dir="somewhere").to_dict()
    assert "output_dir" not in data
    assert data["database_sizes"] == [10_000]
    assert data["only"] == []
    assert data["seed"] == DEFAULT_SEED


def test_settings_are_immutable() -> None:
    with pytest.raises(AttributeError):
        RunSettings().packets = 1  # type: ignore[misc]


def test_a_pcap_must_exist(tmp_path: Path) -> None:
    with pytest.raises(SettingsError, match="does not exist"):
        make_settings("quick", pcap=tmp_path / "missing.pcap")
    capture = tmp_path / "x.pcap"
    capture.write_bytes(b"")
    assert make_settings("quick", pcap=capture).to_dict()["pcap"] == "x.pcap"
