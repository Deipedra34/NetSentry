"""Tests for the result files (benchmarks/results.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks.results import (
    SCHEMA_VERSION,
    Check,
    Result,
    ResultError,
    make_metric,
    read_result,
    write_result,
)


def sample_result() -> Result:
    result = Result(environment={"cpu_model": None, "python_version": "3.13.0"},
                    settings={"seed": 1, "profile": "benign_mix", "packets": 100})
    result.add(make_metric("pipeline.engine.packets_per_second", "packets/s", "higher",
                           [1000.123456789, 1010.5, 990.25], params={"profile": "benign_mix"}))
    result.add(make_metric("detectors.port_scan.us_per_packet", "us/packet", "lower", [1.5, 1.25, 1.75]))
    result.checks.append(Check("memory.bounded.port_scan", True, "stayed under 10000 entries"))
    result.notes.append("a note")
    return result


def test_round_trip_keeps_full_precision(tmp_path: Path) -> None:
    path = write_result(sample_result(), tmp_path / "nested" / "result.json")
    loaded = read_result(path)
    assert loaded.metrics[0].samples == [1000.123456789, 1010.5, 990.25]
    assert loaded.metrics[0].summary == sample_result().metrics[0].summary
    assert loaded.to_dict() == sample_result().to_dict()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == SCHEMA_VERSION
    assert raw["metrics"][0]["unit"] == "packets/s"
    assert raw["metrics"][0]["stats"]["median"] == 1000.123456789


def test_metric_names_are_unique() -> None:
    result = sample_result()
    with pytest.raises(ValueError, match="recorded twice"):
        result.add(make_metric("detectors.port_scan.us_per_packet", "us/packet", "lower", [1.0]))


def test_lookup_and_failed_checks() -> None:
    result = sample_result()
    assert result.metric("detectors.port_scan.us_per_packet") is not None
    assert result.metric("missing") is None
    assert result.failed_checks == []
    result.checks.append(Check("x", False, "grew without bound"))
    assert [c.name for c in result.failed_checks] == ["x"]


def test_bad_direction() -> None:
    with pytest.raises(ValueError):
        make_metric("m", "s", "sideways", [1.0])


@pytest.mark.parametrize("content, message", [
    ("not json", "result.json"),
    ('{"tool": "something-else"}', "not a NetSentry benchmark result"),
    ('{"tool": "netsentry-benchmarks", "schema_version": 99}', "schema version 99"),
    ('{"tool": "netsentry-benchmarks", "schema_version": 1, "environment": {}}', "damaged"),
])
def test_unreadable_files(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "result.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ResultError, match=message):
        read_result(path)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ResultError):
        read_result(tmp_path / "absent.json")


def test_nan_is_never_written(tmp_path: Path) -> None:
    result = sample_result()
    result.environment["broken"] = float("nan")
    with pytest.raises(ValueError):
        write_result(result, tmp_path / "nan.json")
