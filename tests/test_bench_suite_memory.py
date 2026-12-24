"""The memory benchmarks run end to end on tiny counts."""

from __future__ import annotations

import builtins
import io
from pathlib import Path

import pytest

from benchmarks.context import run_suite
from benchmarks.settings import make_settings
from benchmarks.suites import memory


def test_footprint_benchmark(tmp_path: Path) -> None:
    settings = make_settings("quick", packets=200, hosts=40, repetitions=1, warmup=0, only=("memory.footprint",),
                             output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    assert result.metric("memory.pipeline.benign_mix.retained_bytes") is not None
    assert result.metric("memory.pipeline.benign_mix.peak_bytes") is not None
    assert result.metric("memory.detector.port_scan.many_hosts.retained_bytes") is not None
    assert result.metric("memory.detector.ml_anomaly.many_hosts.retained_bytes") is None


def test_footprint_sees_what_a_subject_holds() -> None:
    retained, peaks = memory.footprint(lambda: [], lambda subject: subject.extend(range(50_000)),
                                       lambda subject: None, repetitions=2)
    assert all(value > 50_000 * 8 for value in retained)
    assert all(peak >= kept for peak, kept in zip(peaks, retained, strict=True))


def test_rss_is_none_without_the_resource_module(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def no_resource(name: str, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if name == "resource":
            raise ImportError("no resource module here")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(builtins, "__import__", no_resource)
    assert memory.peak_rss_bytes() is None


class Unbounded:
    """A fake detector that remembers every source it ever saw."""

    name = "FAKE_UNBOUNDED"

    def __init__(self) -> None:
        self._seen: list = []

    def process_packet(self, packet: object) -> list:
        self._seen.append(packet)
        return []


class OverCap(Unbounded):
    """Declares a cap and ignores it."""

    name = "FAKE_OVER_CAP"
    MAX_TRACKED_SOURCES = 50


class Capped(OverCap):
    name = "FAKE_CAPPED"

    def process_packet(self, packet: object) -> list:
        self._seen.append(packet)
        del self._seen[:-self.MAX_TRACKED_SOURCES]
        return []


def flood(count: int):  # type: ignore[no-untyped-def]
    from benchmarks.traffic import TrafficGenerator

    return (packet for _, packet in TrafficGenerator(hosts=10).stream("spoofed_flood", count))


def test_an_unbounded_structure_fails_loudly() -> None:
    growth = memory.bounded_check([Unbounded()], flood(2_000), 2_000)
    [item] = growth
    assert item.cap is None and item.sizes[-1] == 2_000
    problem = item.problem(2_000)
    assert problem is not None and "FAKE_UNBOUNDED: _seen grows without bound and has no cap" in problem


class Windowed(Unbounded):
    """No cap, but emptied every 300 packets, like a per-window counter."""

    name = "FAKE_WINDOWED"

    def process_packet(self, packet: object) -> list:
        if len(self._seen) >= 300:
            self._seen.clear()
        self._seen.append(packet)
        return []


def test_a_table_emptied_every_window_passes_wherever_the_checkpoints_land() -> None:
    for total in (1_900, 2_000, 2_150):
        [item] = memory.bounded_check([Windowed()], flood(total), total)
        assert item.problem(total) is None, (total, item.sizes)


def test_going_over_a_declared_cap_fails() -> None:
    [item] = memory.bounded_check([OverCap()], flood(500), 500)
    assert item.cap == 50
    assert "above its cap of 50" in (item.problem(500) or "")


def test_a_capped_structure_passes() -> None:
    [item] = memory.bounded_check([Capped()], flood(500), 500)
    assert item.peak == 50 and item.problem(500) is None


def test_caps_come_from_the_class_or_the_module() -> None:
    from src.detectors import PortScanDetector, _SourceAggregator
    from src.ipv6_detectors import NDPSpoofingDetector

    assert memory.tracked_cap(PortScanDetector()) == 10_000
    assert memory.tracked_cap(_SourceAggregator()) == 10_000
    assert memory.tracked_cap(NDPSpoofingDetector()) == 10_000
    assert memory.tracked_cap(Unbounded()) is None


def test_bounded_benchmark_reports_every_detector(tmp_path: Path) -> None:
    from src.engine import DETECTOR_NAMES

    settings = make_settings("quick", packets=100, hosts=20, repetitions=1, warmup=0, flood_packets=1_300,
                             only=("memory.bounded",), output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    checks = [c.name for c in result.checks]
    assert len(checks) == len(DETECTOR_NAMES)
    assert all(name.startswith("memory.bounded.") for name in checks)
    assert result.metric("memory.bounded.PORT_SCAN.peak_entries") is not None
