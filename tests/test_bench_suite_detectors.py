"""The per-detector benchmarks run end to end on tiny counts (they work;
nothing here measures speed)."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from benchmarks.context import BenchContext, run_suite
from benchmarks.results import Result
from benchmarks.settings import make_settings
from benchmarks.suites import common, detectors
from src.config import Config


def run(tmp_path: Path, only: str, packets: int = 300) -> Result:
    settings = make_settings("quick", packets=packets, hosts=50, repetitions=1, warmup=0, only=(only,),
                             output_dir=tmp_path, event_share=0.05)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    return result


def test_volume_detectors(tmp_path: Path) -> None:
    result = run(tmp_path, "detectors.volume")
    for name, profiles in detectors.VOLUME.items():
        for profile in profiles:
            metric = result.metric(f"detectors.{name}.{profile}.us_per_packet")
            assert metric is not None
            assert metric.params["packets"] == 300 and metric.params["detector"] == name
            assert isinstance(metric.params["events"], int)


def test_the_benchmark_config_keeps_outputs_off(tmp_path: Path) -> None:
    settings = make_settings("quick", output_dir=tmp_path)
    ctx = BenchContext(settings, Result({}, {}), tmp_path, io.StringIO())
    config = common.bench_config(ctx)
    assert config.tls_anomaly.ja3_blocklist_path.startswith(str(tmp_path))
    assert config.database.path.startswith(str(tmp_path))
    assert not config.auto_block.enabled and not config.siem.enabled
    broken = Config()
    broken.notifications.slack.enabled = True
    with pytest.raises(RuntimeError, match="must stay off"):
        common.assert_off(broken, "notifications")
    broken.auto_block.enabled = True
    with pytest.raises(RuntimeError, match="auto_block"):
        common.assert_off(broken, "auto_block")


def test_content_detectors_with_a_tiny_ml_model(tmp_path: Path) -> None:
    result = run(tmp_path, "detectors.content", packets=400)
    for name, profiles in detectors.CONTENT.items():
        for profile in profiles:
            assert result.metric(f"detectors.{name}.{profile}.us_per_packet") is not None


def test_the_tiny_ml_model_loads_and_scores(tmp_path: Path) -> None:
    from src.detectors import MLAnomalyDetector
    from src.packet_info import PacketInfo

    path = common.tiny_ml_model(tmp_path, seed=3)
    assert common.tiny_ml_model(tmp_path, seed=3) == path  # trained once
    detector = MLAnomalyDetector(model_path=str(path))
    assert detector._bundle is not None
    score = detector._score(detector._bundle, [1.0, 1.0, 1.0, 100.0, 1.0, 0.0, 0.0, 0.0])
    assert -1.0 <= score <= 1.0
    assert detector.process_packet(PacketInfo(timestamp=1.0, src_ip="10.0.0.9")) == []


def test_ipv6_detectors(tmp_path: Path) -> None:
    result = run(tmp_path, "detectors.ipv6")
    for name, profiles in detectors.IPV6.items():
        for profile in profiles:
            assert result.metric(f"detectors.{name}.{profile}.us_per_packet") is not None


def test_every_detector_in_the_engine_is_benchmarked() -> None:
    from src.engine import DETECTOR_NAMES

    covered = [name for table in detectors.GROUPS.values() for name in table]
    assert sorted(covered) == sorted(DETECTOR_NAMES)
    assert len(covered) == len(set(covered))
    from benchmarks.traffic import PROFILES

    assert all(profile in PROFILES for table in detectors.GROUPS.values() for p in table.values() for profile in p)
