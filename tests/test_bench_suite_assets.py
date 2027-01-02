"""The device inventory benchmarks on tiny counts."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from benchmarks.context import BenchContext, run_suite
from benchmarks.results import Result
from benchmarks.settings import make_settings
from benchmarks.suites import assets
from benchmarks.traffic import GATEWAY_MAC, generate
from tests.test_bench_suite_pipeline import no_outside_world  # noqa: F401


def run(tmp_path: Path, name: str, packets: int = 300) -> Result:
    settings = make_settings("quick", packets=packets, hosts=40, repetitions=1, warmup=0, only=(f"assets.{name}",),
                             output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    return result


def test_the_inventory_alone(tmp_path: Path) -> None:
    result = run(tmp_path, "observe")
    for profile in ("benign_mix", "many_hosts"):
        metric = result.metric(f"assets.observe.{profile}.packets_per_second")
        assert metric is not None and metric.params["senders"] > 5
        assert result.metric(f"assets.observe.{profile}.cpu_us_per_packet") is not None


def test_the_pipeline_is_measured_with_the_inventory_off_and_on(
    tmp_path: Path, no_outside_world: None, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    kept = []
    real = assets.run_pipeline

    def spy(pipeline: assets.Pipeline, packets: list) -> int:
        events = real(pipeline, packets)
        if pipeline.engine.assets is not None:
            pipeline.engine.assets.close()
        with pipeline.database.transaction() as conn:
            kept.append(conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0])
        return events

    monkeypatch.setattr(assets, "run_pipeline", spy)
    result = run(tmp_path, "pipeline")
    assert kept[0] == 0 and kept[1] > 5
    for label in ("off", "on"):
        assert result.metric(f"assets.pipeline.{label}.packets_per_second") is not None


def test_a_flood_stays_bounded(tmp_path: Path) -> None:
    result = run(tmp_path, "flood")
    assert [check.passed for check in result.checks] == [True]
    assert "75 devices (limit 75)" in result.checks[0].message


def test_memory(tmp_path: Path) -> None:
    metric = run(tmp_path, "memory", 50).metric("assets.memory.retained_bytes")
    assert metric is not None and metric.params["devices"] == 50


def test_code_without_an_inventory_is_noted_not_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(assets, "find_spec", lambda name: None)
    ctx = BenchContext(make_settings("quick", output_dir=tmp_path), Result({}, {}), tmp_path, io.StringIO())
    for benchmark in (assets.observe, assets.pipeline_cost, assets.flood, assets.memory):
        assert benchmark(ctx) == []
    assert ctx.result.metrics == [] and len(ctx.result.notes) == 1


def test_senders_have_addresses_of_their_own() -> None:
    packets = assets.with_senders(generate("benign_mix", 300, hosts=20))
    inside = {p.src_ip: p.eth_src for p in packets if p.src_ip and p.src_ip.startswith("10.")}
    assert len(set(inside.values())) == len(inside) > 5
    assert {p.eth_src for p in packets if p.src_ip and not p.src_ip.startswith("10.")} <= {GATEWAY_MAC}
    assert len({p.eth_src for p in assets.flood_packets(500)}) == 500
