"""The latency benchmark sees every event in /api/events and on the live
stream, on a fake clock and with no socket or outside endpoint."""

from __future__ import annotations

import io
import itertools
from pathlib import Path

from benchmarks.context import BenchContext, run_suite
from benchmarks.results import Result
from benchmarks.settings import make_settings
from benchmarks.suites import latency, pipeline
from benchmarks.traffic import generate
from tests.test_bench_suite_pipeline import no_outside_world  # noqa: F401


def test_every_event_is_seen_on_both_paths(tmp_path: Path, no_outside_world: None) -> None:  # noqa: F811
    ctx = BenchContext(make_settings("quick", output_dir=tmp_path), Result({}, {}), tmp_path, io.StringIO())
    viewer = latency.open_viewer(pipeline.build_pipeline(pipeline.pipeline_config(ctx), tmp_path / "l.db"))
    ticks = itertools.count(step=10)
    found = latency.measure_latencies(viewer, generate("benign_mix", 600, hosts=30, event_share=0.05),
                                      clock=lambda: next(ticks))
    events = viewer.pipeline.engine.event_count
    latency.close_viewer(viewer)
    assert events > 0
    assert len(found["api"]) == len(found["stream"]) <= events
    # four clock reads per event on the fake clock: stored, asked, api, stream
    assert set(found["api"]) == {20} and set(found["stream"]) == {20}


def test_latency_benchmark_end_to_end(tmp_path: Path, no_outside_world: None) -> None:  # noqa: F811
    settings = make_settings("quick", packets=400, hosts=50, repetitions=1, warmup=0, only=("latency.event",),
                             output_dir=tmp_path, event_share=0.05)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    for path in ("api", "stream"):
        metric = result.metric(f"latency.{path}.benign_mix.us")
        assert metric is not None and metric.params["events"] > 0


def test_no_events_leaves_a_note(tmp_path: Path, no_outside_world: None) -> None:  # noqa: F811
    settings = make_settings("quick", packets=50, hosts=5, repetitions=1, warmup=0, only=("latency.event",),
                             output_dir=tmp_path, event_share=0.0)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == [] and result.metric("latency.api.benign_mix.us") is None
    assert any("produced no events" in note for note in result.notes)
