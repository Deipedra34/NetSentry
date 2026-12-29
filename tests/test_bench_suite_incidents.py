"""The incident correlation benchmarks on tiny counts."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from benchmarks.context import BenchContext, run_suite
from benchmarks.results import Result
from benchmarks.settings import make_settings
from benchmarks.suites import incidents
from tests.test_bench_suite_pipeline import no_outside_world  # noqa: F401


def test_correlating_is_measured_on_file_and_in_memory(tmp_path: Path) -> None:
    settings = make_settings("quick", insert_events=60, repetitions=1, warmup=0, only=("incidents.correlate",),
                             output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    for label in ("file", "memory"):
        metric = result.metric(f"incidents.correlate.{label}.events_per_second")
        assert metric is not None and metric.params["events"] == 60


def test_code_without_incidents_is_noted_not_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(incidents, "find_spec", lambda name: None)
    ctx = BenchContext(make_settings("quick", output_dir=tmp_path), Result({}, {}), tmp_path, io.StringIO())
    assert incidents.correlate(ctx) == []
    assert any("no incident correlation" in note for note in ctx.result.notes)


def test_a_flood_of_new_sources_stays_bounded(tmp_path: Path) -> None:
    settings = make_settings("quick", insert_events=200, repetitions=1, warmup=0, only=("incidents.flood",),
                             output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    assert [check.passed for check in result.checks] == [True]
    metric = result.metric("incidents.flood.events_per_second")
    assert metric is not None and metric.params["max_open_incidents"] == 20


def test_flood_events_all_have_their_own_source() -> None:
    events = incidents.flood_events(500)
    assert len({event.source_ip for event in events}) == 500


def test_the_pipeline_is_measured_with_correlation_off_and_on(tmp_path: Path, no_outside_world: None,  # noqa: F811
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    built_with = []
    real = incidents.run_pipeline

    def spy(pipeline: incidents.Pipeline, packets: list) -> int:
        events = real(pipeline, packets)
        with pipeline.database.transaction() as conn:
            built_with.append((events, conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]))
        return events

    monkeypatch.setattr(incidents, "run_pipeline", spy)
    settings = make_settings("quick", packets=400, hosts=50, repetitions=1, warmup=0, only=("incidents.pipeline",),
                             output_dir=tmp_path, event_share=0.05)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    (events_off, incidents_off), (events_on, incidents_on) = built_with
    assert events_off == events_on > 0
    assert incidents_off == 0 and incidents_on > 0
    assert result.metric("incidents.pipeline.on.packets_per_second") is not None
