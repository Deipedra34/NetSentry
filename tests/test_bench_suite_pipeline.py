"""The pipeline benchmark runs end to end on tiny counts, never reaching
the firewall code or any real notification, intel or SIEM endpoint."""

from __future__ import annotations

import io
import smtplib
import subprocess
from pathlib import Path

import pytest
import requests

from benchmarks.context import BenchContext, run_suite
from benchmarks.results import Result
from benchmarks.settings import make_settings
from benchmarks.suites import pipeline


@pytest.fixture
def no_outside_world(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a benchmark reached for the outside world")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(requests, "post", refuse)
    monkeypatch.setattr(requests, "get", refuse)
    monkeypatch.setattr(requests.Session, "request", refuse)
    monkeypatch.setattr(smtplib, "SMTP", refuse)
    monkeypatch.setattr(smtplib, "SMTP_SSL", refuse)
    import src.auto_block

    monkeypatch.setattr(src.auto_block.AutoBlocker, "__init__", refuse)


def test_pipeline_benchmark(tmp_path: Path, no_outside_world: None) -> None:
    settings = make_settings("quick", packets=400, hosts=50, repetitions=1, warmup=0, only=("pipeline.engine",),
                             output_dir=tmp_path, event_share=0.05)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    metric = result.metric("pipeline.engine.benign_mix.packets_per_second")
    assert metric is not None and metric.params["events"] > 0
    assert result.metric("pipeline.engine.benign_mix.cpu_us_per_packet") is not None
    assert not list(Path.cwd().glob("pipeline-*.db"))


def test_one_pipeline_stores_dispatches_and_cleans_up(tmp_path: Path, no_outside_world: None) -> None:
    from benchmarks.traffic import generate

    ctx = BenchContext(make_settings("quick", output_dir=tmp_path), Result({}, {}), tmp_path, io.StringIO())
    built = pipeline.build_pipeline(pipeline.pipeline_config(ctx), tmp_path / "one.db")
    events = pipeline.run_pipeline(built, generate("benign_mix", 600, hosts=30, event_share=0.05))
    assert events > 0
    assert built.database.count_events() == events
    assert built.blocker.offered == events and built.blocker.expiry_checks == 600
    assert sum(t.messages for t in built.transports) == events
    pipeline.close_pipeline(built)
    assert not (tmp_path / "one.db").exists()


def fake_trials(limit: float):  # type: ignore[no-untyped-def]
    """A trial function whose pipeline keeps up with anything up to limit."""
    seen = []

    def trial(rate: float) -> pipeline.Trial:
        seen.append(rate)
        return pipeline.Trial(rate, [rate / limit * 0.9])

    return trial, seen


def test_the_search_doubles_then_bisects() -> None:
    trial, seen = fake_trials(limit=10_000)
    best, trials = pipeline.search_sustainable_rate(trial)
    assert seen[:5] == [1_000, 2_000, 4_000, 8_000, 16_000]
    assert len(seen) == 5 + pipeline.BISECT_STEPS
    assert 8_000 <= best <= 10_000
    assert all(t.sustainable == (t.rate <= 10_000) for t in trials)


def test_the_search_goes_down_when_the_start_is_too_fast() -> None:
    trial, seen = fake_trials(limit=300)
    best, _ = pipeline.search_sustainable_rate(trial)
    assert seen[:3] == [1_000, 500, 250]
    assert 250 <= best <= 300


def test_the_search_gives_up_below_a_sixteenth() -> None:
    trial, _ = fake_trials(limit=10)
    assert pipeline.search_sustainable_rate(trial)[0] == 0.0


def test_the_search_stops_at_the_maximum() -> None:
    trial, _ = fake_trials(limit=1e12)
    assert pipeline.search_sustainable_rate(trial, maximum=8_000)[0] == 8_000


def test_sustainable_benchmark(tmp_path: Path, no_outside_world: None) -> None:
    settings = make_settings("quick", packets=200, hosts=30, repetitions=1, warmup=0,
                             only=("pipeline.sustainable",), output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    metric = result.metric("pipeline.sustainable.benign_mix.packets_per_second")
    assert metric is not None and metric.params["trials"]
    assert result.checks[-1].name == "pipeline.sustainable.benign_mix"


def test_pipeline_on_every_other_profile(tmp_path: Path, no_outside_world: None) -> None:
    settings = make_settings("quick", packets=150, hosts=20, repetitions=1, warmup=0, profile="flood",
                             only=("pipeline.profiles",), output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    names = {m.name for m in result.metrics}
    for profile in pipeline.OTHER_PROFILES:
        expected = f"pipeline.engine.{profile}.packets_per_second"
        assert (expected in names) == (profile != "flood")


def test_the_found_rate_is_confirmed_with_every_repetition(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_trial(ctx: object, config: object, rate: float, count: int, runner: object = None) -> pipeline.Trial:
        if runner is not None:  # the search: one run, looks fine up to 10,000
            return pipeline.Trial(rate, [0.5 if rate <= 10_000 else 2.0])
        # the confirmation with every repetition only holds up to 8,000
        return pipeline.Trial(rate, [0.5, 0.5 if rate <= 8_000 else 0.95])

    monkeypatch.setattr(pipeline, "run_trial", fake_trial)
    settings = make_settings("quick", packets=100, hosts=10, only=("pipeline.sustainable",), output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    metric = result.metric("pipeline.sustainable.benign_mix.packets_per_second")
    assert metric is not None and 7_000 < metric.samples[0] <= 8_000
    utilization = result.metric("pipeline.sustainable.benign_mix.utilization")
    assert utilization is not None and utilization.samples == [0.5, 0.5]


@pytest.mark.parametrize("holds_up_to, confirmed", [(4_000, True), (0, False)])
def test_a_noisy_machine_is_a_note_and_not_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, holds_up_to: int, confirmed: bool
) -> None:
    def fake_trial(ctx: object, config: object, rate: float, count: int, runner: object = None) -> pipeline.Trial:
        limit = 10_000 if runner is not None else holds_up_to
        return pipeline.Trial(rate, [0.5 if rate <= limit else 2.0])

    monkeypatch.setattr(pipeline, "run_trial", fake_trial)
    settings = make_settings("quick", packets=100, hosts=10, only=("pipeline.sustainable",), output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == [] and result.failed_checks == []
    metric = result.metric("pipeline.sustainable.benign_mix.packets_per_second")
    assert (metric is not None) is confirmed
    assert any("too noisy" in note for note in result.notes) is not confirmed
