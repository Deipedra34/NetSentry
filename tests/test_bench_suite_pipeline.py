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
