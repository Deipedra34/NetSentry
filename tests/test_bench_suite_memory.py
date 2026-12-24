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
