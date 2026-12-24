"""The plugin host benchmark: trivial plugins load from scratch, the slow
one trips the time budget on a stepping counter, the failing one trips
the circuit breaker; nothing sleeps."""

from __future__ import annotations

import io
import sys
from pathlib import Path

from benchmarks.context import run_suite
from benchmarks.settings import make_settings
from benchmarks.suites import plugins
from benchmarks.traffic import generate
from src.plugins.runtime import BUDGET_WINDOW_CALLS
from tests.test_bench_suite_pipeline import no_outside_world  # noqa: F401


def test_trivial_plugins_load_and_unload(tmp_path: Path) -> None:
    names = plugins.trivial_names(2)
    plugins.write_plugins(tmp_path / "p", {name: "return None" for name in names})
    host = plugins.make_host(tmp_path / "p", names)
    assert plugins.run_host(host, generate("benign_mix", 20, hosts=5)) == 20
    assert all(record.stats.calls == 20 for record in host.records)
    plugins.unload(names)
    assert not [k for k in sys.modules if k.startswith("netsentry_plugin_bench_trivial")]
    # a second host imports them again
    assert len(plugins.make_host(tmp_path / "p", names).active) == 2
    plugins.unload(names)


def test_stepping_counter_makes_every_call_slow(tmp_path: Path) -> None:
    plugins.write_plugins(tmp_path / "p", {"bench_slow": "return None"})
    host = plugins.make_host(tmp_path / "p", ["bench_slow"], perf_counter=plugins.SteppingCounter(0.002))
    feed = generate("benign_mix", BUDGET_WINDOW_CALLS + 5, hosts=5)
    assert plugins.calls_until_disabled(host, "bench_slow", feed) == BUDGET_WINDOW_CALLS
    plugins.unload(["bench_slow"])


def test_a_fast_plugin_is_never_disabled(tmp_path: Path) -> None:
    plugins.write_plugins(tmp_path / "p", {"bench_fast": "return None"})
    host = plugins.make_host(tmp_path / "p", ["bench_fast"], perf_counter=plugins.SteppingCounter(0.0001))
    assert plugins.calls_until_disabled(host, "bench_fast", generate("benign_mix", 1_200, hosts=5)) is None
    plugins.unload(["bench_fast"])


def test_plugin_benchmark_end_to_end(tmp_path: Path, no_outside_world: None) -> None:  # noqa: F811
    settings = make_settings("quick", packets=60, hosts=10, repetitions=1, warmup=0, only=("plugins.host",),
                             output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    assert {c.name: c.passed for c in result.checks} == {"plugins.time_budget": True,
                                                         "plugins.circuit_breaker": True}
    for count in (0, 1, 5):
        assert result.metric(f"pipeline.plugins_{count}.benign_mix.packets_per_second") is not None
    assert result.metric("plugins.host_5.benign_mix.us_per_packet") is not None
    assert not [k for k in sys.modules if k.startswith("netsentry_plugin_bench_")]
