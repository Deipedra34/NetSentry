"""Tests for plugin runtime statistics, budgets and the circuit breaker."""

from __future__ import annotations

import pytest

from src.plugins.runtime import BUDGET_WINDOW_CALLS, PluginStats, TimeBudget


def test_new_stats_are_zero() -> None:
    stats = PluginStats()
    assert stats.avg_ms == 0.0
    assert stats.snapshot() == {
        "calls": 0, "errors": 0, "events_emitted": 0, "events_dropped": 0,
        "events_suppressed": 0, "avg_ms_per_packet": 0.0,
    }


def test_the_average_covers_every_call() -> None:
    stats = PluginStats()
    for seconds in (0.001, 0.003):
        stats.record_call(seconds)
    assert stats.calls == 2
    assert stats.avg_ms == pytest.approx(2.0)
    assert stats.snapshot()["avg_ms_per_packet"] == 2.0


def test_a_fast_plugin_stays_within_budget() -> None:
    budget = TimeBudget(max_avg_ms=1.0)
    assert all(budget.record(0.0005) is None for _ in range(5000))


def test_a_slow_plugin_is_caught_after_a_full_window() -> None:
    budget = TimeBudget(max_avg_ms=1.0)
    results = [budget.record(0.002) for _ in range(BUDGET_WINDOW_CALLS)]
    assert results[:-1] == [None] * (BUDGET_WINDOW_CALLS - 1)
    assert results[-1] is not None
    assert "2.000 ms per packet on average over 1000 calls" in results[-1]
    assert "max_avg_ms_per_packet is 1" in results[-1]


def test_a_few_slow_calls_do_not_trip_the_budget() -> None:
    budget = TimeBudget(max_avg_ms=1.0)
    results = [budget.record(0.050 if i < 5 else 0.0001) for i in range(BUDGET_WINDOW_CALLS)]
    assert results[-1] is None  # 5 x 50 ms + 995 x 0.1 ms = 0.35 ms on average


def test_windows_start_over() -> None:
    budget = TimeBudget(max_avg_ms=1.0, window_calls=10)
    for _ in range(10):
        budget.record(0.0001)
    results = [budget.record(0.005) for _ in range(10)]
    assert results[-1] is not None and results[:-1] == [None] * 9
