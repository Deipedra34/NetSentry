"""Tests for plugin runtime statistics, budgets and the circuit breaker."""

from __future__ import annotations

import pytest

from src.plugins.runtime import PluginStats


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
