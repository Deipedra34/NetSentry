"""Tests for the engine-enforced limits on plugin events."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from src.plugins.limits import EventRateLimiter
from tests.plugin_helpers import FakeClock, make_host, packet, plugin_dir, write_plugin

__all__ = ["plugin_dir"]

BURST = """
def process_packet(self, packet):
    return [PluginEvent("hit", f"203.0.113.{i}", "burst") for i in range(1, 21)]
"""


def test_the_rate_limiter_allows_a_full_window_then_refuses() -> None:
    limiter = EventRateLimiter(3)
    assert [limiter.allow(10.0) for _ in range(5)] == [True, True, True, False, False]
    assert limiter.allow(10.9) is False
    assert limiter.allow(11.0) is True


def test_excess_plugin_events_are_dropped_counted_and_warned_once(
    plugin_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    clock = FakeClock()
    write_plugin(plugin_dir, "abc", BURST)
    host = make_host(plugin_dir, [{"name": "abc"}], clock=clock, max_events_per_second=5,
                     default_cooldown_seconds=0)
    host.load()
    with caplog.at_level(logging.WARNING, logger="netsentry.plugins"):
        assert len(host.process_packet(packet())) == 5
        assert host.process_packet(packet()) == []
    stats = host.record("abc").stats
    assert stats.events_emitted == 5 and stats.events_dropped == 35
    assert caplog.text.count("plugins.max_events_per_second") == 1
    clock.advance(1.0)
    assert len(host.process_packet(packet())) == 5


def test_each_plugin_has_its_own_rate_limit(plugin_dir: Path) -> None:
    for name in ("one_plugin", "two_plugin"):
        write_plugin(plugin_dir, name, BURST)
    host = make_host(plugin_dir, [{"name": "one_plugin"}, {"name": "two_plugin"}], clock=FakeClock(),
                     max_events_per_second=2, default_cooldown_seconds=0)
    host.load()
    events = host.process_packet(packet())
    assert sorted(e.event_type for e in events) == ["plugin_one_plugin_hit"] * 2 + ["plugin_two_plugin_hit"] * 2
