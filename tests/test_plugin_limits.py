"""Tests for the engine-enforced limits on plugin events."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from src.plugins.limits import CooldownTable, EventRateLimiter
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


def test_the_cooldown_table_holds_back_repeats() -> None:
    table = CooldownTable(60)
    key = ("abc", "plugin_abc_hit", "203.0.113.5")
    assert table.allow(key, 0.0) is True
    assert table.allow(key, 59.0) is False
    assert table.allow(key, 60.0) is True
    assert table.allow(("abc", "plugin_abc_hit", "203.0.113.6"), 61.0) is True


def test_a_zero_cooldown_allows_everything() -> None:
    table = CooldownTable(0)
    assert all(table.allow(("a", "b", "c"), 1.0) for _ in range(5))
    assert len(table) == 0


def test_the_cooldown_table_is_bounded() -> None:
    table = CooldownTable(60, max_keys=3)
    for i in range(5):
        table.allow(("abc", "t", str(i)), float(i))
    assert len(table) == 3
    assert table.allow(("abc", "t", "0"), 5.0) is True  # its entry was evicted


def test_the_engine_enforces_cooldowns_per_plugin_type_and_source(plugin_dir: Path) -> None:
    clock = FakeClock()
    write_plugin(plugin_dir, "abc", """
        def process_packet(self, packet):
            return [PluginEvent("hit", packet.src_ip, "again")]
    """)
    host = make_host(plugin_dir, [{"name": "abc"}], clock=clock, default_cooldown_seconds=60)
    host.load()
    assert len(host.process_packet(packet())) == 1
    assert host.process_packet(packet()) == []
    assert len(host.process_packet(packet(src_ip="203.0.113.6"))) == 1
    assert host.record("abc").stats.events_suppressed == 1
    clock.advance(60)
    assert len(host.process_packet(packet())) == 1


def test_ipv6_sources_share_a_cooldown_per_prefix(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc", """
        def process_packet(self, packet):
            return [PluginEvent("hit", packet.src_ip, "again")]
    """)
    host = make_host(plugin_dir, [{"name": "abc"}], clock=FakeClock(), default_cooldown_seconds=60)
    host.load()
    assert len(host.process_packet(packet(src_ip="2606:4700:1:2::1", ip_version=6))) == 1
    # another address in the same /64: still on cooldown
    assert host.process_packet(packet(src_ip="2606:4700:1:2::99", ip_version=6)) == []
    assert len(host.process_packet(packet(src_ip="2606:4700:1:3::1", ip_version=6))) == 1


def test_whitelisted_sources_are_exempt_from_plugin_events(plugin_dir: Path) -> None:
    # the packet's own source isn't whitelisted, but the address the plugin
    # names as the event's source is
    write_plugin(plugin_dir, "abc", """
        def process_packet(self, packet):
            return [PluginEvent("hit", "10.1.2.3", "internal"), PluginEvent("hit", "2606:4700::1", "v6"),
                    PluginEvent("hit", packet.src_ip, "outside")]
    """)
    host = make_host(plugin_dir, [{"name": "abc"}], clock=FakeClock(), whitelist=["10.0.0.0/8", "2606:4700::/32"])
    host.load()
    events = host.process_packet(packet())
    assert [e.details for e in events] == ["outside"]
    assert host.record("abc").stats.events_suppressed == 2
