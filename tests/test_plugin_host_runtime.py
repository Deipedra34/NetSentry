"""Tests for running plugins in PluginHost: events, isolation, budgets."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from src.plugins.host import ACTIVE, DISABLED, MAX_EVENTS_PER_CALL
from src.plugins.runtime import BUDGET_WINDOW_CALLS
from tests.plugin_helpers import FakeClock, make_host, packet, plugin_dir, write_plugin

__all__ = ["plugin_dir"]

EMIT = """
def process_packet(self, packet):
    return [PluginEvent("hit", packet.src_ip, "telnet attempt", packet.dst_ip, packet.dst_port)]
"""


def _loaded(plugin_dir: Path, body: str = EMIT, name: str = "abc", **kwargs: object):
    write_plugin(plugin_dir, name, body)
    host = make_host(plugin_dir, [{"name": name, **kwargs.pop("entry", {})}], **kwargs)  # type: ignore[arg-type]
    host.load()
    assert host.record(name).status == ACTIVE, host.record(name).reason
    return host


def test_events_become_namespaced_engine_events(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir)
    [event] = host.process_packet(packet())
    assert event.event_type == "plugin_abc_hit"
    assert event.source_ip == "203.0.113.5"
    assert event.details == "telnet attempt [to 192.0.2.10:23]"
    assert event.destination_ip == "192.0.2.10"
    assert event.severity == "medium"
    assert event.id is None
    assert event.timestamp.timestamp() == 1_700_000_000.0
    assert host.record("abc").stats.events_emitted == 1


def test_a_port_without_an_address_is_named_too(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            yield PluginEvent("hit", packet.src_ip, "x", destination_port=23)
    """)
    assert host.process_packet(packet())[0].details == "x [to port 23]"


def test_plugins_get_a_packet_view_without_the_scapy_object(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            self.seen = packet
            return None
    """)
    host.process_packet(packet(raw_packet=object()))
    seen = host.record("abc").plugin.seen
    assert type(seen).__name__ == "PacketView"
    assert not hasattr(seen, "raw_packet")
    with pytest.raises(AttributeError):
        seen.src_ip = "1.2.3.4"


def test_every_plugin_shares_one_view(plugin_dir: Path) -> None:
    body = """
        def process_packet(self, packet):
            SEEN.append(packet)
            return None
    """
    for name in ("one_plugin", "two_plugin"):
        write_plugin(plugin_dir, name, source=(
            "SEEN = []\n" + __import__("tests.plugin_helpers", fromlist=["x"]).plugin_source(name, body)
        ))
    host = make_host(plugin_dir, [{"name": "one_plugin"}, {"name": "two_plugin"}])
    host.load()
    host.process_packet(packet())
    import sys
    first = sys.modules["netsentry_plugin_one_plugin"].SEEN[0]
    assert sys.modules["netsentry_plugin_two_plugin"].SEEN[0] is first


def test_an_exception_is_isolated_and_counted(plugin_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    write_plugin(plugin_dir, "broken_one", body="""
        def process_packet(self, packet):
            raise ValueError("bad packet")
    """)
    write_plugin(plugin_dir, "good_one", body=EMIT)
    host = make_host(plugin_dir, [{"name": "broken_one"}, {"name": "good_one"}])
    host.load()
    with caplog.at_level(logging.DEBUG, logger="netsentry.plugins"):
        events = host.process_packet(packet())
    assert [e.event_type for e in events] == ["plugin_good_one_hit"]
    assert host.record("broken_one").stats.errors == 1
    assert "Plugin broken_one: process_packet raised ValueError: bad packet" in caplog.text
    assert "Traceback" in caplog.text  # at debug level only
    warning = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warning and "Traceback" not in warning[0].getMessage()


def test_even_system_exit_from_a_plugin_is_contained(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            raise SystemExit(1)
    """)
    assert host.process_packet(packet()) == []
    assert host.record("abc").stats.errors == 1


def test_warnings_about_one_plugin_are_rate_limited(plugin_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            raise ValueError("again")
    """, clock=clock)
    with caplog.at_level(logging.WARNING, logger="netsentry.plugins"):
        for _ in range(5):
            host.process_packet(packet())
        clock.advance(61)
        host.process_packet(packet())
    assert caplog.text.count("process_packet raised") == 2


def test_the_circuit_breaker_disables_a_failing_plugin(plugin_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            self.calls = getattr(self, "calls", 0) + 1
            raise ValueError("again")
    """, clock=clock, entry={"max_errors": 3, "error_window_seconds": 60})
    with caplog.at_level(logging.WARNING, logger="netsentry.plugins"):
        for _ in range(10):
            host.process_packet(packet())
    record = host.record("abc")
    assert record.status == DISABLED
    assert record.reason == "circuit breaker: more than 3 errors within 60 seconds"
    assert record.plugin.calls == 4  # never called again once disabled
    assert caplog.text.count("disabled for the rest of this run") == 1


def test_invalid_events_are_dropped_and_count_as_errors(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            return [
                PluginEvent("hit", "not-an-ip", "x"),
                PluginEvent("undeclared", packet.src_ip, "x"),
                "not an event",
                PluginEvent("hit", packet.src_ip, "ok"),
            ]
    """)
    events = host.process_packet(packet())
    assert [e.details for e in events] == ["ok"]
    stats = host.record("abc").stats
    assert stats.events_dropped == 3 and stats.errors == 3 and stats.events_emitted == 1


def test_too_many_events_in_one_call_are_cut(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            while True:
                yield PluginEvent("hit", packet.src_ip, "flood")
    """, max_events_per_second=1000, default_cooldown_seconds=0)
    assert len(host.process_packet(packet())) == MAX_EVENTS_PER_CALL
    assert host.record("abc").stats.events_dropped == 1


def test_the_time_budget_disables_a_slow_plugin(plugin_dir: Path) -> None:
    ticks = iter(range(10**7))
    # every call appears to take 5 ms
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            return None
    """, perf_counter=lambda: next(ticks) * 0.005, entry={"max_avg_ms_per_packet": 1.0})
    for _ in range(BUDGET_WINDOW_CALLS - 1):
        host.process_packet(packet())
    assert host.record("abc").status == ACTIVE
    host.process_packet(packet())
    record = host.record("abc")
    assert record.status == DISABLED and record.reason.startswith("too slow: 5.000 ms per packet")
    assert record.stats.avg_ms == pytest.approx(5.0)
    assert host.process_packet(packet()) == []


def test_a_fast_plugin_keeps_running(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            return None
    """)
    for _ in range(BUDGET_WINDOW_CALLS * 2):
        host.process_packet(packet())
    assert host.record("abc").status == ACTIVE


def test_on_tick_runs_about_once_a_second(plugin_dir: Path) -> None:
    clock = FakeClock()
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            return None
        def on_tick(self, now):
            self.ticks = getattr(self, "ticks", []) + [now]
            return [PluginEvent("hit", "198.51.100.7", "tick")]
    """, clock=clock)
    assert [e.details for e in host.maybe_tick(5.0)] == ["tick"]
    assert host.maybe_tick(5.5) == []
    clock.advance(1.0)
    host.maybe_tick(6.0)
    assert host.record("abc").plugin.ticks == [5.0, 6.0]


def test_on_tick_errors_are_isolated(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            return None
        def on_tick(self, now):
            raise RuntimeError("tick failed")
    """)
    assert host.maybe_tick(1.0) == []
    assert host.record("abc").stats.errors == 1


def test_nothing_runs_without_active_plugins(plugin_dir: Path) -> None:
    host = make_host(plugin_dir, [{"name": "missing_one"}])
    host.load()
    assert host.process_packet(packet()) == [] and host.maybe_tick(1.0) == []


def test_disable_stops_a_plugin_once(plugin_dir: Path) -> None:
    host = _loaded(plugin_dir)
    assert host.disable("abc", "disabled by admin") is True
    assert host.disable("abc", "again") is False
    assert host.disable("nobody", "x") is False
    assert host.record("abc").reason == "disabled by admin"
    assert host.process_packet(packet()) == []
    assert host.status()[0]["status"] == DISABLED


def test_teardown_runs_and_saves_state(plugin_dir: Path, tmp_path: Path) -> None:
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            self.ctx.state.set("last", packet.src_ip)
            return None
        def teardown(self):
            self.ctx.state.set("closed", True)
    """, state_root=tmp_path / "state")
    host.process_packet(packet())
    host.teardown()
    saved = (tmp_path / "state" / "abc" / "state.json").read_text()
    assert '"closed": true' in saved and "203.0.113.5" in saved


def test_teardown_errors_never_stop_shutdown(plugin_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    write_plugin(plugin_dir, "bad_one", body="""
        def process_packet(self, packet):
            return None
        def teardown(self):
            raise RuntimeError("cannot close")
    """)
    write_plugin(plugin_dir, "good_one", body="""
        def process_packet(self, packet):
            return None
        def teardown(self):
            self.closed = True
    """)
    host = make_host(plugin_dir, [{"name": "bad_one"}, {"name": "good_one"}])
    host.load()
    with caplog.at_level(logging.WARNING, logger="netsentry.plugins"):
        host.teardown()
    assert "teardown raised RuntimeError: cannot close" in caplog.text
    assert host.record("good_one").plugin.closed is True


def test_a_failing_state_save_is_only_logged(
    plugin_dir: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    blocker = tmp_path / "state"
    blocker.write_text("a file where the folder should be")
    host = _loaded(plugin_dir, body="""
        def process_packet(self, packet):
            return None
        def teardown(self):
            self.ctx.state.set("k", 1)
    """, state_root=blocker)
    with caplog.at_level(logging.WARNING, logger="netsentry.plugins"):
        host.teardown()
    assert "its state could not be saved" in caplog.text
