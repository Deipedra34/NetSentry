"""Tests for plugins running inside DetectionEngine (src/engine.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock

import pytest

from src.database import Database
from src.engine import DetectionEngine
from tests.plugin_helpers import FakeClock, make_host, packet, plugin_dir, write_plugin

__all__ = ["plugin_dir"]

EMIT = """
def process_packet(self, packet):
    if packet.dst_port == 23:
        return [PluginEvent("hit", packet.src_ip, "telnet <b>attempt</b>")]
    return None
def on_tick(self, now):
    return [PluginEvent("hit", "198.51.100.9", "tick")] if getattr(self, "tick_once", True) else None
"""


@pytest.fixture
def database(tmp_path: Path):
    db = Database(tmp_path / "events.db")
    yield db
    db.close()


def _engine(plugin_dir: Path, database: Database, body: str = EMIT, **kwargs: Any) -> DetectionEngine:
    write_plugin(plugin_dir, "abc", body)
    host = make_host(plugin_dir, [{"name": "abc"}], clock=FakeClock())
    host.load()
    return DetectionEngine(database, [], plugin_host=host, **kwargs)


def test_plugin_events_are_stored_like_built_in_events(plugin_dir: Path, database: Database) -> None:
    engine = _engine(plugin_dir, database)
    engine.handle_packet(packet())
    stored = database.get_events(10)
    types = sorted(e.event_type for e in stored)
    assert types == ["plugin_abc_hit", "plugin_abc_hit"]  # one from on_tick, one from the packet
    details = {e.details for e in stored}
    assert "telnet <b>attempt</b>" in details  # stored as text; escaped wherever shown
    assert engine.event_count == 2


def test_consumers_see_plugin_events(plugin_dir: Path, database: Database) -> None:
    siem, notifier, pcap, blocker = MagicMock(), MagicMock(), MagicMock(), MagicMock()
    engine = _engine(plugin_dir, database, siem=siem, notifier=notifier, pcap_exporter=pcap, auto_blocker=blocker)
    engine.handle_packet(packet())
    assert siem.forward.call_count == 2
    assert notifier.notify.call_count == 2
    assert blocker.maybe_block.call_count == 2
    # the tick event has no packet, so it has nothing to export
    assert pcap.export.call_count == 1


def test_whitelisted_sources_skip_plugins_too(plugin_dir: Path, database: Database) -> None:
    write_plugin(plugin_dir, "abc", """
        def process_packet(self, packet):
            self.seen = getattr(self, "seen", 0) + 1
            return None
    """)
    host = make_host(plugin_dir, [{"name": "abc"}])
    host.load()
    engine = DetectionEngine(database, [], whitelist=["203.0.113.0/24"], plugin_host=host)
    engine.handle_packet(packet())
    assert getattr(host.record("abc").plugin, "seen", 0) == 0


def test_a_broken_host_never_breaks_capture(plugin_dir: Path, database: Database) -> None:
    host = MagicMock()
    host.maybe_tick.side_effect = RuntimeError("tick")
    host.process_packet.side_effect = RuntimeError("boom")
    engine = DetectionEngine(database, [], plugin_host=host)
    engine.handle_packet(packet())
    assert engine.packet_count == 1


def test_built_in_detectors_still_run_first(plugin_dir: Path, database: Database) -> None:
    order: List[str] = []
    detector = MagicMock()
    detector.name = "FAKE"

    def detect(pkt: Any) -> list:
        order.append("built-in")
        return []

    detector.process_packet.side_effect = detect
    host = MagicMock()
    host.maybe_tick.return_value = []
    host.process_packet.side_effect = lambda pkt: order.append("plugins") or []
    DetectionEngine(database, [detector], plugin_host=host).handle_packet(packet())
    assert order == ["built-in", "plugins"]


def test_without_a_host_nothing_changes(database: Database) -> None:
    engine = DetectionEngine(database, [])
    assert engine.plugin_host is None
    engine.handle_packet(packet())
    assert database.get_events(10) == []
