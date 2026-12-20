"""Tests for the plugin authoring helpers (src/plugin_testing.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.plugin_testing import PACKET_DEFAULTS, make_packet, run_plugin
from src.plugins.api import BasePlugin, PacketView, PluginEvent, PluginInfo


class Recorder(BasePlugin):
    info = PluginInfo(
        name="recorder", version="1", api_version=1,
        event_types={"seen": {"label": "Seen", "default_severity": "medium"}},
    )

    def setup(self, ctx):
        super().setup(ctx)
        self.packets = []
        self.ticks = []
        self.closed = False

    def process_packet(self, packet):
        self.packets.append(packet)
        if packet.dst_port in self.ctx.settings.get("ports", []):
            yield PluginEvent("seen", packet.src_ip, f"to\n{packet.dst_port}", packet.dst_ip, packet.dst_port)

    def on_tick(self, now):
        self.ticks.append((now, self.ctx.monotonic()))

    def teardown(self):
        self.closed = True
        if self.ctx.state is not None:
            self.ctx.state.set("count", len(self.packets))


def test_make_packet_defaults_and_overrides() -> None:
    packet = make_packet(dst_port=23, src_ip="2001:db8::1", ip_version=6)
    assert isinstance(packet, PacketView)
    assert packet.dst_port == 23 and packet.src_ip == "2001:db8::1"
    assert packet.protocol == "TCP" and packet.is_syn
    assert make_packet().timestamp == PACKET_DEFAULTS["timestamp"]


def test_make_packet_rejects_unknown_fields() -> None:
    with pytest.raises(TypeError):
        make_packet(dst_prot=23)


def test_run_plugin_returns_validated_events() -> None:
    plugin = Recorder()
    events = run_plugin(plugin, [make_packet(dst_port=23), make_packet(dst_port=80)], settings={"ports": [23]})
    assert events == [PluginEvent("seen", "198.51.100.20", "to 23", "192.0.2.10", 23, "medium")]
    assert plugin.closed is True


def test_timestamps_and_the_clock_are_controlled() -> None:
    plugin = Recorder()
    run_plugin(plugin, [make_packet()] * 4, start=100.0, step=0.5)
    assert [p.timestamp for p in plugin.packets] == [100.0, 100.5, 101.0, 101.5]
    assert plugin.ticks == [(100.0, 100.0), (101.0, 101.0)]


def test_settings_are_copied() -> None:
    settings = {"ports": [23]}

    class Mutator(Recorder):
        def setup(self, ctx):
            super().setup(ctx)
            ctx.settings["ports"].append(99)

    run_plugin(Mutator(), [], settings=settings)
    assert settings == {"ports": [23]}


def test_state_is_saved_when_a_folder_is_given(tmp_path: Path) -> None:
    run_plugin(Recorder(), [make_packet()] * 3, state_dir=tmp_path / "state")
    assert json.loads((tmp_path / "state" / "state.json").read_text()) == {"count": 3}


def test_invalid_events_fail_loudly() -> None:
    class Bad(Recorder):
        def process_packet(self, packet):
            return [PluginEvent("seen", "not-an-ip", "x")]

    with pytest.raises(AssertionError, match="NetSentry would drop this event: source_ip"):
        run_plugin(Bad(), [make_packet()])


def test_invalid_info_fails_loudly() -> None:
    from src.plugins.loader import PluginLoadError

    class NoTypes(Recorder):
        info = PluginInfo(name="no_types", version="1", api_version=1)

    with pytest.raises(PluginLoadError, match="declares no event types"):
        run_plugin(NoTypes(), [])
