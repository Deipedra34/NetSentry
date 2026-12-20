"""Tests for BasePlugin and PluginContext (src/plugins/api.py)."""

from __future__ import annotations

import dataclasses
import logging
from typing import Iterable, Optional

import pytest

from src.plugins.api import AddressHelpers, BasePlugin, PacketView, PluginContext, PluginEvent, PluginInfo


def _context(**overrides: object) -> PluginContext:
    values: dict = {
        "name": "sample_plugin",
        "settings": {"ports": [23]},
        "logger": logging.getLogger("netsentry.plugin.sample_plugin"),
        "monotonic": lambda: 1.0,
        "addresses": AddressHelpers(
            parse=lambda v: None,
            classify=lambda v: "invalid",
            is_private=lambda v: True,
            aggregate=lambda v, p=64: None,
        ),
    }
    values.update(overrides)
    return PluginContext(**values)


class Sample(BasePlugin):
    info = PluginInfo(name="sample_plugin", version="1.0", api_version=1)

    def process_packet(self, packet: PacketView) -> Optional[Iterable[PluginEvent]]:
        return [PluginEvent("hit", packet.src_ip or "", "seen")]


def test_a_plugin_must_implement_process_packet() -> None:
    class Incomplete(BasePlugin):
        info = PluginInfo(name="incomplete", version="1", api_version=1)

    with pytest.raises(TypeError):
        Incomplete()  # type: ignore[abstract]


def test_default_setup_keeps_the_context() -> None:
    plugin = Sample()
    ctx = _context()
    plugin.setup(ctx)
    assert plugin.ctx is ctx


def test_optional_hooks_default_to_doing_nothing() -> None:
    plugin = Sample()
    assert plugin.on_tick(1000.0) is None
    assert plugin.teardown() is None
    assert plugin.selftest() is None


def test_process_packet_returns_plugin_events() -> None:
    events = list(Sample().process_packet(PacketView(timestamp=1.0, src_ip="192.0.2.1")) or [])
    assert events == [PluginEvent("hit", "192.0.2.1", "seen")]


def test_the_context_exposes_only_the_documented_attributes() -> None:
    names = {f.name for f in dataclasses.fields(PluginContext)}
    assert names == {"name", "settings", "logger", "monotonic", "addresses", "state"}
    public = {attr for attr in dir(_context()) if not attr.startswith("_")}
    assert public == names


def test_the_address_helpers_are_only_the_four_functions() -> None:
    assert {f.name for f in dataclasses.fields(AddressHelpers)} == {"parse", "classify", "is_private", "aggregate"}


def test_the_context_is_frozen() -> None:
    ctx = _context()
    with pytest.raises(dataclasses.FrozenInstanceError):
        ctx.settings = {}  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        ctx.name = "other"  # type: ignore[misc]
