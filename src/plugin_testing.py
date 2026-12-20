"""Helpers for testing NetSentry plugins without Scapy or real traffic.

    from src.plugin_testing import make_packet, run_plugin

    def test_flags_telnet():
        events = run_plugin(TelnetWatch(), [make_packet(dst_port=23)], settings={"ports": [23]})
        assert [e.event_type for e in events] == ["connection_attempt"]

make_packet() builds a PacketView with sane defaults (a TCP SYN from
198.51.100.20 to 192.0.2.10:80) and any field overridden. run_plugin()
runs a plugin the way NetSentry would -- checked info, setup() with a
context, every packet through process_packet(), on_tick() once per
simulated second, teardown() -- and returns its events after NetSentry's
own validation and sanitizing. See docs/plugins.md "Testing".
"""

from __future__ import annotations

import copy
import logging
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from src.plugins.api import BasePlugin, PacketView, PluginContext, PluginEvent, PluginState
from src.plugins.host import ADDRESS_HELPERS
from src.plugins.validation import InvalidEvent, check_event, validate_event_types, validate_info

__all__ = ["make_packet", "run_plugin"]

# the defaults make_packet() starts from
PACKET_DEFAULTS: Dict[str, Any] = {
    "timestamp": 1_700_000_000.0,
    "src_ip": "198.51.100.20",
    "dst_ip": "192.0.2.10",
    "protocol": "TCP",
    "src_port": 51000,
    "dst_port": 80,
    "tcp_flags": "S",
    "length": 60,
    "ip_length": 40,
    "ip_version": 4,
}


def make_packet(**fields: Any) -> PacketView:
    """A PacketView from PACKET_DEFAULTS with fields overridden. An unknown
    field name raises TypeError, so typos don't pass silently."""
    values = dict(PACKET_DEFAULTS)
    values.update(fields)
    return PacketView(**values)


class _Clock:
    def __init__(self, start: float) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def run_plugin(
    plugin: BasePlugin,
    packets: Iterable[PacketView],
    settings: Optional[Dict[str, Any]] = None,
    state_dir: Optional[Path] = None,
    start: float = PACKET_DEFAULTS["timestamp"],
    step: float = 1.0,
) -> List[PluginEvent]:
    """Runs plugin over packets and returns the events NetSentry would
    accept, validated and sanitized (event_type is the short name).

    Packet i gets the timestamp start + i * step, and the context's
    monotonic clock follows it, so time-based logic is deterministic.
    settings is the plugin's config mapping (deep-copied); state_dir, when
    given, holds its state store. An invalid event or an invalid info
    raises AssertionError with NetSentry's reason."""
    declared = getattr(plugin, "info", None)
    info = validate_info(declared, getattr(declared, "name", ""))
    specs = validate_event_types(info.name, info.event_types)
    clock = _Clock(start)
    state = PluginState(state_dir) if state_dir is not None else None
    plugin.setup(
        PluginContext(
            name=info.name,
            settings=copy.deepcopy(settings or {}),
            logger=logging.getLogger(f"netsentry.plugin.{info.name}"),
            monotonic=clock,
            addresses=ADDRESS_HELPERS,
            state=state,
        )
    )
    events: List[PluginEvent] = []

    def collect(returned: Any) -> None:
        for item in list(returned or []):
            try:
                checked = check_event(item, specs)
            except InvalidEvent as exc:
                raise AssertionError(f"NetSentry would drop this event: {exc}") from None
            events.append(
                PluginEvent(
                    event_type=checked.spec.short,
                    source_ip=checked.source_ip,
                    details=checked.details,
                    destination_ip=checked.destination_ip,
                    destination_port=checked.destination_port,
                    severity=checked.severity,
                )
            )

    last_tick: Optional[float] = None
    for index, packet in enumerate(packets):
        timestamp = start + index * step
        clock.now = timestamp
        collect(plugin.process_packet(replace(packet, timestamp=timestamp)))
        if last_tick is None or timestamp - last_tick >= 1.0:
            last_tick = timestamp
            collect(plugin.on_tick(timestamp))
    plugin.teardown()
    if state is not None:
        state.save()
    return events
