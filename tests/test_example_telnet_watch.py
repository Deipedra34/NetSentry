"""Tests for the telnet_watch example plugin (examples/plugins/)."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.plugin_testing import make_packet, run_plugin
from src.plugins.api import BasePlugin
from tests.plugin_helpers import load_example, packet, plugin_dir  # noqa: F401 - fixture


def telnet_watch(directory: Path) -> type[BasePlugin]:
    host = load_example(directory, "telnet_watch")
    record = host.records[0]
    assert record.status == "active", record.reason
    assert record.plugin is not None
    return type(record.plugin)


def test_loads_and_passes_its_selftest(plugin_dir: Path) -> None:  # noqa: F811
    cls = telnet_watch(plugin_dir)
    cls().selftest()


def test_reports_syn_to_default_ports(plugin_dir: Path) -> None:  # noqa: F811
    cls = telnet_watch(plugin_dir)
    packets = [make_packet(dst_port=23), make_packet(dst_port=2323), make_packet(dst_port=22)]
    events = run_plugin(cls(), packets)
    assert [(e.event_type, e.destination_port, e.severity) for e in events] == [
        ("telnet_attempt", 23, "medium"),
        ("telnet_attempt", 2323, "medium"),
    ]
    assert events[0].details == "TCP connection attempt to Telnet port 23"
    assert events[0].source_ip == "198.51.100.20" and events[0].destination_ip == "192.0.2.10"


def test_ignores_replies_udp_and_other_flags(plugin_dir: Path) -> None:  # noqa: F811
    cls = telnet_watch(plugin_dir)
    packets = [
        make_packet(dst_port=23, tcp_flags="SA"),
        make_packet(dst_port=23, tcp_flags="A"),
        make_packet(dst_port=23, protocol="UDP", tcp_flags=None),
    ]
    assert run_plugin(cls(), packets) == []


def test_configured_ports_replace_the_defaults(plugin_dir: Path) -> None:  # noqa: F811
    cls = telnet_watch(plugin_dir)
    packets = [make_packet(dst_port=23), make_packet(dst_port=8023)]
    events = run_plugin(cls(), packets, settings={"ports": [8023]})
    assert [e.destination_port for e in events] == [8023]


@pytest.mark.parametrize("ports", [[], [0], [65536], ["23"], [True], "23", list(range(1, 66))])
def test_bad_port_lists_are_refused_at_setup(plugin_dir: Path, ports: object) -> None:  # noqa: F811
    cls = telnet_watch(plugin_dir)
    with pytest.raises(ValueError):
        run_plugin(cls(), [], settings={"ports": ports})


def test_bad_config_marks_the_plugin_failed_in_the_host(plugin_dir: Path) -> None:  # noqa: F811
    host = load_example(plugin_dir, "telnet_watch", config={"ports": ["telnet"]})
    assert host.records[0].status == "failed"
    assert "invalid port" in host.records[0].reason


def test_runs_inside_the_host_with_namespaced_types(plugin_dir: Path) -> None:  # noqa: F811
    host = load_example(plugin_dir, "telnet_watch")
    events = host.process_packet(packet(dst_port=23))
    assert [e.event_type for e in events] == ["plugin_telnet_watch_telnet_attempt"]
    assert host.process_packet(packet(dst_port=80)) == []
