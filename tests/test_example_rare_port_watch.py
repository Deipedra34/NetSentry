"""Tests for the rare_port_watch example plugin (examples/plugins/)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.plugin_testing import make_packet, run_plugin
from src.plugins.api import BasePlugin
from tests.plugin_helpers import load_example, packet, plugin_dir  # noqa: F401 - fixture


def rare_port_watch(directory: Path) -> type[BasePlugin]:
    host = load_example(directory, "rare_port_watch")
    record = host.records[0]
    assert record.status == "active", record.reason
    assert record.plugin is not None
    return type(record.plugin)


def test_loads_and_passes_its_selftest(plugin_dir: Path) -> None:  # noqa: F811
    rare_port_watch(plugin_dir)().selftest()


def test_reports_each_new_pair_once(plugin_dir: Path) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    packets = [
        make_packet(dst_port=4444),
        make_packet(dst_port=4444, src_ip="198.51.100.99"),
        make_packet(dst_port=4444, dst_ip="192.0.2.11"),
        make_packet(dst_port=8081),
    ]
    events = run_plugin(cls(), packets)
    assert [(e.event_type, e.destination_ip, e.destination_port, e.severity) for e in events] == [
        ("new_port", "192.0.2.10", 4444, "low"),
        ("new_port", "192.0.2.11", 4444, "low"),
        ("new_port", "192.0.2.10", 8081, "low"),
    ]


def test_allowlisted_ports_and_non_syn_packets_are_ignored(plugin_dir: Path) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    packets = [
        make_packet(dst_port=443),
        make_packet(dst_port=4444, tcp_flags="SA"),
        make_packet(dst_port=4444, protocol="UDP", tcp_flags=None),
    ]
    assert run_plugin(cls(), packets) == []


def test_configured_allowlist_replaces_the_default(plugin_dir: Path) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    events = run_plugin(cls(), [make_packet(dst_port=443), make_packet(dst_port=4444)],
                        settings={"allowed_ports": [4444]})
    assert [e.destination_port for e in events] == [443]


def test_seen_pairs_survive_a_restart(plugin_dir: Path, tmp_path: Path) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    state = tmp_path / "state"
    assert len(run_plugin(cls(), [make_packet(dst_port=4444)], state_dir=state)) == 1
    assert json.loads((state / "state.json").read_text()) == {"seen": ["192.0.2.10|4444"]}
    assert run_plugin(cls(), [make_packet(dst_port=4444)], state_dir=state) == []
    assert len(run_plugin(cls(), [make_packet(dst_port=5555)], state_dir=state)) == 1


def test_max_pairs_forgets_the_oldest(plugin_dir: Path, tmp_path: Path) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    state = tmp_path / "state"
    ports = [5001, 5002, 5003]
    run_plugin(cls(), [make_packet(dst_port=p) for p in ports], settings={"max_pairs": 2}, state_dir=state)
    assert json.loads((state / "state.json").read_text())["seen"] == ["192.0.2.10|5002", "192.0.2.10|5003"]
    events = run_plugin(cls(), [make_packet(dst_port=5001)], settings={"max_pairs": 2}, state_dir=state)
    assert [e.destination_port for e in events] == [5001]


def test_a_full_store_is_logged_not_fatal(plugin_dir: Path, tmp_path: Path, caplog) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    state = tmp_path / "state"
    (state).mkdir()
    (state / "state.json").write_text(json.dumps({"filler": "x" * (256 * 1024 - 40)}))
    run_plugin(cls(), [make_packet(dst_port=4444)], state_dir=state)
    assert "could not keep its seen pairs" in caplog.text


def test_damaged_state_is_ignored(plugin_dir: Path, tmp_path: Path) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    state = tmp_path / "state"
    state.mkdir()
    (state / "state.json").write_text(json.dumps({"seen": "not a list"}))
    assert len(run_plugin(cls(), [make_packet(dst_port=4444)], state_dir=state)) == 1
    (state / "state.json").write_text(json.dumps({"seen": [1, None, "192.0.2.10|4444"]}))
    assert run_plugin(cls(), [make_packet(dst_port=4444)], state_dir=state) == []


@pytest.mark.parametrize("settings", [
    {"allowed_ports": "443"}, {"allowed_ports": [0]}, {"allowed_ports": list(range(1, 1100))},
    {"max_pairs": 0}, {"max_pairs": 4001}, {"max_pairs": "10"}, {"max_pairs": True},
])
def test_bad_settings_are_refused_at_setup(plugin_dir: Path, settings: dict) -> None:  # noqa: F811
    cls = rare_port_watch(plugin_dir)
    with pytest.raises(ValueError):
        run_plugin(cls(), [], settings=settings)


def test_runs_inside_the_host_and_keeps_state_in_the_state_root(plugin_dir: Path, tmp_path: Path) -> None:  # noqa: F811
    root = tmp_path / "data" / "plugins"
    host = load_example(plugin_dir, "rare_port_watch", state_root=root)
    events = host.process_packet(packet(dst_port=4444))
    assert [e.event_type for e in events] == ["plugin_rare_port_watch_new_port"]
    host.teardown()
    saved = json.loads((root / "rare_port_watch" / "state.json").read_text())
    assert saved == {"seen": ["192.0.2.10|4444"]}
