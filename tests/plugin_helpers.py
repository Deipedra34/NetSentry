"""Helpers for the plugin host tests: plugin files in a temporary directory."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path
from typing import Callable, Iterator

import pytest

from src.config import PluginsConfig, parse_plugin_entries
from src.packet_info import PacketInfo
from src.plugins import registry
from src.plugins.host import PluginHost

HEADER = "from src.plugins.api import BasePlugin, PluginEvent, PluginInfo\n"


def plugin_source(name: str, body: str = "", event_types: str = "") -> str:
    """A plugin module named name. body is the class body after info
    (default: a process_packet that never reports anything)."""
    types = event_types or '{"hit": {"label": "Hit", "default_severity": "medium"}}'
    body = textwrap.indent(textwrap.dedent(body), "    ") if body else (
        "    def process_packet(self, packet):\n        return None\n"
    )
    return (
        HEADER
        + "class Plugin(BasePlugin):\n"
        + f"    info = PluginInfo(name={name!r}, version='1.0', api_version=1, description='test plugin',\n"
        + f"                      author='tests', event_types={types})\n"
        + body
    )


def write_plugin(directory: Path, name: str, body: str = "", source: str = "") -> Path:
    path = directory / f"{name}.py"
    path.write_text(source or plugin_source(name, body), encoding="utf-8")
    path.chmod(0o644)
    return path


class FakeClock:
    """A clock tests move by hand."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_host(
    directory: Path,
    load: list,
    state_root: Path | None = None,
    clock: Callable[[], float] | None = None,
    perf_counter: Callable[[], float] | None = None,
    whitelist: list | None = None,
    **settings: object,
) -> PluginHost:
    config = PluginsConfig(enabled=True, directory=str(directory), load=load, **settings)  # type: ignore[arg-type]
    entries, errors = parse_plugin_entries(load)
    assert errors == []
    extra: dict = {"whitelist": whitelist}
    if clock is not None:
        extra["clock"] = clock
    if perf_counter is not None:
        extra["perf_counter"] = perf_counter
    return PluginHost(config, entries, state_root=state_root, cwd=directory.parent, **extra)


def packet(**fields: object) -> PacketInfo:
    """A synthetic TCP SYN packet."""
    values: dict = {
        "timestamp": 1_700_000_000.0, "src_ip": "203.0.113.5", "dst_ip": "192.0.2.10", "protocol": "TCP",
        "src_port": 40000, "dst_port": 23, "tcp_flags": "S", "length": 60, "ip_version": 4,
    }
    values.update(fields)
    return PacketInfo(**values)


@pytest.fixture
def plugin_dir(tmp_path: Path) -> Iterator[Path]:
    directory = tmp_path / "plugins"
    directory.mkdir()
    directory.chmod(0o755)
    registry.clear()
    yield directory.resolve()
    registry.clear()
    for key in [k for k in sys.modules if k.startswith("netsentry_plugin_")]:
        del sys.modules[key]


EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "plugins"


def load_example(directory: Path, name: str, config: dict | None = None, state_root: Path | None = None) -> PluginHost:
    """A host that has loaded examples/plugins/<name>.py from a copy in
    directory, the way NetSentry loads any plugin."""
    path = directory / f"{name}.py"
    path.write_bytes((EXAMPLES / f"{name}.py").read_bytes())
    path.chmod(0o644)
    host = make_host(directory, [{"name": name, "config": config or {}}], state_root=state_root)
    host.load()
    return host
