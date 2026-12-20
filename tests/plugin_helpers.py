"""Helpers for the plugin host tests: plugin files in a temporary directory."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path
from typing import Iterator

import pytest

from src.config import PluginsConfig, parse_plugin_entries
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


def make_host(directory: Path, load: list, state_root: Path | None = None, **settings: object) -> PluginHost:
    config = PluginsConfig(enabled=True, directory=str(directory), load=load, **settings)  # type: ignore[arg-type]
    entries, errors = parse_plugin_entries(load)
    assert errors == []
    return PluginHost(config, entries, state_root=state_root, cwd=directory.parent)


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
