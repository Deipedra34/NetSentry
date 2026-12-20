"""Tests for plugin event types on the dashboard: charts, filters, live panel."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

import pytest

from src.database import Database
from src.plugins import registry
from src.plugins.validation import validate_event_types
from src.web import create_app
from tests.test_live_panel_render import _live_script, _run_js

HOSTILE_LABEL = "<img src=x onerror=alert(1)>"


@pytest.fixture(autouse=True)
def _types() -> Iterator[None]:
    registry.clear()
    registry.register(
        validate_event_types("abc", {"hit": {"label": HOSTILE_LABEL, "default_severity": "high"}}).values(),
        critical=True,
    )
    plain = {"hit": {"label": "Plain", "default_severity": "high"}}
    registry.register(validate_event_types("plain_one", plain).values())
    yield
    registry.clear()


@pytest.fixture()
def page(in_memory_db: Database) -> str:
    return create_app(in_memory_db).test_client().get("/").get_data(as_text=True)


def test_plugin_types_join_the_type_filter_escaped(page: str) -> None:
    assert '<option value="plugin_abc_hit">&lt;img src=x onerror=alert(1)&gt; (plugin)</option>' in page
    assert '<option value="plugin_plain_one_hit">Plain (plugin)</option>' in page
    assert HOSTILE_LABEL not in page.replace("\\u003c", "<").split("<script")[0]


def test_plugin_types_are_embedded_as_json_with_their_level(page: str) -> None:
    script = _live_script(page)
    start = script.index("const LIVE_PLUGIN_TYPES = ") + len("const LIVE_PLUGIN_TYPES = ")
    embedded = json.loads(script[start:script.index(";\n", start)])
    assert embedded["plugin_abc_hit"]["severity"] == "high"
    assert embedded["plugin_plain_one_hit"]["severity"] == "low"  # not critical
    assert embedded["plugin_abc_hit"]["color"] in registry.PALETTE
    assert "<img" not in script  # tojson escapes markup inside the script


def test_built_in_filter_options_are_unchanged(page: str) -> None:
    assert '<option value="PORT_SCAN">PORT_SCAN</option>' in page


def test_the_js_palette_choice_matches_python(page: str, tmp_path: Path) -> None:
    types = ["plugin_abc_hit", "plugin_gone_login_burst", "plugin_x_y", "PORT_SCAN"]
    output = _run_js(
        _live_script(page),
        f"out(JSON.stringify({json.dumps(types)}"
        ".map(t => [livePluginColor(t), livePluginLabel(t), liveSeverity(t)])));",
        tmp_path,
    )
    result = json.loads(output.strip().splitlines()[-1])
    assert result[0] == [registry.default_color("plugin_abc_hit"), HOSTILE_LABEL, "high"]
    assert result[1] == [registry.default_color("plugin_gone_login_burst"), "", "low"]
    assert result[2][0] == registry.default_color("plugin_x_y")
    assert result[3][0] == ""  # built-in types keep their own colors


def test_plugin_labels_render_as_text_in_live_rows(page: str, tmp_path: Path) -> None:
    output = _run_js(
        _live_script(page),
        "const row = liveEventRow({timestamp: '2026-01-01T00:00:00Z', event_type: 'plugin_abc_hit',"
        " source_ip: '203.0.113.5', details: '<b>x</b>'});\n"
        "out(JSON.stringify([row.children[1].children[0].className, row.children[2].textContent,"
        " liveTypeLabel('plugin_abc_hit')]));",
        tmp_path,
    )
    badge_class, severity, label = json.loads(output.strip().splitlines()[-1])
    assert badge_class == "badge"  # never a class made from a plugin type
    assert severity == "high"
    assert label == HOSTILE_LABEL  # shown with textContent only


def test_no_plugin_types_without_loaded_plugins(in_memory_db: Database) -> None:
    registry.clear()
    page = create_app(in_memory_db).test_client().get("/").get_data(as_text=True)
    assert "(plugin)</option>" not in page
    assert "const LIVE_PLUGIN_TYPES = {};" in page
