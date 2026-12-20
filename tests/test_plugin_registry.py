"""Tests for the plugin event type registry (src/plugins/registry.py)."""

from __future__ import annotations

from typing import Iterator

import pytest

from src.plugins import registry
from src.plugins.loader import PluginLoadError
from src.plugins.validation import validate_event_types


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    registry.clear()
    yield
    registry.clear()


def _specs(plugin: str, *shorts: str):
    return validate_event_types(plugin, {s: {"label": s.title(), "default_severity": "high"} for s in shorts}).values()


def test_registered_types_carry_labels_opt_ins_and_colors() -> None:
    registry.register(_specs("abc", "hit"), critical=True, auto_block=False)
    entry = registry.lookup("plugin_abc_hit")
    assert entry is not None
    assert (entry.plugin, entry.label, entry.default_severity) == ("abc", "Hit", "high")
    assert entry.critical is True and entry.auto_block is False
    assert entry.color in registry.PALETTE
    assert registry.registered() == [entry]


def test_built_in_and_unknown_types_are_not_registered() -> None:
    assert registry.lookup("PORT_SCAN") is None
    assert registry.lookup("plugin_gone_hit") is None
    assert registry.lookup(None) is None
    assert registry.is_plugin_type("plugin_gone_hit")
    assert not registry.is_plugin_type("PORT_SCAN")
    assert not registry.is_plugin_type(5)


def test_two_plugins_cannot_share_a_type() -> None:
    # "foo" + "bar_baz" and "foo_bar" + "baz" both namespace to plugin_foo_bar_baz
    registry.register(_specs("foo", "bar_baz"))
    with pytest.raises(PluginLoadError, match="already registered by plugin 'foo'"):
        registry.register(_specs("foo_bar", "baz", "other"))
    assert registry.lookup("plugin_foo_bar_other") is None  # all or none
    assert registry.lookup("plugin_foo_bar_baz").plugin == "foo"


def test_unregister_forgets_only_that_plugin() -> None:
    registry.register(_specs("abc", "hit"))
    registry.register(_specs("xyz", "hit"))
    registry.unregister_plugin("abc")
    assert registry.lookup("plugin_abc_hit") is None
    assert registry.lookup("plugin_xyz_hit") is not None


def test_default_colors_are_deterministic_palette_entries() -> None:
    assert registry.default_color("plugin_abc_hit") == registry.default_color("plugin_abc_hit")
    colors = {registry.default_color(f"plugin_p{i}_hit") for i in range(200)}
    assert colors <= set(registry.PALETTE)
    assert len(colors) > len(registry.PALETTE) // 2


def test_default_color_matches_the_documented_hash() -> None:
    # FNV-1a over "ab": 0x811C9DC5 ^ 0x61, * prime, ^ 0x62, * prime (mod 2**32)
    value = ((0x811C9DC5 ^ 0x61) * 0x01000193) & 0xFFFFFFFF
    value = ((value ^ 0x62) * 0x01000193) & 0xFFFFFFFF
    assert value == 0x4D2505CA
    assert registry.default_color("ab") == registry.PALETTE[value % len(registry.PALETTE)]


def test_fallback_labels() -> None:
    assert registry.fallback_label("plugin_gone_login_burst") == "gone login burst"
    assert registry.fallback_label("ODD") == "ODD"
