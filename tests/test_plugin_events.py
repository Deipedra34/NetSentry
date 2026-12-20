"""Tests for validating and sanitizing plugin events (src/plugins/validation.py)."""

from __future__ import annotations

import pytest

from src.plugins.api import PluginEvent
from src.plugins.validation import InvalidEvent, check_event, validate_event_types

SPECS = validate_event_types("abc", {
    "hit": {"label": "Hit", "default_severity": "medium"},
    "miss": {"label": "Miss", "default_severity": "low"},
})


def test_a_valid_event_passes() -> None:
    checked = check_event(PluginEvent("hit", "192.0.2.1", "seen", "198.51.100.2", 23), SPECS)
    assert checked.spec.event_type == "plugin_abc_hit"
    assert checked.source_ip == "192.0.2.1"
    assert checked.destination_ip == "198.51.100.2"
    assert checked.destination_port == 23
    assert checked.severity == "medium"


def test_addresses_are_canonicalized() -> None:
    checked = check_event(PluginEvent("hit", " 2001:DB8:0:0::1 ", "x", "2001:db8::0002"), SPECS)
    assert checked.source_ip == "2001:db8::1"
    assert checked.destination_ip == "2001:db8::2"


def test_undeclared_types_are_rejected() -> None:
    with pytest.raises(InvalidEvent, match="'other' is not declared"):
        check_event(PluginEvent("other", "192.0.2.1", "x"), SPECS)
    # the stored (namespaced) name is not a declared short name either
    with pytest.raises(InvalidEvent, match="not declared"):
        check_event(PluginEvent("plugin_abc_hit", "192.0.2.1", "x"), SPECS)
    with pytest.raises(InvalidEvent, match="'PORT_SCAN' is not declared"):
        check_event(PluginEvent("PORT_SCAN", "192.0.2.1", "x"), SPECS)
    with pytest.raises(InvalidEvent, match="'int' is not declared"):
        check_event(PluginEvent(5, "192.0.2.1", "x"), SPECS)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "source",
    ["", "not-an-ip", "999.1.1.1", "192.0.2.0/24", "fe80::1%eth0", "[2001:db8::1]", "192.0.2.1:80", "example.com",
     "192.0.2.1\nALERT"],
)
def test_invalid_sources_are_rejected(source: str) -> None:
    with pytest.raises(InvalidEvent, match="source_ip .* is not an IP address"):
        check_event(PluginEvent("hit", source, "x"), SPECS)


@pytest.mark.parametrize("source", [None, 3232235521, b"192.0.2.1", ["192.0.2.1"]])
def test_non_string_sources_are_rejected(source: object) -> None:
    with pytest.raises(InvalidEvent, match="source_ip must be a string"):
        check_event(PluginEvent("hit", source, "x"), SPECS)  # type: ignore[arg-type]


def test_an_invalid_destination_is_rejected() -> None:
    with pytest.raises(InvalidEvent, match="destination_ip"):
        check_event(PluginEvent("hit", "192.0.2.1", "x", destination_ip="nope"), SPECS)


@pytest.mark.parametrize("port", [-1, 65536, "23", 23.0, True])
def test_invalid_ports_are_rejected(port: object) -> None:
    with pytest.raises(InvalidEvent, match="destination_port"):
        check_event(PluginEvent("hit", "192.0.2.1", "x", destination_port=port), SPECS)  # type: ignore[arg-type]


@pytest.mark.parametrize("details", [None, 5, b"bytes", ["a"]])
def test_details_must_be_a_string(details: object) -> None:
    with pytest.raises(InvalidEvent, match="details must be a string"):
        check_event(PluginEvent("hit", "192.0.2.1", details), SPECS)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [None, {"event_type": "hit"}, ("hit", "192.0.2.1", "x"), "hit"])
def test_anything_but_a_plugin_event_is_rejected(value: object) -> None:
    with pytest.raises(InvalidEvent, match="not a PluginEvent"):
        check_event(value, SPECS)
