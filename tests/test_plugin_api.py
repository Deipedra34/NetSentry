"""Tests for the public plugin API module (src/plugins/api.py)."""

from __future__ import annotations

import dataclasses

import pytest

from src.notifications import SEVERITY_LEVELS
from src.plugins import api
from src.plugins.api import API_VERSION, SEVERITIES, PluginEvent, PluginInfo


def test_api_version_is_a_positive_integer() -> None:
    assert isinstance(API_VERSION, int) and not isinstance(API_VERSION, bool)
    assert API_VERSION >= 1


def test_the_severity_scale_matches_the_rest_of_netsentry() -> None:
    assert list(SEVERITIES) == SEVERITY_LEVELS


def test_plugin_info_defaults() -> None:
    info = PluginInfo(name="abc", version="1.0", api_version=1)
    assert info.description == ""
    assert info.author == ""
    assert info.event_types == {}


def test_plugin_info_is_frozen() -> None:
    info = PluginInfo(name="abc", version="1.0", api_version=1)
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.name = "other"  # type: ignore[misc]


def test_plugin_event_defaults_and_immutability() -> None:
    event = PluginEvent("hit", "192.0.2.1", "something happened")
    assert event.destination_ip is None
    assert event.destination_port is None
    assert event.severity is None
    with pytest.raises(dataclasses.FrozenInstanceError):
        event.source_ip = "198.51.100.1"  # type: ignore[misc]


def test_plugin_event_has_no_engine_owned_fields() -> None:
    names = {f.name for f in dataclasses.fields(PluginEvent)}
    assert names == {"event_type", "source_ip", "details", "destination_ip", "destination_port", "severity"}
    for engine_owned in ("id", "timestamp", "critical", "cooldown", "auto_block"):
        assert engine_owned not in names


def test_the_api_module_imports_nothing_from_netsentry() -> None:
    source = open(api.__file__, encoding="utf-8").read()
    assert "from src" not in source.replace("from src.plugins.api import", "")
    assert "import scapy" not in source
