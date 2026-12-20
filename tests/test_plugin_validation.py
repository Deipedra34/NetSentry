"""Tests for plugin declaration checks (src/plugins/validation.py)."""

from __future__ import annotations

import pytest

from src.plugins.api import API_VERSION, PluginInfo
from src.plugins.loader import PluginLoadError
from src.plugins.validation import (
    EventTypeSpec,
    check_api_version,
    clean_text,
    namespaced_type,
    validate_event_types,
    validate_info,
)


def test_the_current_api_version_is_accepted() -> None:
    assert check_api_version(API_VERSION) == API_VERSION


def test_a_newer_major_version_is_refused() -> None:
    expected = f"targets plugin API {API_VERSION + 1}.*provides plugin API {API_VERSION}.*a newer NetSentry"
    with pytest.raises(PluginLoadError, match=expected):
        check_api_version(API_VERSION + 1)


def test_an_older_major_version_is_refused() -> None:
    with pytest.raises(PluginLoadError, match="older NetSentry"):
        check_api_version(API_VERSION - 1)


@pytest.mark.parametrize("declared", [None, "1", 1.0, True, [1]])
def test_a_non_integer_version_is_refused(declared: object) -> None:
    with pytest.raises(PluginLoadError, match="must be a whole number"):
        check_api_version(declared)


TYPES = {"hit": {"label": "Hit", "default_severity": "medium", "description": "Something hit."}}


def _info(**overrides: object) -> PluginInfo:
    values: dict = {"name": "abc", "version": "1.0", "api_version": API_VERSION, "event_types": TYPES}
    values.update(overrides)
    return PluginInfo(**values)


def test_valid_info_is_returned_cleaned() -> None:
    info = validate_info(_info(description="Watches\ntelnet\x1b[0m", author="  Admin  Team "), "abc")
    assert info.description == "Watches telnet [0m"
    assert info.author == "Admin Team"
    assert info.version == "1.0"


def test_info_must_be_a_plugin_info() -> None:
    with pytest.raises(PluginLoadError, match="has no `info`"):
        validate_info({"name": "abc"}, "abc")
    with pytest.raises(PluginLoadError, match="has no `info`"):
        validate_info(None, "abc")


def test_info_name_must_match_the_configured_name() -> None:
    with pytest.raises(PluginLoadError, match="info.name is 'other', but the plugin is loaded as 'abc'"):
        validate_info(_info(name="other"), "abc")
    with pytest.raises(PluginLoadError, match="info.name is 'int'"):
        validate_info(_info(name=5), "abc")


def test_info_api_version_is_checked() -> None:
    with pytest.raises(PluginLoadError, match="targets plugin API"):
        validate_info(_info(api_version=API_VERSION + 1), "abc")


@pytest.mark.parametrize(
    "overrides, reason",
    [
        ({"version": 1}, "info.version must be a string"),
        ({"version": "  \n"}, "info.version must not be empty"),
        ({"description": None}, "info.description must be a string"),
        ({"author": 3}, "info.author must be a string"),
        ({"event_types": ["a"]}, "info.event_types must be a mapping"),
    ],
)
def test_bad_info_fields_are_refused(overrides: dict, reason: str) -> None:
    with pytest.raises(PluginLoadError, match=reason):
        validate_info(_info(**overrides), "abc")


def test_long_info_texts_are_cut() -> None:
    info = validate_info(_info(version="v" * 100, description="d" * 1000, author="a" * 1000), "abc")
    assert len(info.version) == 32 and len(info.description) == 300 and len(info.author) == 100


def test_clean_text_removes_control_and_format_characters() -> None:
    assert clean_text("a\r\nb\tc\u2028d\u202ee\x00f", 100) == "a b c d e f"
    assert clean_text("x" * 10, 4) == "xxxx"


def test_event_types_are_namespaced_and_cleaned() -> None:
    specs = validate_event_types("telnet_watch", {
        "connection_attempt": {"label": "Telnet\nattempt", "default_severity": "HIGH", "description": "<b>x</b>"},
        "banner": {"label": "Banner", "default_severity": "low"},
    })
    attempt = specs["connection_attempt"]
    assert attempt == EventTypeSpec(
        plugin="telnet_watch",
        short="connection_attempt",
        event_type="plugin_telnet_watch_connection_attempt",
        label="Telnet attempt",
        default_severity="high",
        description="<b>x</b>",  # escaped wherever it is shown, never interpreted
    )
    assert specs["banner"].description == ""
    assert namespaced_type("abc", "hit") == "plugin_abc_hit"


def test_namespaced_types_cannot_look_like_built_in_types() -> None:
    from src.web import EVENT_TYPES

    for built_in in EVENT_TYPES:
        with pytest.raises(PluginLoadError):
            validate_event_types("abc", {built_in: {"label": "x", "default_severity": "low"}})


@pytest.mark.parametrize(
    "event_types, reason",
    [
        ({}, "declares no event types"),
        ("hit", "must be a mapping"),
        ({f"t{i}": {"label": "x", "default_severity": "low"} for i in range(33)}, "more than 32"),
        ({"Hit": {"label": "x", "default_severity": "low"}}, "lower-case"),
        ({"hit.x": {"label": "x", "default_severity": "low"}}, "lower-case"),
        ({"PORT_SCAN": {"label": "x", "default_severity": "low"}}, "lower-case"),
        ({"": {"label": "x", "default_severity": "low"}}, "lower-case"),
        ({1: {"label": "x", "default_severity": "low"}}, "'int'"),
        ({"hit": "label"}, "declaration must be a mapping"),
        ({"hit": {"label": "x", "default_severity": "low", "critical": True}}, "unknown setting"),
        ({"hit": {"default_severity": "low"}}, "label must be a non-empty string"),
        ({"hit": {"label": " \n ", "default_severity": "low"}}, "label must be a non-empty string"),
        ({"hit": {"label": "x"}}, "default_severity must be one of"),
        ({"hit": {"label": "x", "default_severity": "urgent"}}, "default_severity must be one of"),
        ({"hit": {"label": "x", "default_severity": "low", "description": 5}}, "description must be a string"),
    ],
)
def test_bad_event_type_declarations_are_refused(event_types: object, reason: str) -> None:
    with pytest.raises(PluginLoadError, match=reason):
        validate_event_types("abc", event_types)


def test_a_namespaced_type_longer_than_64_characters_is_refused() -> None:
    name, short = "p" * 32, "t" * 30
    with pytest.raises(PluginLoadError, match="longer than 64"):
        validate_event_types(name, {short: {"label": "x", "default_severity": "low"}})


def test_validate_info_checks_the_event_types() -> None:
    with pytest.raises(PluginLoadError, match="declares no event types"):
        validate_info(_info(event_types={}), "abc")
