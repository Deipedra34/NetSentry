"""Tests for plugin name validation (src/plugins/naming.py)."""

from __future__ import annotations

import pytest

from src.plugins.naming import RESERVED_NAMES, PluginRefused, module_name, validate_name


@pytest.mark.parametrize("name", ["abc", "telnet_watch", "rare_port_watch", "a1_", "x" * 32, "p2p_watch"])
def test_valid_names(name: str) -> None:
    assert validate_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "", "ab", "x" * 33, "Telnet", "TELNET", "1abc", "_abc", "abc-def", "abc def",
        "abc.py", "a.b", ".hidden", "..", "../abc", "abc/../x", "abc/def", "abc\\def",
        "/etc/passwd", "C:abc", "abc\n", "abc\x00", "ab\u00e7d", "abc ", " abc",
    ],
)
def test_invalid_names_are_refused(name: str) -> None:
    with pytest.raises(PluginRefused, match="invalid plugin name"):
        validate_name(name)


@pytest.mark.parametrize("name", [None, 5, ["abc"], b"abc"])
def test_non_strings_are_refused(name: object) -> None:
    with pytest.raises(PluginRefused, match="invalid plugin name"):
        validate_name(name)


@pytest.mark.parametrize("name", ["con", "nul", "aux", "prn", "com1", "lpt9"])
def test_reserved_device_names_are_refused(name: str) -> None:
    assert name in RESERVED_NAMES
    with pytest.raises(PluginRefused, match="reserved device name"):
        validate_name(name)


def test_the_message_never_echoes_a_long_name() -> None:
    with pytest.raises(PluginRefused) as caught:
        validate_name("../" * 100)
    assert len(str(caught.value)) < 200


def test_module_names_are_namespaced() -> None:
    assert module_name("telnet_watch") == "netsentry_plugin_telnet_watch"
    with pytest.raises(PluginRefused):
        module_name("../x")
