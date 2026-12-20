"""Checks on what a plugin declares and returns, before NetSentry uses it.

Everything a plugin hands over -- its PluginInfo, its event type
declarations and every event -- is validated as if it were hostile: the
plugin itself is trusted code, but its text often comes straight from
packets, which attackers control.
"""

from __future__ import annotations

import unicodedata
from dataclasses import replace
from typing import Any

from src.plugins.api import API_VERSION, PluginInfo
from src.plugins.loader import PluginLoadError

# longest PluginInfo texts, after cleaning
MAX_VERSION_LENGTH = 32
MAX_DESCRIPTION_LENGTH = 300
MAX_AUTHOR_LENGTH = 100


def clean_text(value: str, limit: int) -> str:
    """value with control and format characters and line breaks turned
    into spaces, runs of whitespace collapsed, cut to limit characters --
    one plain line, safe for any log, message or table."""
    text = "".join(" " if unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp") else char for char in value)
    return " ".join(text.split())[:limit]


def check_api_version(declared: Any) -> int:
    """declared (PluginInfo.api_version), if this NetSentry provides that
    plugin API. The version is the API's major version: a plugin written
    for another one is refused, with a message saying which to use."""
    if isinstance(declared, bool) or not isinstance(declared, int):
        raise PluginLoadError(
            f"info.api_version must be a whole number (this NetSentry provides plugin API {API_VERSION})"
        )
    if declared != API_VERSION:
        which = "a newer" if declared > API_VERSION else "an older"
        raise PluginLoadError(
            f"the plugin targets plugin API {declared}, this NetSentry provides plugin API {API_VERSION} "
            f"(the plugin was written for {which} NetSentry; update it or NetSentry)"
        )
    return declared


def _info_text(info: PluginInfo, field: str, limit: int, required: bool) -> str:
    value = getattr(info, field)
    if not isinstance(value, str):
        raise PluginLoadError(f"info.{field} must be a string")
    text = clean_text(value, limit)
    if required and not text:
        raise PluginLoadError(f"info.{field} must not be empty")
    return text


def validate_info(info: Any, expected_name: str) -> PluginInfo:
    """The plugin class's info, checked and with its texts cleaned. Its
    name must be the name the plugin was loaded under (its config entry
    and file name), so a plugin can't present itself as another."""
    if not isinstance(info, PluginInfo):
        raise PluginLoadError("the plugin class has no `info` (a PluginInfo)")
    if info.name != expected_name:
        shown = clean_text(info.name, 40) if isinstance(info.name, str) else type(info.name).__name__
        raise PluginLoadError(f"info.name is {shown!r}, but the plugin is loaded as {expected_name!r}")
    check_api_version(info.api_version)
    if not isinstance(info.event_types, dict):
        raise PluginLoadError("info.event_types must be a mapping of event type declarations")
    return replace(
        info,
        version=_info_text(info, "version", MAX_VERSION_LENGTH, required=True),
        description=_info_text(info, "description", MAX_DESCRIPTION_LENGTH, required=False),
        author=_info_text(info, "author", MAX_AUTHOR_LENGTH, required=False),
    )
