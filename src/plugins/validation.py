"""Checks on what a plugin declares and returns, before NetSentry uses it.

Everything a plugin hands over -- its PluginInfo, its event type
declarations and every event -- is validated as if it were hostile: the
plugin itself is trusted code, but its text often comes straight from
packets, which attackers control.
"""

from __future__ import annotations

from typing import Any

from src.plugins.api import API_VERSION
from src.plugins.loader import PluginLoadError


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
