"""The NetSentry plugin API: the only module a plugin should import.

    from src.plugins.api import BasePlugin, PluginEvent, PluginInfo

Everything a plugin gets from NetSentry and gives back is defined here, and
this module changes only together with API_VERSION. See docs/plugins.md for
the authoring guide.

A plugin is trusted code running inside NetSentry with its privileges --
this API keeps well-meaning plugins from breaking things by accident, it is
not a sandbox (docs/plugin-design.md).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

__all__ = [
    "API_VERSION",
    "SEVERITIES",
    "PluginEvent",
    "PluginInfo",
]

# The plugin API's major version. A plugin declares the version it was
# written for in PluginInfo.api_version; a plugin for another major version
# is refused at load time. Bumped only for incompatible changes.
API_VERSION = 1

# the severity scale, lowest first -- the same levels as SEVERITY_LEVELS in
# src/notifications.py
SEVERITIES: Tuple[str, ...] = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class PluginInfo:
    """What a plugin is and which events it can raise -- the `info` class
    attribute of every plugin.

    event_types maps each short type name the plugin raises (lower case
    letters, digits and underscores, e.g. "connection_attempt") to a dict
    with "label" (shown on the dashboard), "default_severity" (one of
    SEVERITIES) and "description". NetSentry stores an event of type
    "connection_attempt" from plugin "telnet_watch" as
    "plugin_telnet_watch_connection_attempt"; undeclared types are
    rejected.
    """

    name: str
    version: str
    api_version: int
    description: str = ""
    author: str = ""
    event_types: Dict[str, Dict[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class PluginEvent:
    """One event a plugin reports, returned from process_packet or on_tick.

    event_type is a short name declared in PluginInfo.event_types,
    source_ip the address behind the activity (IPv4 or IPv6 text), details
    plain text (no markup: control characters are removed and it is cut
    to 500 characters). destination_ip and destination_port are optional;
    when given, NetSentry appends them to the details. severity is an
    optional hint from SEVERITIES, used only when the plugin is configured
    as critical; otherwise the event counts as "low".

    Everything else -- id, timestamp, criticality, cooldown, whether it
    may trigger a block -- is decided by NetSentry, never the plugin.
    """

    event_type: str
    source_ip: str
    details: str
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    severity: Optional[str] = None
