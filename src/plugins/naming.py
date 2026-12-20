"""Plugin names: the one check every other plugin step relies on.

A name becomes a file name (<name>.py), a module name
(netsentry_plugin_<name>), a state folder (data/plugins/<name>/) and the
middle of every event type the plugin raises, so it is held to
^[a-z][a-z0-9_]{2,31}$ -- no dots, slashes, upper case or anything else
that could change what a path or name means. Names Windows reserves for
devices are refused too.
"""

from __future__ import annotations

from typing import Any

from src.config import PLUGIN_NAME_PATTERN

# the module name a plugin is imported under, followed by its name
MODULE_PREFIX = "netsentry_plugin_"

# device names Windows reserves in every folder, whatever the extension
RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"} | {f"com{n}" for n in range(1, 10)} | {f"lpt{n}" for n in range(1, 10)}
)


class PluginRefused(Exception):
    """A plugin was refused by a policy check before any of its code ran
    (name, path, permissions or hash). The message is a plain-text reason
    that never contains a path outside the plugin directory."""


def validate_name(name: Any) -> str:
    """name, if it's a valid plugin name. Raises PluginRefused otherwise."""
    if not isinstance(name, str) or not PLUGIN_NAME_PATTERN.fullmatch(name):
        shown = repr(name)[:40] if isinstance(name, str) else type(name).__name__
        raise PluginRefused(
            f"invalid plugin name {shown}: use 3 to 32 lower-case letters, digits or "
            "underscores, starting with a letter"
        )
    if name in RESERVED_NAMES:
        raise PluginRefused(f"invalid plugin name {name!r}: it is a reserved device name on Windows")
    return name


def module_name(name: str) -> str:
    """The unique module name a plugin is imported under."""
    return MODULE_PREFIX + validate_name(name)
