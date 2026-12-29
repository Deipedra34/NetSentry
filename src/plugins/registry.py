"""The event types loaded plugins declared, for everything that shows or
routes events: the dashboard, live stream, SIEM, notifications, reports,
auto-block.

Built-in types keep their own tables (EVENT_TYPES in src/web.py,
EVENT_SEVERITY in src/notifications.py); this registry only ever holds
plugin types (plugin_<name>_<type>), registered when a plugin loads. A
type a plugin registered can't be registered by another one, so two
plugins never share or shadow a type. Events of plugin types no longer
loaded (still in the database from an earlier run) fall back to a label
made from the type and a default color.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from src.plugins.loader import PluginLoadError
from src.plugins.validation import EVENT_TYPE_PREFIX, EventTypeSpec

# fixed palette for plugin event types, distinct from the built-in types'
# colors on the dashboard; a type's color is picked from it by name
PALETTE = (
    "#8ab4f8", "#f6aea9", "#a8dab5", "#fdd663", "#d7aefb", "#78d9ec",
    "#fcad70", "#c58af9", "#81c995", "#ff8bcb", "#aecbfa", "#e6c9a8",
)


def default_color(event_type: str) -> str:
    """The palette color for event_type: FNV-1a (32-bit) over its
    characters' code points, modulo the palette size. Plugin types are
    ASCII, so this equals the dashboard's JavaScript version over
    charCodeAt() for types it has no color for."""
    value = 0x811C9DC5
    for char in event_type:
        value = ((value ^ ord(char)) * 0x01000193) & 0xFFFFFFFF
    return PALETTE[value % len(PALETTE)]


def fallback_label(event_type: str) -> str:
    """A readable label for a plugin type nothing registered: the part
    after the prefix, underscores as spaces."""
    text = event_type[len(EVENT_TYPE_PREFIX):] if event_type.startswith(EVENT_TYPE_PREFIX) else event_type
    return text.replace("_", " ")


@dataclass(frozen=True)
class PluginEventType:
    """A registered plugin event type and how NetSentry treats it.
    critical and auto_block are the plugin's opt-ins from config.yaml."""

    event_type: str
    plugin: str
    label: str
    default_severity: str
    description: str
    critical: bool
    auto_block: bool
    color: str
    # the incident stage the plugin declared (src/incidents/stages.py)
    stage: str = "other"


_lock = threading.Lock()
_types: Dict[str, PluginEventType] = {}


def is_plugin_type(event_type: object) -> bool:
    """True for a plugin event type name (registered or not)."""
    return isinstance(event_type, str) and event_type.startswith(EVENT_TYPE_PREFIX)


def register(specs: Iterable[EventTypeSpec], critical: bool = False, auto_block: bool = False) -> None:
    """Registers a plugin's event types, all or none. Raises
    PluginLoadError if any of them is already registered by another
    plugin."""
    entries = [
        PluginEventType(
            event_type=spec.event_type,
            plugin=spec.plugin,
            label=spec.label,
            default_severity=spec.default_severity,
            description=spec.description,
            critical=critical,
            auto_block=auto_block,
            color=default_color(spec.event_type),
            stage=spec.stage,
        )
        for spec in specs
    ]
    with _lock:
        for entry in entries:
            existing = _types.get(entry.event_type)
            if existing is not None and existing.plugin != entry.plugin:
                raise PluginLoadError(
                    f"event type {entry.event_type!r} is already registered by plugin {existing.plugin!r}"
                )
        for entry in entries:
            _types[entry.event_type] = entry


def unregister_plugin(plugin: str) -> None:
    """Forgets every type plugin registered (after a failed load)."""
    with _lock:
        for event_type in [t for t, entry in _types.items() if entry.plugin == plugin]:
            del _types[event_type]


def lookup(event_type: object) -> Optional[PluginEventType]:
    """The registered plugin type, or None (built-in or unknown types)."""
    if not isinstance(event_type, str):
        return None
    return _types.get(event_type)


def registered() -> List[PluginEventType]:
    """Every registered plugin type, in registration order."""
    with _lock:
        return list(_types.values())


def clear() -> None:
    """Forgets every registered type (for tests and a fresh host)."""
    with _lock:
        _types.clear()
