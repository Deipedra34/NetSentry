"""Checks on what a plugin declares and returns, before NetSentry uses it.

Everything a plugin hands over -- its PluginInfo, its event type
declarations and every event -- is validated as if it were hostile: the
plugin itself is trusted code, but its text often comes straight from
packets, which attackers control.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, replace
from typing import Any, Dict, Optional

from src.incidents.stages import DEFAULT_STAGE, STAGES
from src.plugins.api import API_VERSION, SEVERITIES, PluginEvent, PluginInfo
from src.plugins.loader import PluginLoadError

# longest PluginInfo texts, after cleaning
MAX_VERSION_LENGTH = 32
MAX_DESCRIPTION_LENGTH = 300
MAX_AUTHOR_LENGTH = 100
# event type declarations
MAX_EVENT_TYPES = 32
MAX_LABEL_LENGTH = 64
MAX_TYPE_LENGTH = 64
# longest event details, after cleaning
MAX_DETAILS_LENGTH = 500
EVENT_TYPE_PREFIX = "plugin_"
_SHORT_TYPE_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,31}")
_EVENT_TYPE_KEYS = {"label", "default_severity", "description", "stage"}


@dataclass(frozen=True)
class EventTypeSpec:
    """One declared event type, checked: short is the plugin's own name for
    it, event_type what NetSentry stores (plugin_<plugin>_<short>)."""

    plugin: str
    short: str
    event_type: str
    label: str
    default_severity: str
    description: str
    # the incident stage (src/incidents/stages.py); "other" when not declared
    stage: str = DEFAULT_STAGE


def namespaced_type(plugin: str, short: str) -> str:
    """The stored event type for a plugin's short type name."""
    return f"{EVENT_TYPE_PREFIX}{plugin}_{short}"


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
    validate_event_types(expected_name, info.event_types)
    return replace(
        info,
        version=_info_text(info, "version", MAX_VERSION_LENGTH, required=True),
        description=_info_text(info, "description", MAX_DESCRIPTION_LENGTH, required=False),
        author=_info_text(info, "author", MAX_AUTHOR_LENGTH, required=False),
    )


def _declaration(plugin: str, short: Any, declaration: Any) -> EventTypeSpec:
    if not isinstance(short, str) or not _SHORT_TYPE_PATTERN.fullmatch(short):
        shown = clean_text(short, 40) if isinstance(short, str) else type(short).__name__
        raise PluginLoadError(
            f"event type {shown!r}: use 1 to 32 lower-case letters, digits or underscores, starting with a letter"
        )
    event_type = namespaced_type(plugin, short)
    if len(event_type) > MAX_TYPE_LENGTH:
        raise PluginLoadError(f"event type {short!r}: {event_type!r} is longer than {MAX_TYPE_LENGTH} characters")
    if not isinstance(declaration, dict):
        raise PluginLoadError(f"event type {short!r}: the declaration must be a mapping")
    unknown = sorted(clean_text(str(key), 40) for key in declaration if key not in _EVENT_TYPE_KEYS)
    if unknown:
        raise PluginLoadError(f"event type {short!r}: unknown setting(s) {unknown}")
    label, severity = declaration.get("label"), declaration.get("default_severity")
    description = declaration.get("description", "")
    if not isinstance(label, str) or not clean_text(label, MAX_LABEL_LENGTH):
        raise PluginLoadError(f"event type {short!r}: label must be a non-empty string")
    if not isinstance(severity, str) or severity.lower() not in SEVERITIES:
        raise PluginLoadError(f"event type {short!r}: default_severity must be one of {list(SEVERITIES)}")
    if not isinstance(description, str):
        raise PluginLoadError(f"event type {short!r}: description must be a string")
    stage = declaration.get("stage", DEFAULT_STAGE)
    if not isinstance(stage, str) or stage not in STAGES:
        raise PluginLoadError(f"event type {short!r}: stage must be one of {list(STAGES)}")
    return EventTypeSpec(
        plugin=plugin,
        short=short,
        event_type=event_type,
        label=clean_text(label, MAX_LABEL_LENGTH),
        default_severity=severity.lower(),
        description=clean_text(description, MAX_DESCRIPTION_LENGTH),
        stage=stage,
    )


def validate_event_types(plugin: str, event_types: Any) -> Dict[str, EventTypeSpec]:
    """info.event_types, checked: {short name: EventTypeSpec}. At least
    one and at most MAX_EVENT_TYPES types; each with a label, a
    default_severity from the severity scale and an optional
    description."""
    if not isinstance(event_types, dict):
        raise PluginLoadError("info.event_types must be a mapping of event type declarations")
    if not event_types:
        raise PluginLoadError("info.event_types declares no event types")
    if len(event_types) > MAX_EVENT_TYPES:
        raise PluginLoadError(f"info.event_types declares more than {MAX_EVENT_TYPES} event types")
    return {short: _declaration(plugin, short, declaration) for short, declaration in event_types.items()}


class InvalidEvent(ValueError):
    """A plugin returned an event NetSentry can't accept; it is dropped
    and counted as a plugin error."""


@dataclass(frozen=True)
class CheckedEvent:
    """A plugin event that passed validation, ready to become an Event."""

    spec: EventTypeSpec
    source_ip: str
    details: str
    destination_ip: Optional[str]
    destination_port: Optional[int]
    severity: str


def _address(value: Any, field: str) -> str:
    """value as a canonical IP address string. Only plain address text is
    accepted -- no ranges, zone ids, brackets or ports."""
    if not isinstance(value, str):
        raise InvalidEvent(f"{field} must be a string, not {type(value).__name__}")
    try:
        if "%" in value:  # an IPv6 zone id names a local interface, not a source
            raise ValueError(value)
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise InvalidEvent(f"{field} {clean_text(value, 60)!r} is not an IP address") from None


def check_event(event: Any, specs: Dict[str, EventTypeSpec]) -> CheckedEvent:
    """Validates one returned event against the plugin's declared types.
    Raises InvalidEvent with a short reason for anything unacceptable."""
    if not isinstance(event, PluginEvent):
        raise InvalidEvent(f"process_packet returned a {type(event).__name__}, not a PluginEvent")
    event_type = event.event_type
    spec = specs.get(event_type) if isinstance(event_type, str) else None
    if spec is None:
        shown = clean_text(event_type, 40) if isinstance(event_type, str) else type(event_type).__name__
        raise InvalidEvent(f"event type {shown!r} is not declared in info.event_types")
    source = _address(event.source_ip, "source_ip")
    destination = None if event.destination_ip is None else _address(event.destination_ip, "destination_ip")
    port = event.destination_port
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535):
        raise InvalidEvent("destination_port must be a whole number from 0 to 65535")
    if not isinstance(event.details, str):
        raise InvalidEvent(f"details must be a string, not {type(event.details).__name__}")
    severity = event.severity.lower() if isinstance(event.severity, str) else None
    return CheckedEvent(
        spec=spec,
        source_ip=source,
        # one plain line: no control characters, line breaks or bidi tricks
        details=clean_text(event.details, MAX_DETAILS_LENGTH),
        destination_ip=destination,
        destination_port=port,
        # a hint off the scale falls back to the declared default
        severity=severity if severity in SEVERITIES else spec.default_severity,
    )
