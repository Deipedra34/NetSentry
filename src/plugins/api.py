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

import json
import logging
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, fields
from datetime import datetime
from operator import attrgetter
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

__all__ = [
    "API_VERSION",
    "SEVERITIES",
    "AddressHelpers",
    "BasePlugin",
    "PacketView",
    "PluginContext",
    "PluginEvent",
    "PluginInfo",
    "PluginState",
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


@dataclass(frozen=True, slots=True)
class PacketView:
    """A read-only snapshot of one captured packet, as plugins see it.

    The same fields as src/packet_info.py's PacketInfo (see there for what
    each one means and when it is set), copied once per packet and shared
    by every plugin, so it can't be changed: assigning to a field raises
    an error, and the sequence fields are tuples. It holds headers and
    parsed fields only -- never a Scapy object and never payload bytes.
    Every text field comes from the network: treat it as untrusted.
    """

    timestamp: float
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    protocol: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    is_arp: bool = False
    arp_op: Optional[int] = None
    dns_qname: Optional[str] = None
    dns_qtype: Optional[str] = None
    dns_is_response: Optional[bool] = None
    tls_ja3: Optional[str] = None
    tls_cert_subject: Optional[str] = None
    tls_cert_issuer: Optional[str] = None
    tls_cert_not_before: Optional[datetime] = None
    tls_cert_not_after: Optional[datetime] = None
    dhcp_message_type: Optional[str] = None
    dhcp_chaddr: Optional[str] = None
    dhcp_server_id: Optional[str] = None
    dhcp_yiaddr: Optional[str] = None
    dhcp_hostname: Optional[str] = None
    dhcp_vendor_class: Optional[str] = None
    length: int = 0
    ip_length: Optional[int] = None
    ip_version: Optional[int] = None
    hop_limit: Optional[int] = None
    flow_label: Optional[int] = None
    ipv6_extension_headers: Optional[Tuple[str, ...]] = None
    is_fragment: Optional[bool] = None
    ndp_target: Optional[str] = None
    ndp_lladdr: Optional[str] = None
    ndp_source_lladdr: Optional[str] = None
    ndp_override: Optional[bool] = None
    ndp_solicited: Optional[bool] = None
    ra_router_lifetime: Optional[int] = None
    ra_prefixes: Optional[Tuple[str, ...]] = None
    ra_managed: Optional[bool] = None
    ra_other: Optional[bool] = None
    dhcpv6_message_type: Optional[str] = None
    dhcpv6_server_id: Optional[str] = None
    eth_src: Optional[str] = None
    vlan_id: Optional[int] = None
    ttl: Optional[int] = None
    tcp_window: Optional[int] = None
    tcp_options: Optional[Tuple[str, ...]] = None
    interface: Optional[str] = None

    @property
    def is_syn(self) -> bool:
        """True if the SYN flag is set and ACK isn't: a connection attempt."""
        return self.tcp_flags is not None and "S" in self.tcp_flags and "A" not in self.tcp_flags

    @classmethod
    def from_packet(cls, packet: Any) -> PacketView:
        """The view of a PacketInfo (or anything with the same attributes).
        Missing attributes get the defaults; raw_packet is never copied,
        and a list in a sequence field becomes a tuple.

        Built once per packet for every plugin to share, so it skips the
        frozen __init__ (one checked setattr per field) and fills the
        slots directly -- about 2.5x faster, see docs/plugin-design.md."""
        try:
            values = _GET_ALL(packet)
        except AttributeError:
            values = tuple(getattr(packet, name, default) for name, default in _VIEW_DEFAULTS)
        view = object.__new__(cls)
        for set_slot, value in zip(_SLOT_SETTERS, values, strict=True):
            set_slot(view, value)
        for index in _SEQUENCE_INDEXES:
            if isinstance(values[index], list):
                _SLOT_SETTERS[index](view, tuple(values[index]))
        return view


# (field name, default) for every PacketView field, in order
_VIEW_DEFAULTS: Tuple[Tuple[str, Any], ...] = tuple(
    (f.name, None if f.name == "timestamp" else f.default) for f in fields(PacketView)
)
# reads every field off a packet in one call
_GET_ALL = attrgetter(*(name for name, _ in _VIEW_DEFAULTS))
# the slot descriptors' setters, which a frozen dataclass's own __init__
# goes through too (via object.__setattr__)
_SLOT_SETTERS: Tuple[Any, ...] = tuple(getattr(PacketView, name).__set__ for name, _ in _VIEW_DEFAULTS)
_SEQUENCE_INDEXES: Tuple[int, ...] = tuple(
    index for index, (name, _) in enumerate(_VIEW_DEFAULTS) if name in ("ipv6_extension_headers", "ra_prefixes")
)


@dataclass(frozen=True)
class AddressHelpers:
    """NetSentry's address functions (src/addresses.py), for plugins.

    parse(value) -> an ipaddress address, or None if value isn't one
    classify(value) -> "global", "private", "link_local", "unique_local",
        "loopback", "multicast", "unspecified", "documentation",
        "reserved" or "invalid"
    is_private(value) -> True for anything that isn't a public address
        (invalid input counts as private, failing closed)
    aggregate(value, prefix_length=64) -> the IPv6 prefix a public IPv6
        address counts under (an ipaddress network), None otherwise
    """

    parse: Callable[[object], Any]
    classify: Callable[[object], str]
    is_private: Callable[[object], bool]
    aggregate: Callable[..., Any]


class PluginState:
    """A small persistent key-value store, one per plugin, kept in
    data/plugins/<name>/state.json.

    Keys are strings of up to MAX_KEY_LENGTH characters, values anything
    JSON can hold. Values are stored as JSON text, so get() always returns
    a fresh copy. The whole store is capped at max_bytes of JSON: set()
    raises ValueError rather than going over. Nothing is written until
    save() (NetSentry calls it after teardown()); the folder is created
    then, readable only by NetSentry's user.
    """

    MAX_BYTES = 256 * 1024
    MAX_KEY_LENGTH = 128
    FILE_NAME = "state.json"

    def __init__(self, directory: Path, max_bytes: int = MAX_BYTES, logger: Optional[logging.Logger] = None) -> None:
        self._directory = Path(directory)
        self._max_bytes = max_bytes
        self._logger = logger or logging.getLogger("netsentry.plugins")
        self._values: Dict[str, str] = {}
        self._size = 2  # "{}"
        self._dirty = False
        self._load()

    @property
    def size(self) -> int:
        """Roughly how many bytes of JSON the store holds."""
        return self._size

    def _entry_size(self, key: str, text: str) -> int:
        return len(json.dumps(key)) + len(text) + 2  # ": " / ", "

    def _load(self) -> None:
        path = self._directory / self.FILE_NAME
        try:
            if not path.is_file() or path.is_symlink():
                return
            if path.stat().st_size > self._max_bytes:
                self._logger.warning("Plugin state %s is larger than %d bytes; starting empty", path.name,
                                     self._max_bytes)
                return
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._logger.warning("Plugin state could not be read; starting empty", exc_info=True)
            return
        if not isinstance(data, dict):
            self._logger.warning("Plugin state is not a JSON object; starting empty")
            return
        for key, value in data.items():
            if isinstance(key, str) and len(key) <= self.MAX_KEY_LENGTH:
                text = json.dumps(value)
                self._values[key] = text
                self._size += self._entry_size(key, text)

    def get(self, key: str, default: Any = None) -> Any:
        """The value stored under key (a copy), or default."""
        text = self._values.get(key)
        return default if text is None else json.loads(text)

    def set(self, key: str, value: Any) -> None:
        """Stores value under key. Raises ValueError for a bad key, a value
        JSON can't hold, or when the store would grow past its cap."""
        if not isinstance(key, str) or not key or len(key) > self.MAX_KEY_LENGTH:
            raise ValueError(f"state keys must be strings of 1 to {self.MAX_KEY_LENGTH} characters")
        try:
            text = json.dumps(value, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"state values must be plain JSON data: {exc}") from None
        old = self._values.get(key)
        size = self._size + self._entry_size(key, text) - (self._entry_size(key, old) if old is not None else 0)
        if size > self._max_bytes:
            raise ValueError(f"plugin state is capped at {self._max_bytes} bytes")
        self._values[key] = text
        self._size = size
        self._dirty = True

    def delete(self, key: str) -> None:
        """Removes key, if it's there."""
        old = self._values.pop(key, None)
        if old is not None:
            self._size -= self._entry_size(key, old)
            self._dirty = True

    def keys(self) -> List[str]:
        """Every key in the store."""
        return list(self._values)

    def save(self) -> None:
        """Writes the store to disk if it changed, atomically (a temporary
        file renamed over the old one)."""
        if not self._dirty:
            return
        self._directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self._directory / self.FILE_NAME
        temporary = self._directory / (self.FILE_NAME + ".tmp")
        body = "{" + ", ".join(f"{json.dumps(k)}: {v}" for k, v in self._values.items()) + "}"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.replace(temporary, path)
        self._dirty = False


@dataclass(frozen=True)
class PluginContext:
    """Everything NetSentry gives a plugin, passed once to setup().

    name: the plugin's name
    settings: a private deep copy of the plugin's own `config` mapping from
        config.yaml -- never the rest of the configuration
    logger: a logger named netsentry.plugin.<name>
    monotonic: a monotonic clock in seconds, for measuring intervals
    addresses: the address helper functions (AddressHelpers)
    state: the plugin's own small persistent store (PluginState), or None
        when NetSentry runs without one (e.g. --check-plugins)

    Nothing else is reachable from here on purpose: no configuration, no
    database, no credentials, no engine. (Python can't stop a plugin from
    importing things itself -- docs/plugin-design.md.)
    """

    name: str
    settings: Dict[str, Any]
    logger: logging.Logger
    monotonic: Callable[[], float]
    addresses: AddressHelpers
    state: Optional[PluginState] = None


class BasePlugin(ABC):
    """The base class of every plugin. A plugin module defines exactly one
    subclass, with an `info` class attribute and process_packet().

    Lifecycle, all calls on NetSentry's packet processing thread:
    setup(ctx) once, then process_packet(packet) for every packet and
    on_tick(now) about once a second while packets arrive, and teardown()
    at shutdown. selftest() is only run by --check-plugins.

    Keep every call fast and non-blocking: no network access, no threads,
    no sleeping, no unbounded memory (docs/plugins.md). An exception is
    caught and counted; too many disable the plugin for the run.
    """

    info: PluginInfo

    def setup(self, ctx: PluginContext) -> None:
        """Called once before the first packet. The default keeps ctx as
        self.ctx; call super().setup(ctx) when overriding."""
        self.ctx = ctx

    @abstractmethod
    def process_packet(self, packet: PacketView) -> Optional[Iterable[PluginEvent]]:
        """Look at one packet; return the events it causes (an iterable of
        PluginEvent, usually empty) or None."""
        raise NotImplementedError

    def on_tick(self, now: float) -> Optional[Iterable[PluginEvent]]:
        """Called about once a second while packets arrive; now is the
        latest packet's timestamp (Unix epoch seconds). For time-based
        checks, e.g. expiring state. Return events or None."""
        return None

    def teardown(self) -> None:
        """Called once at shutdown, e.g. to save state."""
        return None

    def selftest(self) -> None:
        """Run by --check-plugins after setup(): raise (e.g. AssertionError)
        if the plugin isn't working. The default does nothing."""
        return None
