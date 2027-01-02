"""Actor keys and destinations of events (docs/incidents-design.md
"Actor keys").

Everything here reads only what the events table stores -- event type,
source IP and details -- so a rebuild from the database finds the same
keys as the live correlator. Addresses are taken from details only for
built-in event types, whose text NetSentry writes itself, and only when
they parse as addresses; the only other text from details in a key is the
name of a flooded segment.
"""

from __future__ import annotations

import re
from typing import Dict, Optional, Pattern, Tuple

from src.addresses import DEFAULT_AGGREGATE_PREFIX_LENGTH, aggregation_key, canonical, parse_network

UNKNOWN_ACTOR = "unknown"
OVERFLOW_PREFIX = "overflow:"
_MAC = r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"
_ADDRESS = r"(\[[0-9A-Fa-f:.]+\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+)"

# link-layer event types: the attacker's MAC, where the details name it
LINK_LAYER_MACS: Dict[str, Tuple[Pattern[str], ...]] = {
    "DHCP_STARVATION": (re.compile(rf"client MACs from {_MAC}\b"),),
    "ROGUE_DHCP_SERVER": (re.compile(rf"server MAC {_MAC}\b"),),
    "NDP_SPOOF": (
        re.compile(rf"\bMAC {_MAC} claimed\b"),
        re.compile(rf"from MAC {_MAC[:-1]}) to {_MAC}\b"),
        re.compile(rf"; now {_MAC}\b"),
    ),
    "ROGUE_RA": (re.compile(rf"\(MAC {_MAC}\)"),),
    "RA_FLOOD": (),
    "ROGUE_DHCPV6_SERVER": (re.compile(rf"MAC {_MAC}\)"),),
    # anchored: what follows may hold a name the device chose
    "NEW_DEVICE": (re.compile(rf"^New device: MAC {_MAC} on "),),
}
# a flood of made-up MACs has no MAC worth a key: the segment it happens on,
# which is an interface name from this machine, not from a packet
_FLOODED_SEGMENT = re.compile(r"^MAC flooding on (.{1,64}): \d+ new MAC addresses within ")
# floods are keyed by their target: their sources are commonly spoofed
FLOOD_TYPES = frozenset({"SYN_FLOOD", "ICMP_FLOOD"})
# event types whose destination is a victim, which may be taken over and
# act for the attacker next; a beacon's destination is the attacker's own
VICTIM_TYPES = FLOOD_TYPES | {"BRUTE_FORCE"}
_TARGET = re.compile(rf"\(target {_ADDRESS}\)")
# where a built-in event names the host it was aimed at
DESTINATIONS: Dict[str, Pattern[str]] = {
    "SYN_FLOOD": _TARGET,
    "ICMP_FLOOD": _TARGET,
    "BRUTE_FORCE": re.compile(rf"attempts to {_ADDRESS}"),
    "BEACONING": re.compile(rf" -> {_ADDRESS}"),
}


def _address(text: str) -> Optional[str]:
    """text as a canonical address: brackets of "[v6]" removed, and an
    IPv4 "a.b.c.d" is never mistaken for anything else."""
    return canonical(text[1:-1] if text.startswith("[") and text.endswith("]") else text)


def _mac(event_type: str, details: str) -> Optional[str]:
    for pattern in LINK_LAYER_MACS.get(event_type, ()):
        match = pattern.search(details)
        if match:
            return match.groups()[-1].lower()
    return None


def destination(event_type: str, details: str) -> Optional[str]:
    """The address a built-in event was aimed at, when its details name
    one; None when unknown."""
    pattern = DESTINATIONS.get(event_type)
    if pattern is None:
        return None
    for match in pattern.finditer(details):
        found = _address(match.group(1))
        if found is not None:
            return found
    return None


def source_key(source_ip: str, prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH) -> str:
    """"ip:<address>" or, for a public IPv6 source, "net:<prefix>" (the
    aggregation prefix the detectors use); "unknown" for anything that
    isn't an address."""
    text = str(source_ip).strip()
    if "/" in text:
        network = parse_network(text)
        return f"net:{network}" if network is not None else UNKNOWN_ACTOR
    address = canonical(text)
    if address is None:
        return UNKNOWN_ACTOR
    key = aggregation_key(address, prefix_length)
    return f"net:{key}" if "/" in key else f"ip:{key}"


def actor_key(
    event_type: str, source_ip: str, details: str, prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH
) -> str:
    """The key of the actor an event belongs to."""
    if event_type in LINK_LAYER_MACS:
        mac = _mac(event_type, details)
        if mac is not None:
            return f"mac:{mac}"
    if event_type == "MAC_FLOODING":
        match = _FLOODED_SEGMENT.match(details)
        return f"segment:{match.group(1)}" if match else UNKNOWN_ACTOR
    if event_type in FLOOD_TYPES:
        victim = destination(event_type, details)
        if victim is not None:
            return f"victim:{victim}"
    return source_key(source_ip, prefix_length)


def host_of(key: str) -> Optional[str]:
    """The single address an "ip:" key stands for, else None."""
    return key[3:] if key.startswith("ip:") else None


def describe(key: str) -> str:
    """A readable name for a key, for templates (escaped where shown)."""
    kind, _, value = key.partition(":")
    names = {
        "ip": "host", "net": "network", "mac": "MAC", "victim": "flood target", "segment": "segment",
        "overflow": "overflow",
    }
    if kind in names and value:
        return f"{names[kind]} {value}"
    return "unknown actor"
