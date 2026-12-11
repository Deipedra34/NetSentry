"""Detectors for attacks on IPv6's link-local control plane: Neighbor
Discovery spoofing, rogue Router Advertisements and rogue DHCPv6 servers.

All three only ever see traffic on the local segment -- NDP, RA and
DHCPv6 messages are link-local and never cross a router -- so they need a
sensor on the same link as the hosts they protect. Every table is capped
(least recently active entry dropped first) and every alert has a cooldown
per (source, event type)."""

from __future__ import annotations

import logging
from collections import deque
from typing import Any, Deque, Dict, FrozenSet, List, Optional, Tuple

from src.addresses import canonical, in_networks, parse_networks
from src.database import Event
from src.detectors import Detector
from src.packet_info import PacketInfo
from src.utils import to_datetime

logger = logging.getLogger("netsentry.detectors")

ICMPV6_ROUTER_ADVERTISEMENT = 134
ICMPV6_NEIGHBOR_SOLICITATION = 135
ICMPV6_NEIGHBOR_ADVERTISEMENT = 136

MAX_TRACKED = 10_000


def _touch(store: Dict[Any, Any], key: Any, default: Any) -> Any:
    """store[key] (set to default if missing), moved to the most recently
    used end; the least recently used entry goes past MAX_TRACKED."""
    value = store.pop(key, default)
    store[key] = value
    if len(store) > MAX_TRACKED:
        del store[next(iter(store))]
    return value


def _expire(store: Dict[Any, float], cutoff: float) -> None:
    """Drops entries last seen before cutoff from a {key: timestamp} dict."""
    for key in [key for key, seen in store.items() if seen < cutoff]:
        del store[key]


def _normalize_mac(value: Optional[str]) -> str:
    return (value or "").strip().lower().replace("-", ":")


class _Cooldown:
    """Per (source, event type) alert cooldown with a capped table."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._last: Dict[Tuple[str, str], float] = {}

    def ready(self, source: str, event_type: str, now: float) -> bool:
        key = (source, event_type)
        last = self._last.get(key)
        if last is not None and now - last < self.seconds:
            return False
        _touch(self._last, key, now)
        self._last[key] = now
        return True


def _event(event_type: str, source_ip: str, details: str, now: float) -> Event:
    return Event(event_type=event_type, source_ip=source_ip, details=details, timestamp=to_datetime(now))


class NDPSpoofingDetector(Detector):
    """Flags Neighbor Discovery spoofing, the IPv6 counterpart of ARP
    spoofing (parasite6, the THC-IPv6 toolkit, Scapy scripts).

    Every Neighbor Advertisement (target address -> link-layer address) and
    every Neighbor Solicitation with a source link-layer option (source
    address -> MAC) is a binding. Three patterns raise NDP_SPOOF:

      1. an unsolicited advertisement with the Override flag that rebinds an
         address already bound to another MAC -- what a spoofing tool sends;
      2. more than `max_mac_changes` MAC changes for one address within
         `window_seconds` (a host that replaces its NIC changes once);
      3. one MAC claiming more than `max_addresses_per_mac` addresses
         within the window (claiming the whole neighborhood).

    Duplicate Address Detection probes come from the unspecified address
    (::) and are ignored, like ARP probes from 0.0.0.0."""

    name = "NDP_SPOOF"

    def __init__(
        self,
        max_mac_changes: int = 1,
        window_seconds: float = 300.0,
        max_addresses_per_mac: int = 20,
        cooldown: float = 60.0,
        whitelist: Optional[List[str]] = None,
    ) -> None:
        self.max_mac_changes = max_mac_changes
        self.window_seconds = window_seconds
        self.max_addresses_per_mac = max_addresses_per_mac
        self._whitelist_networks = parse_networks(whitelist or [], "whitelist")
        self._cooldown = _Cooldown(cooldown)
        # address -> (current MAC, timestamps of MAC changes in the window)
        self._bindings: Dict[str, Tuple[str, Deque[float]]] = {}
        # MAC -> {address: last seen}
        self._addresses_by_mac: Dict[str, Dict[str, float]] = {}

    def _binding(self, packet: PacketInfo) -> Optional[Tuple[str, str]]:
        """(address, MAC) claimed by packet, or None."""
        if packet.protocol != "ICMPv6":
            return None
        if packet.icmp_type == ICMPV6_NEIGHBOR_ADVERTISEMENT:
            address, mac = packet.ndp_target, packet.ndp_lladdr or packet.src_mac
        elif packet.icmp_type == ICMPV6_NEIGHBOR_SOLICITATION and packet.ndp_lladdr:
            address, mac = packet.src_ip, packet.ndp_lladdr
        else:
            return None
        address = canonical(address) if address else None
        mac = _normalize_mac(mac)
        if not address or not mac or address == "::":
            return None
        return address, mac

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Updates the address/MAC bindings and flags the three patterns."""
        claimed = self._binding(packet)
        if claimed is None:
            return []
        address, mac = claimed
        if in_networks(address, self._whitelist_networks):
            return []
        now = packet.timestamp
        events: List[Event] = []

        previous_mac, changes = _touch(self._bindings, address, ("", deque()))
        while changes and changes[0] < now - self.window_seconds:
            changes.popleft()
        if previous_mac and previous_mac != mac:
            changes.append(now)
            while len(changes) > self.max_mac_changes + 1:
                changes.popleft()
            overriding = (
                packet.icmp_type == ICMPV6_NEIGHBOR_ADVERTISEMENT
                and bool(packet.ndp_override)
                and not packet.ndp_solicited
            )
            if overriding:
                details = (
                    f"Unsolicited override Neighbor Advertisement rebinds {address} "
                    f"from MAC {previous_mac} to {mac}"
                )
                events += self._alert(address, details, now)
            elif len(changes) > self.max_mac_changes:
                details = (
                    f"{address} changed MAC {len(changes)} times in {self.window_seconds:.0f}s "
                    f"(threshold: {self.max_mac_changes}); now {mac}, was {previous_mac}"
                )
                events += self._alert(address, details, now)
        self._bindings[address] = (mac, changes)

        addresses = _touch(self._addresses_by_mac, mac, {})
        addresses.pop(address, None)
        addresses[address] = now
        _expire(addresses, now - self.window_seconds)
        if len(addresses) > self.max_addresses_per_mac + 1:
            del addresses[next(iter(addresses))]
        if len(addresses) > self.max_addresses_per_mac:
            recent = list(addresses)[-5:]
            details = (
                f"MAC {mac} claimed {len(addresses)} IPv6 addresses in {self.window_seconds:.0f}s "
                f"(threshold: {self.max_addresses_per_mac}); recent: {', '.join(recent)}"
            )
            events += self._alert(address, details, now, cooldown_key=mac)
        return events

    def _alert(self, source: str, details: str, now: float, cooldown_key: Optional[str] = None) -> List[Event]:
        if not self._cooldown.ready(cooldown_key or source, self.name, now):
            return []
        return [_event(self.name, source, details, now)]


class RogueRADetector(Detector):
    """Flags Router Advertisements that can hijack or cut off a segment's
    IPv6 routing (fake_router6, flood_router26, Scapy).

      1. ROGUE_RA: an advertisement from a router that isn't trusted.
         Trusted means its address (fe80::1) or MAC is in `trusted_routers`,
         it is covered by the global whitelist, or -- only when
         `trusted_routers` is empty and `learn_trusted_router` is on -- it
         is the first router heard in the first `learning_seconds`. A
         router lifetime of 0 from an untrusted router (a "kill default
         route" attack) is called out in the details.
      2. RA_FLOOD: more than `ra_flood_max` advertisements on the segment
         within `ra_flood_window_seconds`, trusted or not -- a flood with
         random sources exhausts hosts' route and address tables.
    """

    name = "ROGUE_RA"
    FLOOD_EVENT = "RA_FLOOD"
    MAX_LISTED_ROUTERS = 5

    def __init__(
        self,
        trusted_routers: Optional[List[str]] = None,
        learn_trusted_router: bool = True,
        learning_seconds: float = 120.0,
        ra_flood_max: int = 30,
        ra_flood_window_seconds: float = 10.0,
        cooldown: float = 60.0,
        whitelist: Optional[List[str]] = None,
    ) -> None:
        # each entry as an address and as a MAC, whichever it turns out to be
        self.trusted_routers: FrozenSet[str] = frozenset(
            form
            for entry in (trusted_routers or [])
            for form in (canonical(entry), _normalize_mac(entry))
            if form
        )
        self._trusted_shown = sorted(str(entry).strip() for entry in (trusted_routers or []))
        self.learn_trusted_router = learn_trusted_router
        self.learning_seconds = learning_seconds
        self.ra_flood_max = ra_flood_max
        self.ra_flood_window_seconds = ra_flood_window_seconds
        self.learned_router: Optional[str] = None
        self._learning_until: Optional[float] = None
        self._whitelist_networks = parse_networks(whitelist or [], "whitelist")
        self._cooldown = _Cooldown(cooldown)
        self._recent: Deque[float] = deque()
        self._flood_sources: Dict[str, float] = {}

    def _is_trusted(self, router: str, mac: str) -> bool:
        if router in self.trusted_routers or (mac and mac in self.trusted_routers):
            return True
        if self.learned_router is not None and router == self.learned_router:
            return True
        return in_networks(router, self._whitelist_networks)

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Counts every Router Advertisement for the flood check and checks
        its router against the trusted ones."""
        if self._learning_until is None:
            self._learning_until = packet.timestamp + self.learning_seconds
        if packet.protocol != "ICMPv6" or packet.icmp_type != ICMPV6_ROUTER_ADVERTISEMENT:
            return []
        router = canonical(packet.src_ip or "")
        if not router:
            return []
        mac = _normalize_mac(packet.ndp_lladdr or packet.src_mac)
        now = packet.timestamp
        return self._check_flood(router, now) + self._check_router(packet, router, mac, now)

    def _check_flood(self, router: str, now: float) -> List[Event]:
        cutoff = now - self.ra_flood_window_seconds
        self._recent.append(now)
        while self._recent and self._recent[0] < cutoff:
            self._recent.popleft()
        while len(self._recent) > self.ra_flood_max + 1:
            self._recent.popleft()
        _touch(self._flood_sources, router, now)
        self._flood_sources[router] = now
        _expire(self._flood_sources, cutoff)
        if len(self._recent) <= self.ra_flood_max:
            return []
        if not self._cooldown.ready("segment", self.FLOOD_EVENT, now):
            return []
        routers = list(self._flood_sources)[-self.MAX_LISTED_ROUTERS:]
        details = (
            f"Router Advertisement flood: more than {self.ra_flood_max} advertisements in "
            f"{self.ra_flood_window_seconds:.0f}s from {len(self._flood_sources)} router address(es); "
            f"recent: {', '.join(routers)}"
        )
        return [_event(self.FLOOD_EVENT, router, details, now)]

    def _check_router(self, packet: PacketInfo, router: str, mac: str, now: float) -> List[Event]:
        if self._is_trusted(router, mac):
            return []
        if (
            not self.trusted_routers
            and self.learned_router is None
            and self.learn_trusted_router
            and self._learning_until is not None
            and now <= self._learning_until
        ):
            self.learned_router = router
            logger.warning(
                "No ipv6.rogue_ra.trusted_routers configured -- learned router %s (MAC %s) "
                "as trusted. Set trusted_routers explicitly so a rogue router that was "
                "already present can never be learned instead.",
                router,
                mac or "unknown",
            )
            return []
        if not self._cooldown.ready(router, self.name, now):
            return []
        trusted = self._trusted_shown or (
            [f"{self.learned_router} (learned)"] if self.learned_router else ["none"]
        )
        kill = " with router lifetime 0 (tells hosts to drop their default route)" if (
            packet.ra_router_lifetime == 0
        ) else ""
        prefixes = f"; prefixes: {', '.join(packet.ra_prefixes)}" if packet.ra_prefixes else ""
        details = (
            f"Router Advertisement from untrusted router {router} (MAC {mac or 'unknown'}){kill}; "
            f"trusted: {', '.join(trusted)}{prefixes}"
        )
        return [_event(self.name, router, details, now)]


class RogueDHCPv6Detector(Detector):
    """Flags DHCPv6 ADVERTISE and REPLY messages from servers that aren't
    trusted (a rogue server hands out attacker-controlled DNS servers), the
    DHCPv6 counterpart of DHCPDetector's rogue server check.

    A server is identified by its DUID (the Server Identifier option) and
    its address. Trusted means either is in `trusted_servers`, the address
    is covered by the global whitelist, or -- only when `trusted_servers`
    is empty and `learn_trusted_server` is on -- it is the first server
    heard in the first `learning_seconds`. With nothing trusted at all,
    `alert_on_multiple_servers` alerts once a second server answers within
    `server_window_seconds`."""

    name = "ROGUE_DHCPV6_SERVER"
    SERVER_MESSAGES = {"ADVERTISE": "advertised", "REPLY": "replied"}

    def __init__(
        self,
        trusted_servers: Optional[List[str]] = None,
        learn_trusted_server: bool = True,
        learning_seconds: float = 120.0,
        alert_on_multiple_servers: bool = True,
        server_window_seconds: float = 300.0,
        cooldown: float = 60.0,
        whitelist: Optional[List[str]] = None,
    ) -> None:
        # each entry as an address and as a DUID, whichever it turns out to be
        self.trusted_servers: FrozenSet[str] = frozenset(
            form
            for entry in (trusted_servers or [])
            for form in (canonical(entry), self._duid(entry))
            if form
        )
        self._trusted_shown = sorted(str(entry).strip() for entry in (trusted_servers or []))
        self.learn_trusted_server = learn_trusted_server
        self.learning_seconds = learning_seconds
        self.alert_on_multiple_servers = alert_on_multiple_servers
        self.server_window_seconds = server_window_seconds
        self.learned_server: Optional[str] = None
        self._learning_until: Optional[float] = None
        self._whitelist_networks = parse_networks(whitelist or [], "whitelist")
        self._cooldown = _Cooldown(cooldown)
        self._servers_seen: Dict[str, float] = {}

    @staticmethod
    def _duid(value: Optional[str]) -> str:
        """A DUID as lower-case hex without separators."""
        return "".join(ch for ch in (value or "").lower() if ch in "0123456789abcdef")

    def _is_trusted(self, address: str, duid: str) -> bool:
        if address in self.trusted_servers or (duid and duid in self.trusted_servers):
            return True
        if self.learned_server is not None and self.learned_server in (duid or address, address):
            return True
        return in_networks(address, self._whitelist_networks)

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Checks the server behind every ADVERTISE and REPLY."""
        if self._learning_until is None:
            self._learning_until = packet.timestamp + self.learning_seconds
        action = self.SERVER_MESSAGES.get(packet.dhcpv6_message_type or "")
        if action is None:
            return []
        address = canonical(packet.src_ip or "")
        if not address:
            return []
        duid = self._duid(packet.dhcpv6_server_id)
        if self._is_trusted(address, duid):
            return []
        now = packet.timestamp
        server = duid or address
        shown = f"{address} (DUID {duid}, MAC {packet.src_mac or 'unknown'})" if duid else (
            f"{address} (MAC {packet.src_mac or 'unknown'})"
        )

        if self.trusted_servers or self.learned_server:
            trusted = self._trusted_shown or [f"{self.learned_server} (learned)"]
            details = f"Rogue DHCPv6 server {shown} {action} (trusted: {', '.join(trusted)})"
            return self._alert(address, details, now)

        if self.learn_trusted_server and self._learning_until is not None and now <= self._learning_until:
            self.learned_server = server
            logger.warning(
                "No ipv6.rogue_dhcpv6.trusted_servers configured -- learned DHCPv6 server %s "
                "as trusted. Set trusted_servers explicitly so a rogue server that was "
                "already present can never be learned instead.",
                shown,
            )
            return []

        if not self.alert_on_multiple_servers:
            return []
        _touch(self._servers_seen, server, now)
        self._servers_seen[server] = now
        _expire(self._servers_seen, now - self.server_window_seconds)
        others = [seen for seen in self._servers_seen if seen != server]
        if not others:
            return []
        details = (
            f"Multiple DHCPv6 servers answering within {self.server_window_seconds:.0f}s: "
            f"{shown} {action}, also seen: {', '.join(others)} (no trusted servers configured)"
        )
        return self._alert(address, details, now)

    def _alert(self, address: str, details: str, now: float) -> List[Event]:
        if not self._cooldown.ready(address, self.name, now):
            return []
        return [_event(self.name, address, details, now)]
