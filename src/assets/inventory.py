"""The device table: what the packets seen so far say about the devices on
each segment (docs/assets-design.md). Pure bookkeeping on one packet at a
time, with packet timestamps as the only clock; the caller serializes the
calls and says when to flush() (src/assets/service.py)."""

from __future__ import annotations

import logging
import sqlite3
from collections import deque
from typing import Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

from src.addresses import aggregation_prefix, parse_address
from src.assets import store
from src.assets.events import mac_flooding_event
from src.assets.mac import device_mac, is_randomized
from src.assets.models import APPROVED, LEARNING, UNKNOWN, Address, Asset, Service
from src.assets.networks import InterfaceNetworks, LocalNetworks, segment_name
from src.assets.os_hints import LOW, MEDIUM, load_signatures, os_hint
from src.assets.oui import OuiTable
from src.block_management import printable
from src.config import AssetsConfig
from src.database import Database, Event
from src.packet_info import PacketInfo

logger = logging.getLogger("netsentry.assets")

# how an address was learned -> how much that is worth
# (docs/assets-design.md "Bindings")
RANKS: Dict[str, int] = {"traffic": 1, "ndp": 3, "arp": 3, "dhcp": 4}
# protocols whose packets say more than their source address
_ANNOUNCING = frozenset({"ARP", "ICMPv6"})
# of OS hints, worst first
CONFIDENCE = (None, LOW, MEDIUM)
ROUTER_ADVERTISEMENT = 134  # ICMPv6 type
# this many different remote sources within the window make a gateway
GATEWAY_REMOTE_SOURCES = 10
GATEWAY_WINDOW_SECONDS = 300.0
# of hostnames and vendor classes
MAX_NAME_LENGTH = 64
# how long the alert about a new device waits for its IP address
ADDRESS_WAIT_SECONDS = 10.0
MIN_FLOOD_COOLDOWN = 60.0
MAX_REFUSED = 10_000
# the warning about refused devices is logged at most this often
WARNING_SECONDS = 60.0


def clean_name(text: str) -> str:
    """A name from the network without control or invisible characters,
    and without square brackets, which would look like the [GeoIP ...] and
    [Threat intel ...] notes NetSentry itself adds to event details."""
    return printable(text.replace("[", "(").replace("]", ")"), MAX_NAME_LENGTH)


class Device:
    """An Asset plus what only matters while it is in memory."""

    __slots__ = ("asset", "changed", "last", "changed_ips", "saved_ips", "changed_services", "remote")

    def __init__(self, asset: Asset) -> None:
        self.asset = asset
        # already in Inventory._changed
        self.changed = False
        # the address of its latest packet: nearly always that of the next
        self.last: Optional[Address] = None
        # the addresses to write at the next flush
        self.changed_ips: Set[str] = set()
        # the addresses that have a row
        self.saved_ips: Set[str] = set()
        self.changed_services: Set[Tuple[str, int]] = set()
        # remote sources behind this MAC -> when seen, oldest first
        self.remote: Dict[str, float] = {}


class Segment:
    """One monitored segment and its devices by MAC."""

    def __init__(self, name: str, networks: LocalNetworks, first_seen: float) -> None:
        self.name = name
        self.networks = networks
        self.first_seen = first_seen
        self.devices: Dict[str, Device] = {}
        # address -> the devices that have it
        self.owners: Dict[str, List[Device]] = {}
        # when the newest devices were added; no longer than max_new_macs
        self.added: Deque[float] = deque()
        # MACs there was no room for, oldest first: only so that one is
        # counted once. At most MAX_REFUSED, however large the flood
        self.refused: Dict[str, None] = {}
        # no MAC_FLOODING event before then
        self.quiet_until = 0.0
        # when a MAC was first seen, added or refused; at most MAX_REFUSED
        self.new_macs: Deque[float] = deque(maxlen=MAX_REFUSED)


class Inventory:
    """The devices of every segment. segment_start(name, now) says when a
    segment was first observed (src/assets/store.py start_segment); known
    are the devices of earlier runs."""

    def __init__(
        self,
        settings: AssetsConfig,
        networks: InterfaceNetworks,
        segment_start: Callable[[str, float], float],
        oui: Optional[OuiTable] = None,
        known: Iterable[Asset] = (),
    ) -> None:
        self.settings = settings
        self._networks = networks
        self._segment_start = segment_start
        self._oui = oui or OuiTable()
        self._signatures = load_signatures() if settings.os_hints else []
        # None for a segment whose local networks are unknown
        self._segments: Dict[Tuple[Optional[str], Optional[int]], Optional[Segment]] = {}
        # the devices to write at the next flush
        self._changed: List[Device] = []
        self.device_count = 0
        # how many different MACs were refused
        self.refused_count = 0
        self._warned: Optional[float] = None
        # new devices nobody was told about yet -> when to stop waiting for
        # an IP address to show
        self._pending: List[Tuple[Device, float]] = []
        self._next_check = 0.0
        self._floods: List[Event] = []
        # the devices of earlier runs, until their segment is seen again
        self._stored: Dict[str, List[Asset]] = {}
        for asset in known:
            self._stored.setdefault(asset.segment, []).append(asset)
            self.device_count += 1

    def _segment(self, packet: PacketInfo) -> Optional[Segment]:
        key = (packet.interface, packet.vlan_id)
        if key not in self._segments:
            interface, networks = self._networks.get(packet.interface)
            name = segment_name(interface, packet.vlan_id)
            segment = None
            if networks:
                segment = Segment(name, networks, self._segment_start(name, packet.timestamp))
                for asset in self._stored.pop(name, ()):
                    self._restore(segment, asset)
            self._segments[key] = segment
        return self._segments[key]

    def _restore(self, segment: Segment, asset: Asset) -> None:
        device = segment.devices[asset.mac] = Device(asset)
        # vendor data may have been added or updated since
        asset.vendor = self._oui.lookup(asset.mac) or (None if asset.randomized else asset.vendor)
        device.saved_ips = set(asset.addresses)
        for ip in asset.addresses:
            segment.owners.setdefault(ip, []).append(device)
        self._announce_later(device, asset.last_seen)

    def observe(self, packet: PacketInfo) -> Optional[Device]:
        """Takes one packet in. Returns the device that sent it, None if it
        is not one the inventory holds."""
        mac = device_mac(packet.eth_src)
        if mac is None:
            return None
        segment = self._segment(packet)
        if segment is None:
            return None
        now = packet.timestamp
        device = segment.devices.get(mac)
        if device is None:
            if not self._admitted(segment, now):
                self._refuse(segment, mac, now)
                return None
            device = self._add(segment, mac, now)
        if now > device.asset.last_seen:
            device.asset.last_seen = now
        device.asset.stale = False
        self._touch(device)
        if packet.dhcp_message_type is not None:
            self._dhcp(segment, device, packet)
        if packet.icmp_type == ROUTER_ADVERTISEMENT and packet.protocol == "ICMPv6" and not device.asset.is_gateway:
            self._make_gateway(segment, device)
        ip = packet.src_ip
        if device.last is not None and device.last.ip == ip and packet.protocol not in _ANNOUNCING:
            device.last.last_seen = max(now, device.last.last_seen)
            device.changed_ips.add(device.last.ip)
        elif ip is not None:
            self._bind_sender(segment, device, packet, ip)
        if ip in device.asset.addresses:
            self._note_own(device, packet)
        return device

    def _note_own(self, device: Device, packet: PacketInfo) -> None:
        """What a packet from one of the device's own addresses says about
        what it serves, or what runs on it. Not one a gateway passes on: an answer from a DNS
        server on the internet doesn't make the router one."""
        if packet.dns_is_response and packet.src_port == 53:
            device.asset.is_dns_server = True
        if packet.tcp_flags is not None and "S" in packet.tcp_flags:
            if "A" in packet.tcp_flags:
                self._count_service(device, packet)
            elif self.settings.os_hints:
                self._guess_os(device.asset, packet)

    def _guess_os(self, asset: Asset, packet: PacketInfo) -> None:
        """Updates the hint from a SYN. A better guess isn't replaced by a
        worse one: a virtual machine or a tool with its own TCP stack may
        share the device's MAC."""
        if packet.ttl is None or packet.tcp_window is None or packet.tcp_options is None:
            return
        hint = os_hint(self._signatures, packet.ttl, packet.tcp_window, packet.tcp_options)
        if CONFIDENCE.index(hint.confidence) >= CONFIDENCE.index(asset.os_confidence):
            asset.os_hint, asset.os_confidence, asset.os_signature = hint.name, hint.confidence, hint.raw

    def _count_service(self, device: Device, packet: PacketInfo) -> None:
        """A SYN-ACK: the device accepted a connection on that port."""
        if packet.src_port is None:
            return
        key = ("tcp", packet.src_port)
        service = device.asset.services.get(key)
        if service is None:
            if len(device.asset.services) >= self.settings.max_services_per_asset:
                return
            service = device.asset.services[key] = Service("tcp", packet.src_port, packet.timestamp, packet.timestamp)
        service.count += 1
        service.last_seen = max(service.last_seen, packet.timestamp)
        device.changed_services.add(key)

    def _dhcp(self, segment: Segment, device: Device, packet: PacketInfo) -> None:
        """Binds the address a server acknowledges to the client, if that
        is a device already seen: an ACK alone doesn't make one."""
        if packet.src_port == 67 and packet.dhcp_message_type in ("OFFER", "ACK"):
            device.asset.is_dhcp_server = True
        if self.settings.collect_hostnames and device_mac(packet.dhcp_chaddr) == device.asset.mac:
            self._note_names(device.asset, packet)
        if packet.dhcp_message_type == "ACK" and packet.src_port == 67 and packet.dhcp_yiaddr is not None:
            client = segment.devices.get(device_mac(packet.dhcp_chaddr) or "")
            if client is not None:
                self._bind(segment, client, packet.dhcp_yiaddr, "dhcp", packet.timestamp)

    @staticmethod
    def _note_names(asset: Asset, packet: PacketInfo) -> None:
        """What a DHCP client calls itself. Only its own messages count,
        and the text is cleaned: anyone can send anything here."""
        if packet.dhcp_hostname:
            asset.hostname = clean_name(packet.dhcp_hostname) or asset.hostname
        if packet.dhcp_vendor_class:
            asset.vendor_class = clean_name(packet.dhcp_vendor_class) or asset.vendor_class

    def _bind_sender(self, segment: Segment, device: Device, packet: PacketInfo, ip: str) -> None:
        """Binds the packet's source address to the device that sent it.
        ARP and NDP announce an address; that counts only when they name
        the MAC that sent the frame, not when it speaks for another one."""
        if packet.is_arp:
            if device_mac(packet.src_mac) == device.asset.mac:
                self._bind(segment, device, ip, "arp", packet.timestamp)
            return
        if packet.ndp_target is not None:
            announced, named = packet.ndp_target, packet.ndp_lladdr
            if packet.ndp_source_lladdr is not None:
                # a solicitation names who is asking, not who is asked for
                announced, named = ip, packet.ndp_source_lladdr
            if device_mac(named) == device.asset.mac:
                self._bind(segment, device, announced, "ndp", packet.timestamp)
        if device.asset.is_gateway:
            # a local address behind the gateway's MAC was routed or spoofed;
            # the gateway's own addresses are known from ARP and NDP
            return
        device.last = self._bind(segment, device, ip, "traffic", packet.timestamp)
        if device.last is None and self._is_remote(ip):
            self._count_remote(segment, device, ip, packet.timestamp)

    @staticmethod
    def _is_remote(ip: str) -> bool:
        """A unicast address (already known not to be local) that someone
        elsewhere could have; not what a host without an address uses."""
        address = parse_address(ip)
        return address is not None and not (
            address.is_multicast or address.is_unspecified or address.is_loopback or address.is_link_local
        )

    def _count_remote(self, segment: Segment, device: Device, ip: str, now: float) -> None:
        """A MAC that many remote hosts seem to have is a router's."""
        # one remote IPv6 host has a whole /64 to pick addresses from
        key = str(aggregation_prefix(ip, 64) or ip)
        device.remote.pop(key, None)
        device.remote[key] = now
        while device.remote:
            oldest = next(iter(device.remote))
            if device.remote[oldest] > now - GATEWAY_WINDOW_SECONDS:
                break
            del device.remote[oldest]
        if len(device.remote) >= GATEWAY_REMOTE_SOURCES:
            self._make_gateway(segment, device)

    def _make_gateway(self, segment: Segment, device: Device) -> None:
        """Marks a gateway, and forgets what plain traffic had bound to it."""
        device.asset.is_gateway = True
        device.remote.clear()
        device.last = None
        for address in list(device.asset.addresses.values()):
            if address.source == "traffic":
                self._unbind(segment, device, address.ip)
        self._touch(device)

    def _bind(self, segment: Segment, device: Device, ip: str, source: str, now: float) -> Optional[Address]:
        """Binds ip to the device, or renews the binding; a better source
        replaces a weaker one, never the other way round. None for an
        address that isn't on this segment."""
        addresses = device.asset.addresses
        address = addresses.get(ip)
        if address is None:
            if not segment.networks.contains(ip):
                return None
            if len(addresses) >= self.settings.max_ips_per_asset:
                self._unbind(segment, device, min(addresses.values(), key=lambda a: a.last_seen).ip)
            address = addresses[ip] = Address(ip, source, now, now)
            owners = segment.owners.setdefault(ip, [])
            owners.append(device)
            if len(owners) > 1:
                # every one keeps the address; who is right is not ours to say
                self._mark_conflict(ip, owners)
        elif RANKS[source] > RANKS[address.source]:
            address.source = source
        address.last_seen = max(now, address.last_seen)
        device.changed_ips.add(ip)
        self._touch(device)
        return address

    def _unbind(self, segment: Segment, device: Device, ip: str) -> None:
        del device.asset.addresses[ip]
        device.changed_ips.discard(ip)
        if device.last is not None and device.last.ip == ip:
            device.last = None
        owners = segment.owners[ip]
        owners.remove(device)
        if owners:
            self._mark_conflict(ip, owners)
        else:
            del segment.owners[ip]
        self._touch(device)

    def _mark_conflict(self, ip: str, owners: List[Device]) -> None:
        for owner in owners:
            address = owner.asset.addresses[ip]
            if address.conflict != (len(owners) > 1):
                address.conflict = len(owners) > 1
                owner.changed_ips.add(ip)
                self._touch(owner)

    def _touch(self, device: Device) -> None:
        if not device.changed:
            device.changed = True
            self._changed.append(device)

    def _admitted(self, segment: Segment, now: float) -> bool:
        """Whether there is room for one more device: in the table, and in
        the segment's allowance of new ones per window. A device that is
        refused gets another chance with its next packet."""
        flood = self.settings.mac_flood
        while segment.added and segment.added[0] <= now - flood.window_seconds:
            segment.added.popleft()
        return self.device_count < self.settings.max_assets and len(segment.added) < flood.max_new_macs

    def learning(self, segment: Segment, now: float) -> bool:
        """Whether new devices on the segment are still approved as known."""
        return now < segment.first_seen + self.settings.learning_hours * 3600

    def _refuse(self, segment: Segment, mac: str, now: float) -> None:
        """Counts a device there is no room for."""
        if mac in segment.refused:
            return
        if len(segment.refused) >= MAX_REFUSED:
            del segment.refused[next(iter(segment.refused))]
        segment.refused[mac] = None
        segment.new_macs.append(now)
        self.refused_count += 1
        self._check_flood(segment, now)
        if self._warned is None or abs(now - self._warned) >= WARNING_SECONDS:
            self._warned = now
            logger.warning(
                "Not listing new device %s on %s: %s (%d refused so far). See assets.max_assets and "
                "assets.mac_flood in config.yaml.", mac, segment.name,
                "the inventory is full" if self.device_count >= self.settings.max_assets
                else "too many new devices at once", self.refused_count,
            )

    def _check_flood(self, segment: Segment, now: float) -> None:
        """One event per segment and cooldown while more new MACs show up
        than max_new_macs allows. Not while learning: the devices of a busy
        network are all new in the first minute."""
        flood = self.settings.mac_flood
        if not flood.enabled or now < segment.quiet_until or self.learning(segment, now):
            return
        count = self.new_mac_count(segment, now)
        if count > flood.max_new_macs:
            segment.quiet_until = now + max(flood.window_seconds, MIN_FLOOD_COOLDOWN)
            self._floods.append(mac_flooding_event(segment.name, count, flood.window_seconds, flood.max_new_macs, now))

    def take_floods(self) -> List[Event]:
        """The flood events since the last call."""
        if not self._floods:
            return self._floods
        floods, self._floods = self._floods, []
        return floods

    def new_mac_count(self, segment: Segment, now: float) -> int:
        """How many MACs were new within the flood window."""
        start = now - self.settings.mac_flood.window_seconds
        while segment.new_macs and segment.new_macs[0] <= start:
            segment.new_macs.popleft()
        return len(segment.new_macs)

    def _add(self, segment: Segment, mac: str, now: float) -> Device:
        asset = Asset(segment.name, mac, now, now, randomized=is_randomized(mac), vendor=self._oui.lookup(mac))
        if self.learning(segment, now):
            # what is there when NetSentry arrives is the baseline, not news
            asset.state, asset.approved_by = APPROVED, LEARNING
        device = segment.devices[mac] = Device(asset)
        self._announce_later(device, now)
        segment.added.append(now)
        if mac in segment.refused:
            del segment.refused[mac]
        else:
            segment.new_macs.append(now)
        self.device_count += 1
        return device

    def _announce_later(self, device: Device, now: float) -> None:
        """Queues the device's one alert, unless there is a reason for none."""
        asset = device.asset
        if asset.announced:
            return
        if asset.state != UNKNOWN or not self.settings.alert_on_new_device or (
            asset.randomized and not self.settings.alert_on_randomized_mac
        ):
            asset.announced = True
            return
        self._pending.append((device, now + ADDRESS_WAIT_SECONDS))

    def unannounced(self, now: float) -> List[Asset]:
        """The new devices to tell about now: those whose address is known,
        or that showed none for a while. Each is returned once."""
        if not self._pending or now < self._next_check:
            return []
        self._next_check = now + 1
        due: List[Asset] = []
        waiting: List[Tuple[Device, float]] = []
        for device, deadline in self._pending:
            if now >= deadline or any(not ip.startswith("fe80:") for ip in device.asset.addresses):
                device.asset.announced = True
                self._touch(device)
                due.append(device.asset)
            else:
                waiting.append((device, deadline))
        self._pending = waiting
        return due

    def flush(self, database: Database) -> int:
        """Writes what changed since the last flush, in one transaction;
        returns how many devices that were. If it fails, everything is
        still there for the next attempt."""
        if not self._changed:
            return 0
        new = [device.asset for device in self._changed if device.asset.id is None]
        try:
            with database.transaction() as conn:
                for device in self._changed:
                    self._write(conn, device)
        except BaseException:
            for asset in new:
                asset.id = None
            raise
        flushed, self._changed = self._changed, []
        for device in flushed:
            device.changed = False
            device.changed_ips.clear()
            device.changed_services.clear()
            device.saved_ips = set(device.asset.addresses)
        return len(flushed)

    @staticmethod
    def _write(conn: sqlite3.Connection, device: Device) -> None:
        asset = device.asset
        store.save_asset(conn, asset)
        assert asset.id is not None  # nosec B101 - set by save_asset()
        addresses = [asset.addresses[ip] for ip in device.changed_ips]
        store.save_addresses(conn, asset.id, addresses, device.saved_ips - asset.addresses.keys())
        store.save_services(conn, asset.id, [asset.services[key] for key in device.changed_services])

    def find(self, segment: str, mac: str) -> Optional[Asset]:
        """A device by segment name and MAC."""
        for known in self._segments.values():
            if known is not None and known.name == segment and mac in known.devices:
                return known.devices[mac].asset
        return None
