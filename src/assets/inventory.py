"""The device table: what the packets seen so far say about the devices on
each segment (docs/assets-design.md). Pure bookkeeping on one packet at a
time, with packet timestamps as the only clock; the caller serializes the
calls and does the database work (src/assets/service.py)."""

from __future__ import annotations

from collections import deque
from typing import Callable, Deque, Dict, List, Optional, Tuple

from src.assets.mac import device_mac, is_randomized
from src.assets.models import Asset
from src.assets.networks import InterfaceNetworks, LocalNetworks, segment_name
from src.assets.oui import OuiTable
from src.config import AssetsConfig
from src.packet_info import PacketInfo


class Device:
    """An Asset plus what only matters while it is in memory."""

    __slots__ = ("asset", "changed")

    def __init__(self, asset: Asset) -> None:
        self.asset = asset
        # already in Inventory._changed
        self.changed = False


class Segment:
    """One monitored segment and its devices by MAC."""

    def __init__(self, name: str, networks: LocalNetworks, first_seen: float) -> None:
        self.name = name
        self.networks = networks
        self.first_seen = first_seen
        self.devices: Dict[str, Device] = {}
        # when the newest devices were added; no longer than max_new_macs
        self.added: Deque[float] = deque()


class Inventory:
    """The devices of every segment. segment_start(name, now) says when a
    segment was first observed (src/assets/store.py start_segment)."""

    def __init__(
        self,
        settings: AssetsConfig,
        networks: InterfaceNetworks,
        segment_start: Callable[[str, float], float],
        oui: Optional[OuiTable] = None,
    ) -> None:
        self.settings = settings
        self._networks = networks
        self._segment_start = segment_start
        self._oui = oui or OuiTable()
        # None for a segment whose local networks are unknown
        self._segments: Dict[Tuple[Optional[str], Optional[int]], Optional[Segment]] = {}
        # the devices to write at the next flush
        self._changed: List[Device] = []
        self.device_count = 0

    def _segment(self, packet: PacketInfo) -> Optional[Segment]:
        key = (packet.interface, packet.vlan_id)
        if key not in self._segments:
            interface, networks = self._networks.get(packet.interface)
            name = segment_name(interface, packet.vlan_id)
            self._segments[key] = (
                Segment(name, networks, self._segment_start(name, packet.timestamp)) if networks else None
            )
        return self._segments[key]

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
                return None
            device = self._add(segment, mac, now)
        if now > device.asset.last_seen:
            device.asset.last_seen = now
        self._touch(device)
        return device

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

    def _add(self, segment: Segment, mac: str, now: float) -> Device:
        asset = Asset(segment.name, mac, now, now, randomized=is_randomized(mac), vendor=self._oui.lookup(mac))
        device = segment.devices[mac] = Device(asset)
        segment.added.append(now)
        self.device_count += 1
        return device

    def find(self, segment: str, mac: str) -> Optional[Asset]:
        """A device by segment name and MAC."""
        for known in self._segments.values():
            if known is not None and known.name == segment and mac in known.devices:
                return known.devices[mac].asset
        return None
