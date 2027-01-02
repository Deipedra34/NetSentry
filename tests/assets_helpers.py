"""Packets and inventories for the asset tests. All data is made up."""

from __future__ import annotations

from typing import Any, Dict, Iterable, Optional, Tuple

from src.assets.inventory import Inventory
from src.assets.models import Asset
from src.assets.networks import InterfaceNetworks
from src.assets.oui import OuiTable
from src.config import AssetsConfig, MacFloodConfig
from src.packet_info import InterfaceInfo, PacketInfo

NETWORKS = ("192.0.2.0/24", "2001:db8:1::/64")
START = 1_800_000_000.0
ROUTER = "00:11:22:00:00:01"
ALICE = "00:11:22:00:00:0a"
BOB = "00:11:22:00:00:0b"
PHONE = "02:11:22:00:00:0c"  # locally administered


def lookup(interface: Optional[str]) -> InterfaceInfo:
    """What the sniffer would say: every interface but "down0" has networks."""
    return InterfaceInfo(interface or "eth0", () if interface == "down0" else NETWORKS)


def packet(mac: Optional[str], src_ip: Optional[str] = None, at: float = 0.0, **fields: Any) -> PacketInfo:
    """A frame from mac, at seconds after START."""
    values: Dict[str, Any] = {"interface": "eth0", "src_mac": mac, "length": 60}
    if src_ip is not None:
        values.update(ip_version=6 if ":" in src_ip else 4, dst_ip="198.51.100.1", protocol="UDP")
    values.update(fields)
    return PacketInfo(timestamp=START + at, eth_src=mac, src_ip=src_ip, **values)


def mac_number(number: int) -> str:
    """Different vendor-assigned addresses."""
    return "00:16:3e:" + ":".join(f"{byte:02x}" for byte in number.to_bytes(3, "big"))


class Lab:
    """An inventory with room to experiment; settings as in config.yaml."""

    def __init__(
        self, oui: Optional[Dict[str, str]] = None, known: Iterable[Asset] = (),
        started: Optional[Dict[str, float]] = None, **settings: Any,
    ) -> None:
        settings.setdefault("mac_flood", MacFloodConfig(max_new_macs=1000))
        self.settings = AssetsConfig(**settings)
        self.started: Dict[str, float] = {} if started is None else started
        self.inventory = Inventory(
            self.settings, InterfaceNetworks(self.settings.local_networks, lookup),
            lambda name, now: self.started.setdefault(name, now), OuiTable(oui), known,
        )

    def see(self, *packets: PacketInfo) -> None:
        for one in packets:
            self.inventory.observe(one)

    def asset(self, mac: str, segment: str = "eth0") -> Asset:
        found = self.inventory.find(segment, mac)
        assert found is not None, f"{mac} is not in the inventory"
        return found

    def bindings(self, mac: str, segment: str = "eth0") -> Dict[str, str]:
        """ip -> source"""
        return {ip: address.source for ip, address in self.asset(mac, segment).addresses.items()}

    def knows(self, mac: str, segment: str = "eth0") -> bool:
        return self.inventory.find(segment, mac) is not None


def times(asset: Asset) -> Tuple[float, float]:
    """First and last seen, in seconds after START."""
    return asset.first_seen - START, asset.last_seen - START
