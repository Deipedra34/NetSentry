"""Gateways: whose MAC carries everyone's traffic (src/assets/inventory.py)."""

from __future__ import annotations

from src.packet_info import PacketInfo
from tests.assets_helpers import ALICE, ROUTER, Lab, packet


def advertisement(mac: str) -> PacketInfo:
    return packet(mac, "fe80::1", protocol="ICMPv6", icmp_type=134)


def test_router_advertisements_make_a_gateway() -> None:
    lab = Lab()
    lab.see(packet(ALICE, "fe80::10", protocol="ICMPv6", icmp_type=136), advertisement(ROUTER))
    assert lab.asset(ROUTER).roles == ["gateway"] and lab.asset(ALICE).roles == []


def test_plain_traffic_never_binds_an_address_to_a_gateway() -> None:
    lab = Lab()
    arp = {"src_mac": ROUTER, "is_arp": True, "arp_op": 2, "protocol": "ARP"}
    lab.see(packet(ROUTER, "192.0.2.1", **arp), packet(ROUTER, "192.0.2.66"))
    assert lab.bindings(ROUTER) == {"192.0.2.1": "arp", "192.0.2.66": "traffic"}
    lab.see(advertisement(ROUTER), packet(ROUTER, "192.0.2.77"))
    assert lab.bindings(ROUTER) == {"192.0.2.1": "arp"}
