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


def test_many_remote_sources_make_a_gateway() -> None:
    lab = Lab()
    lab.see(*(packet(ROUTER, f"203.0.113.{n}", at=n) for n in range(1, 10)))
    assert lab.asset(ROUTER).roles == []
    lab.see(packet(ROUTER, "10.0.0.5", at=11))  # a private address of another network counts too
    assert lab.asset(ROUTER).roles == ["gateway"]
    assert lab.bindings(ROUTER) == {} and lab.inventory.device_count == 1


def test_remote_sources_spread_over_time_do_not() -> None:
    lab = Lab()
    lab.see(*(packet(ROUTER, f"203.0.113.{n}", at=n * 60) for n in range(1, 50)))
    assert lab.asset(ROUTER).roles == []


def test_one_remote_ipv6_network_is_one_source() -> None:
    lab = Lab()
    lab.see(*(packet(ROUTER, f"2001:db8:9::{n:x}") for n in range(1, 50)))
    assert lab.asset(ROUTER).roles == []
    lab.see(*(packet(ROUTER, f"2001:db8:{n:x}::1") for n in range(16, 26)))
    assert lab.asset(ROUTER).roles == ["gateway"]


def test_sources_that_are_no_remote_host_do_not_count() -> None:
    lab = Lab()
    lab.see(*(packet(ALICE, f"169.254.3.{n}") for n in range(1, 30)))
    lab.see(*(packet(ALICE, ip) for ip in ("0.0.0.0", "127.0.0.1", "ff02::1", "224.0.0.1", "nonsense")))
    assert lab.asset(ALICE).roles == []
