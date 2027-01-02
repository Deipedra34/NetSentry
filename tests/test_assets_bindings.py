"""Which IP addresses are bound to which device (src/assets/inventory.py)."""

from __future__ import annotations

from typing import Any, Optional

import pytest

from src.packet_info import PacketInfo
from tests.assets_helpers import ALICE, BOB, ROUTER, START, Lab, packet


def arp(mac: str, ip: str, claimed: Optional[str] = None, **fields: Any) -> PacketInfo:
    return packet(mac, ip, src_mac=claimed or mac, is_arp=True, arp_op=2, protocol="ARP", **fields)


def ndp(mac: str, source: str, target: str, **fields: Any) -> PacketInfo:
    return packet(mac, source, ndp_target=target, protocol="ICMPv6", **fields)


@pytest.mark.parametrize("ip", ["192.0.2.10", "2001:db8:1::10", "fe80::10"])
def test_traffic_binds_a_local_address(ip: str) -> None:
    lab = Lab()
    lab.see(packet(ALICE, ip, at=1), packet(ALICE, ip, at=9), packet(ALICE, ip, at=4))
    assert lab.bindings(ALICE) == {ip: "traffic"}
    address = lab.asset(ALICE).addresses[ip]
    assert (address.first_seen, address.last_seen) == (START + 1, START + 9)


@pytest.mark.parametrize("ip", [
    "203.0.113.9", "10.0.0.5", "192.168.1.1", "192.0.2.255", "0.0.0.0", "2001:db8:2::1", "::", "ff02::1",
])
def test_remote_and_impossible_addresses_are_never_bound(ip: str) -> None:
    lab = Lab()
    lab.see(packet(ALICE, ip))
    assert lab.bindings(ALICE) == {}


def test_configured_local_networks_replace_the_interface_ones() -> None:
    lab = Lab(local_networks=["10.0.0.0/8"])
    lab.see(packet(ALICE, "10.1.2.3"), packet(ALICE, "192.0.2.10"))
    assert lab.bindings(ALICE) == {"10.1.2.3": "traffic"}


def test_a_device_can_use_several_addresses() -> None:
    lab = Lab()
    for n in range(3):
        lab.see(packet(ALICE, "192.0.2.10", at=n), packet(ALICE, "2001:db8:1::10", at=n))
    assert lab.bindings(ALICE) == {"192.0.2.10": "traffic", "2001:db8:1::10": "traffic"}


def test_arp_is_better_than_traffic_and_stays() -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.0.2.10"), arp(ALICE, "192.0.2.10", at=1), packet(ALICE, "192.0.2.10", at=2))
    assert lab.bindings(ALICE) == {"192.0.2.10": "arp"}
    assert lab.asset(ALICE).addresses["192.0.2.10"].last_seen == START + 2


def test_arp_speaking_for_another_device_binds_nothing() -> None:
    lab = Lab()
    lab.see(packet(BOB), arp(ALICE, "192.0.2.10", claimed=BOB), arp(ALICE, "0.0.0.0"), arp(ALICE, "10.0.0.1"))
    assert lab.bindings(ALICE) == {} and lab.bindings(BOB) == {}


def test_neighbor_solicitation_binds_the_asking_address() -> None:
    lab = Lab()
    lab.see(ndp(ALICE, "2001:db8:1::10", "2001:db8:1::1", ndp_source_lladdr=ALICE, ndp_lladdr=ALICE))
    assert lab.bindings(ALICE) == {"2001:db8:1::10": "ndp"}


def test_neighbor_advertisement_binds_the_announced_address() -> None:
    lab = Lab()
    lab.see(ndp(ALICE, "fe80::10", "2001:db8:1::10", ndp_lladdr=ALICE))
    assert lab.bindings(ALICE) == {"2001:db8:1::10": "ndp", "fe80::10": "traffic"}


def test_neighbor_discovery_naming_another_mac_or_none_is_plain_traffic() -> None:
    lab = Lab()
    lab.see(ndp(ALICE, "fe80::10", "2001:db8:1::10", ndp_lladdr=BOB), ndp(ALICE, "fe80::10", "2001:db8:1::10"))
    assert lab.bindings(ALICE) == {"fe80::10": "traffic"}


def ack(client: str, ip: str, **fields: Any) -> PacketInfo:
    values = {"dhcp_message_type": "ACK", "src_port": 67, "dst_port": 68, **fields}
    return packet(ROUTER, "192.0.2.1", dhcp_chaddr=client, dhcp_yiaddr=ip, **values)


def test_dhcp_ack_binds_the_client_and_is_the_best_source() -> None:
    lab = Lab()
    lab.see(packet(ALICE, "0.0.0.0"), ack(ALICE, "192.0.2.10"), arp(ALICE, "192.0.2.10", at=1))
    assert lab.bindings(ALICE) == {"192.0.2.10": "dhcp"}
    assert lab.bindings(ROUTER) == {"192.0.2.1": "traffic"}


def test_dhcp_acks_that_bind_nothing() -> None:
    lab = Lab()
    lab.see(packet(ALICE), ack(BOB, "192.0.2.11"), ack(ALICE, "10.0.0.5"), ack("ff:ff:ff:ff:ff:ff", "192.0.2.12"))
    lab.see(ack(ALICE, "192.0.2.10", dhcp_message_type="OFFER"), ack(ALICE, "192.0.2.10", src_port=68))
    assert lab.bindings(ALICE) == {} and not lab.knows(BOB)


def test_an_address_two_devices_use_is_kept_for_both_and_marked() -> None:
    lab = Lab()
    lab.see(arp(ALICE, "192.0.2.10"), packet(ALICE, "192.0.2.11"))
    assert not lab.asset(ALICE).addresses["192.0.2.10"].conflict
    lab.see(packet(BOB, "192.0.2.10", at=5))
    for mac, source in ((ALICE, "arp"), (BOB, "traffic")):
        address = lab.asset(mac).addresses["192.0.2.10"]
        assert address.conflict and address.source == source
    assert not lab.asset(ALICE).addresses["192.0.2.11"].conflict


def test_the_same_address_on_two_segments_is_no_conflict() -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.0.2.10"), packet(BOB, "192.0.2.10", interface="eth1"))
    assert not lab.asset(ALICE).addresses["192.0.2.10"].conflict


def test_only_the_most_recent_addresses_are_kept() -> None:
    lab = Lab(max_ips_per_asset=3)
    # IPv6 privacy addresses: a new one every day
    lab.see(*(packet(ALICE, f"2001:db8:1::{n:x}", at=n) for n in range(1, 50)))
    assert sorted(lab.bindings(ALICE)) == ["2001:db8:1::2f", "2001:db8:1::30", "2001:db8:1::31"]
    segment = lab.inventory._segments[("eth0", None)]
    assert segment is not None and len(segment.owners) == 3


def test_a_conflict_ends_when_one_device_loses_the_address() -> None:
    lab = Lab(max_ips_per_asset=1)
    lab.see(packet(ALICE, "192.0.2.10"), packet(BOB, "192.0.2.10", at=1), packet(ALICE, "192.0.2.11", at=2))
    assert lab.bindings(ALICE) == {"192.0.2.11": "traffic"}
    assert not lab.asset(BOB).addresses["192.0.2.10"].conflict
