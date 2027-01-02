"""The packet fields the device inventory reads (src/sniffer.py). Packets
are built in memory with Scapy and dissected from bytes, like captured
ones; nothing is sent."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("scapy.all")

from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Dot1Q, Ether  # noqa: E402

from src.packet_info import PacketInfo  # noqa: E402
from src.sniffer import decode_frame, parse_packet  # noqa: E402

MAC = "00:11:22:33:44:55"
OTHER = "00:11:22:33:44:66"


def parse(packet: Any) -> PacketInfo:
    info = parse_packet(decode_frame(bytes(packet), 1000.0))
    assert info is not None
    return info


def test_ethernet_source_of_an_arp_frame_is_kept() -> None:
    # src_mac is what the ARP payload claims, eth_src who really sent it
    info = parse(Ether(src=MAC, dst=OTHER) / ARP(op=2, hwsrc=OTHER, psrc="192.0.2.1", pdst="192.0.2.2"))
    assert info.src_mac == OTHER
    assert info.eth_src == MAC


def test_ethernet_source_of_an_ip_packet() -> None:
    assert parse(Ether(src=MAC, dst=OTHER) / IP(src="192.0.2.1", dst="192.0.2.2") / UDP()).eth_src == MAC


def test_no_ethernet_header_no_source() -> None:
    info = parse_packet(IP(src="192.0.2.1", dst="192.0.2.2") / UDP())
    assert info is not None and info.eth_src is None


def test_vlan_id() -> None:
    ip = IP(src="192.0.2.1", dst="192.0.2.2") / UDP()
    assert parse(Ether(src=MAC, dst=OTHER) / Dot1Q(vlan=20) / ip).vlan_id == 20
    assert parse(Ether(src=MAC, dst=OTHER) / Dot1Q(vlan=20) / Dot1Q(vlan=30) / ip).vlan_id == 20
    assert parse(Ether(src=MAC, dst=OTHER) / Dot1Q(vlan=0, prio=5) / ip).vlan_id is None
    assert parse(Ether(src=MAC, dst=OTHER) / ip).vlan_id is None


def test_tagged_frames_are_parsed_like_untagged_ones() -> None:
    arp = ARP(hwsrc=MAC, psrc="192.0.2.1", pdst="192.0.2.2")
    info = parse(Ether(src=MAC, dst=OTHER) / Dot1Q(vlan=20) / arp)
    assert info.is_arp and info.vlan_id == 20 and info.eth_src == MAC


def test_ttl_of_both_ip_versions() -> None:
    assert parse(Ether(src=MAC, dst=OTHER) / IP(dst="192.0.2.2", ttl=63) / UDP()).ttl == 63
    assert parse(Ether(src=MAC, dst=OTHER) / IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=255) / UDP()).ttl == 255
    assert parse(Ether(src=MAC, dst=OTHER) / ARP()).ttl is None
