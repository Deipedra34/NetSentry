"""The packet fields the device inventory reads (src/sniffer.py). Packets
are built in memory with Scapy and dissected from bytes, like captured
ones; nothing is sent."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("scapy.all")

from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402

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
