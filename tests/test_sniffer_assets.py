"""The packet fields the device inventory reads (src/sniffer.py). Packets
are built in memory with Scapy and dissected from bytes, like captured
ones; nothing is sent."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("scapy.all")

from scapy.layers.dhcp import BOOTP, DHCP  # noqa: E402
from scapy.layers.dns import DNS, DNSQR  # noqa: E402
from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import (  # noqa: E402
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import ARP, Dot1Q, Ether  # noqa: E402

from src.packet_info import PacketInfo  # noqa: E402
from src.sniffer import _dhcp_text, _parse_syn, decode_frame, parse_packet  # noqa: E402

MAC = "00:11:22:33:44:55"
OTHER = "00:11:22:33:44:66"


def dhcp(message_type: str, *options: Any, yiaddr: str = "0.0.0.0") -> Any:
    bootp = BOOTP(op=2, chaddr=bytes.fromhex("001122334455"), yiaddr=yiaddr)
    return (Ether(src=MAC, dst=OTHER) / IP(src="192.0.2.1", dst="192.0.2.9") / UDP(sport=67, dport=68) / bootp
            / DHCP(options=[("message-type", message_type), *options, "end"]))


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


LINUX_OPTIONS = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]


@pytest.mark.parametrize("flags", ["S", "SA"])
def test_handshake_options_and_window(flags: str) -> None:
    tcp = TCP(flags=flags, window=64240, options=LINUX_OPTIONS)
    info = parse(Ether(src=MAC, dst=OTHER) / IP(dst="192.0.2.2") / tcp)
    assert info.tcp_window == 64240
    assert info.tcp_options == ("mss", "sok", "ts", "nop", "ws")


def test_other_segments_have_no_handshake_fields() -> None:
    tcp = TCP(flags="PA", window=500, options=LINUX_OPTIONS)
    info = parse(Ether(src=MAC, dst=OTHER) / IP(dst="192.0.2.2") / tcp)
    assert info.tcp_window is None and info.tcp_options is None


def test_syn_without_options() -> None:
    info = parse(Ether(src=MAC, dst=OTHER) / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(flags="S"))
    assert info.tcp_options == ()


def test_unknown_options_are_named_other() -> None:
    tcp = TCP(flags="S", options=[("MSS", 1460), (200, b"ab")])
    info = parse(Ether(src=MAC, dst=OTHER) / IP(dst="192.0.2.2") / tcp)
    assert info.tcp_options is not None and info.tcp_options[:2] == ("mss", "other")


def test_every_truncation_and_corruption_of_a_syn_is_survived() -> None:
    frame = bytes(Ether(src=MAC, dst=OTHER) / IP(dst="192.0.2.2") / TCP(flags="S", options=LINUX_OPTIONS))
    for length in range(14, len(frame)):
        parse_packet(decode_frame(frame[:length], 1000.0))
    for position in range(54, len(frame)):
        for value in (0, 1, 255):
            info = parse_packet(decode_frame(frame[:position] + bytes([value]) + frame[position + 1:], 1000.0))
            assert info is not None and len(info.tcp_options or ()) <= 40


def test_garbled_options_leave_the_fields_empty() -> None:
    info = PacketInfo(timestamp=0.0)
    _parse_syn(SimpleNamespace(window=1024, options=[()]), info)
    assert info.tcp_options is None and info.tcp_window is None


def test_dhcp_address_given_to_the_client() -> None:
    info = parse(dhcp("ack", yiaddr="192.0.2.9"))
    assert info.dhcp_message_type == "ACK" and info.dhcp_chaddr == MAC
    assert info.dhcp_yiaddr == "192.0.2.9"
    assert parse(dhcp("nak")).dhcp_yiaddr is None


def test_dhcp_hostname() -> None:
    assert parse(dhcp("request", ("hostname", b"laptop"))).dhcp_hostname == "laptop"
    assert parse(dhcp("request")).dhcp_hostname is None


def test_dhcp_hostname_that_is_not_utf8_or_too_long() -> None:
    assert parse(dhcp("request", ("hostname", b"lap\xfftop"))).dhcp_hostname == "lap\ufffdtop"
    assert _dhcp_text(b"x" * 1000) == "x" * 255
    assert _dhcp_text(b"") is None and _dhcp_text(7) is None


def test_every_truncation_of_a_dhcp_packet_is_survived() -> None:
    frame = bytes(dhcp("request", ("hostname", b"laptop"), ("vendor_class_id", b"MSFT 5.0")))
    for length in range(14, len(frame)):
        parse_packet(decode_frame(frame[:length], 1000.0))


def test_dhcp_vendor_class() -> None:
    assert parse(dhcp("request", ("vendor_class_id", b"MSFT 5.0"))).dhcp_vendor_class == "MSFT 5.0"
    assert parse(dhcp("request")).dhcp_vendor_class is None


def test_source_link_layer_address_option() -> None:
    ip6 = Ether(src=MAC, dst=OTHER) / IPv6(src="2001:db8::1", dst="2001:db8::2")
    asking = parse(ip6 / ICMPv6ND_NS(tgt="2001:db8::2") / ICMPv6NDOptSrcLLAddr(lladdr=MAC.upper()))
    assert asking.ndp_source_lladdr == MAC and asking.ndp_lladdr == MAC
    answering = parse(ip6 / ICMPv6ND_NA(tgt="2001:db8::1") / ICMPv6NDOptDstLLAddr(lladdr=MAC))
    assert answering.ndp_source_lladdr is None and answering.ndp_lladdr == MAC


def test_dns_direction() -> None:
    def dns(qr: int) -> PacketInfo:
        udp = UDP(sport=53, dport=5353)
        return parse(Ether(src=MAC, dst=OTHER) / IP(src="192.0.2.1", dst="192.0.2.2") / udp
                     / DNS(qr=qr, qd=DNSQR(qname="example.com")))

    assert dns(1).dns_is_response is True
    assert dns(0).dns_is_response is False
    assert parse(Ether(src=MAC, dst=OTHER) / IP(src="192.0.2.1", dst="192.0.2.2") / TCP()).dns_is_response is None
