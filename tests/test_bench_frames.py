"""Tests for the raw frame builder (benchmarks/frames.py) and the
sniffer's decode_frame(): generated packets survive a trip through real
Scapy dissection and parse_packet() with their fields intact."""

from __future__ import annotations

import pytest

from benchmarks import frames
from benchmarks.traffic import generate
from src.sniffer import decode_frame, parse_packet

FIELDS = ("src_ip", "dst_ip", "protocol", "src_port", "dst_port", "tcp_flags", "dns_qname", "dns_qtype",
          "icmp_type", "is_arp", "arp_op", "ip_version", "timestamp")


@pytest.mark.parametrize("profile", ["benign_mix", "ipv6_mix", "dns_heavy", "flood", "scan_heavy"])
def test_round_trip_through_scapy(profile: str) -> None:
    for packet in generate(profile, 400, seed=9):
        frame = frames.encode(packet)
        parsed = parse_packet(decode_frame(frame, packet.timestamp))
        assert parsed is not None
        for name in FIELDS:
            assert getattr(parsed, name) == getattr(packet, name), (name, packet)
        assert parsed.length == len(frame) >= 60
        if packet.length >= 60 and not packet.dns_qname and not packet.tls_ja3:
            assert parsed.length == packet.length
        if packet.icmp_type in (135, 136):
            assert parsed.ndp_target == packet.ndp_target
            assert parsed.ndp_lladdr == packet.ndp_lladdr
        if packet.icmp_type == 134:
            assert parsed.ra_prefixes == packet.ra_prefixes
            assert parsed.ra_router_lifetime == packet.ra_router_lifetime


def test_client_hellos_parse_to_a_ja3() -> None:
    hellos = [p for p in generate("tls_heavy", 300) if p.tls_ja3]
    parsed = [parse_packet(decode_frame(frames.encode(p), p.timestamp)) for p in hellos]
    ja3s = {p.tls_ja3 for p in parsed if p is not None}
    assert None not in ja3s and len(ja3s) > 10


def test_decode_frame_sets_the_timestamp() -> None:
    packet = generate("benign_mix", 1)[0]
    assert float(decode_frame(frames.encode(packet), 1234.5).time) == 1234.5


def test_ipv4_header_checksum_is_valid() -> None:
    frame = frames.encode(generate("benign_mix", 1)[0])
    if frame[12:14] == b"\x08\x00":
        assert frames.checksum(frame[14:34]) == 0


def test_unknown_protocols_still_make_a_frame() -> None:
    from src.packet_info import PacketInfo

    frame = frames.encode(PacketInfo(timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="GRE",
                                     length=100, ip_version=4))
    parsed = parse_packet(decode_frame(frame, 1.0))
    assert parsed is not None and parsed.protocol == "IP" and len(frame) == 100
