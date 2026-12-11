"""IPv6 parsing in src/sniffer.py, with packets crafted in memory by Scapy
(no capture, no privileges, no network). Packets are rebuilt from their
bytes so Scapy dissects them the way it would a captured frame."""

from __future__ import annotations

import logging

import pytest

scapy = pytest.importorskip("scapy.all")

from scapy.layers.dhcp6 import DUID_LL, DHCP6_Advertise, DHCP6_Reply, DHCP6_Solicit, DHCP6OptServerId  # noqa: E402
from scapy.layers.dns import DNS, DNSQR  # noqa: E402
from scapy.layers.inet import TCP, UDP  # noqa: E402
from scapy.layers.inet6 import (  # noqa: E402
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
)
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from src import sniffer  # noqa: E402
from src.sniffer import default_bpf_filter, parse_packet  # noqa: E402

SRC = "2606:4700:1:2::9"
DST = "2a00:1450:4001::200e"


def frame(layers: object) -> Ether:
    """Ethernet + layers, rebuilt from bytes like a captured frame."""
    built = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb") / layers  # type: ignore[operator]
    return Ether(bytes(built))


def test_tcp_over_ipv6() -> None:
    info = parse_packet(frame(IPv6(src=SRC, dst=DST, hlim=57, fl=0x12345) / TCP(sport=40000, dport=22, flags="S")))
    assert info is not None
    assert info.ip_version == 6
    assert (info.src_ip, info.dst_ip) == (SRC, DST)
    assert (info.protocol, info.src_port, info.dst_port, info.is_syn) == ("TCP", 40000, 22, True)
    assert info.hop_limit == 57
    assert info.flow_label == 0x12345
    assert info.ipv6_extension_headers is None
    assert info.is_fragment is None
    # IPv4-only and inapplicable fields stay None
    assert info.icmp_type is None and info.dhcp_message_type is None and info.ndp_target is None


def test_addresses_are_canonical() -> None:
    info = parse_packet(frame(IPv6(src="2606:4700:0001:0002:0000:0000:0000:0009", dst=DST) / UDP(dport=9)))
    assert info is not None
    assert info.src_ip == "2606:4700:1:2::9"


def test_ip_length_counts_payload_plus_the_fixed_header() -> None:
    pkt = frame(IPv6(src=SRC, dst=DST) / UDP(sport=1, dport=2) / Raw(b"x" * 100))
    info = parse_packet(pkt)
    assert info is not None
    assert info.ip_length == 8 + 100 + 40
    assert info.length == len(pkt)


def test_ipv4_packets_report_version_4_and_no_ipv6_fields() -> None:
    from scapy.layers.inet import IP

    info = parse_packet(frame(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80)))
    assert info is not None
    assert info.ip_version == 4
    assert info.hop_limit is None and info.ipv6_extension_headers is None


def test_extension_header_chain_is_walked_to_the_upper_layer() -> None:
    pkt = frame(
        IPv6(src=SRC, dst=DST) / IPv6ExtHdrHopByHop() / IPv6ExtHdrRouting() / IPv6ExtHdrDestOpt()
        / TCP(sport=1, dport=443, flags="S")
    )
    info = parse_packet(pkt)
    assert info is not None
    assert info.ipv6_extension_headers == ("hop-by-hop", "routing", "destination-options")
    assert (info.protocol, info.dst_port) == ("TCP", 443)


def test_first_fragment_keeps_its_transport_header() -> None:
    info = parse_packet(frame(IPv6(src=SRC, dst=DST) / IPv6ExtHdrFragment(offset=0, m=1, id=7) / TCP(dport=80)))
    assert info is not None
    assert info.is_fragment is True
    assert info.ipv6_extension_headers == ("fragment",)
    assert (info.protocol, info.dst_port) == ("TCP", 80)


def test_later_fragment_has_no_transport_header() -> None:
    later = IPv6ExtHdrFragment(offset=100, m=0, id=7, nh=6)
    info = parse_packet(frame(IPv6(src=SRC, dst=DST) / later / Raw(b"y" * 32)))
    assert info is not None
    assert info.is_fragment is True
    assert info.protocol == "IPv6"
    assert info.dst_port is None


def test_extension_header_depth_limit_skips_the_packet(caplog: pytest.LogCaptureFixture) -> None:
    layers = IPv6(src=SRC, dst=DST)
    for _ in range(sniffer.MAX_IPV6_EXTENSION_HEADERS + 1):
        layers = layers / IPv6ExtHdrDestOpt()
    with caplog.at_level(logging.DEBUG, logger="netsentry.sniffer"):
        assert parse_packet(frame(layers / TCP(dport=80))) is None
    assert "too many extension headers" in caplog.text


def test_extension_headers_at_the_depth_limit_are_accepted() -> None:
    layers = IPv6(src=SRC, dst=DST)
    for _ in range(sniffer.MAX_IPV6_EXTENSION_HEADERS):
        layers = layers / IPv6ExtHdrDestOpt()
    info = parse_packet(frame(layers / TCP(dport=80)))
    assert info is not None
    assert len(info.ipv6_extension_headers or ()) == sniffer.MAX_IPV6_EXTENSION_HEADERS


def test_extension_header_byte_limit_skips_the_packet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sniffer, "MAX_IPV6_EXTENSION_BYTES", 16)
    pkt = frame(IPv6(src=SRC, dst=DST) / IPv6ExtHdrDestOpt() / IPv6ExtHdrDestOpt() / IPv6ExtHdrDestOpt() / TCP())
    assert parse_packet(pkt) is None


def test_truncated_ipv6_packet_is_skipped(caplog: pytest.LogCaptureFixture) -> None:
    full = bytes(frame(IPv6(src=SRC, dst=DST) / TCP() / Raw(b"z" * 40)))
    with caplog.at_level(logging.DEBUG, logger="netsentry.sniffer"):
        assert parse_packet(Ether(full[:70])) is None
    assert "truncated IPv6" in caplog.text


def test_ipv6_header_cut_short_never_crashes() -> None:
    full = bytes(frame(IPv6(src=SRC, dst=DST) / TCP()))
    info = parse_packet(Ether(full[:30]))
    assert info is not None
    assert info.src_ip is None and info.ip_version is None


def test_malformed_layer_is_skipped_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object) -> None:
        raise RuntimeError("garbled")

    monkeypatch.setattr(sniffer, "_parse_tcp", boom)
    assert parse_packet(frame(IPv6(src=SRC, dst=DST) / TCP())) is None


def test_icmpv6_echo_request() -> None:
    info = parse_packet(frame(IPv6(src=SRC, dst=DST) / ICMPv6EchoRequest(id=1, seq=1)))
    assert info is not None
    assert (info.protocol, info.icmp_type, info.icmp_code) == ("ICMPv6", 128, 0)


def test_icmpv6_behind_an_extension_header() -> None:
    info = parse_packet(frame(IPv6(src=SRC, dst=DST) / IPv6ExtHdrHopByHop() / ICMPv6EchoRequest()))
    assert info is not None
    assert (info.protocol, info.icmp_type) == ("ICMPv6", 128)


def test_neighbor_solicitation() -> None:
    pkt = frame(
        IPv6(src="fe80::1", dst="ff02::1:ff00:2") / ICMPv6ND_NS(tgt="fe80::2")
        / ICMPv6NDOptSrcLLAddr(lladdr="AA:BB:CC:00:00:01")
    )
    info = parse_packet(pkt)
    assert info is not None
    assert (info.protocol, info.icmp_type) == ("ICMPv6", 135)
    assert info.ndp_target == "fe80::2"
    assert info.ndp_lladdr == "aa:bb:cc:00:00:01"
    assert info.ndp_override is None


def test_duplicate_address_detection_probe() -> None:
    info = parse_packet(frame(IPv6(src="::", dst="ff02::1:ff00:2") / ICMPv6ND_NS(tgt="fe80::2")))
    assert info is not None
    assert info.src_ip == "::"
    assert info.ndp_target == "fe80::2"
    assert info.ndp_lladdr is None


def test_neighbor_advertisement_flags_and_target_lladdr() -> None:
    pkt = frame(
        IPv6(src="fe80::2", dst="ff02::1") / ICMPv6ND_NA(tgt="fe80::2", R=0, S=0, O=1)
        / ICMPv6NDOptDstLLAddr(lladdr="aa:bb:cc:00:00:02")
    )
    info = parse_packet(pkt)
    assert info is not None
    assert info.icmp_type == 136
    assert info.ndp_target == "fe80::2"
    assert info.ndp_lladdr == "aa:bb:cc:00:00:02"
    assert (info.ndp_override, info.ndp_solicited) == (True, False)


def test_router_advertisement_fields() -> None:
    pkt = frame(
        IPv6(src="fe80::1", dst="ff02::1")
        / ICMPv6ND_RA(routerlifetime=1800, M=1, O=0)
        / ICMPv6NDOptSrcLLAddr(lladdr="aa:bb:cc:00:00:01")
        / ICMPv6NDOptPrefixInfo(prefix="2001:db8:1::", prefixlen=64)
        / ICMPv6NDOptPrefixInfo(prefix="2001:db8:2::", prefixlen=64)
    )
    info = parse_packet(pkt)
    assert info is not None
    assert info.icmp_type == 134
    assert info.ra_router_lifetime == 1800
    assert (info.ra_managed, info.ra_other) == (True, False)
    assert info.ra_prefixes == ("2001:db8:1::/64", "2001:db8:2::/64")
    # the source link-layer option, not the prefix option that follows it
    assert info.ndp_lladdr == "aa:bb:cc:00:00:01"


def test_router_advertisement_without_options() -> None:
    info = parse_packet(frame(IPv6(src="fe80::1", dst="ff02::1") / ICMPv6ND_RA(routerlifetime=0)))
    assert info is not None
    assert info.ra_router_lifetime == 0
    assert info.ra_prefixes == ()
    assert info.ndp_lladdr is None


def test_dhcpv6_advertise_with_server_identifier() -> None:
    duid = DUID_LL(lladdr="aa:bb:cc:00:00:07")
    udp = IPv6(src="fe80::7", dst="fe80::9") / UDP(sport=547, dport=546)
    pkt = frame(udp / DHCP6_Advertise() / DHCP6OptServerId(duid=duid))
    info = parse_packet(pkt)
    assert info is not None
    assert (info.protocol, info.dhcpv6_message_type) == ("UDP", "ADVERTISE")
    assert info.dhcpv6_server_id == bytes(duid).hex()


def test_dhcpv6_reply_and_solicit() -> None:
    reply = parse_packet(frame(IPv6(src="fe80::7", dst="fe80::9") / UDP(sport=547, dport=546) / DHCP6_Reply()))
    solicit = parse_packet(frame(IPv6(src="fe80::9", dst="ff02::1:2") / UDP(sport=546, dport=547) / DHCP6_Solicit()))
    assert reply is not None and reply.dhcpv6_message_type == "REPLY"
    assert reply.dhcpv6_server_id is None
    assert solicit is not None and solicit.dhcpv6_message_type == "SOLICIT"


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff\x00\x00\x00",  # unknown message type
        b"\x02\x00\x00\x00\x00\x02\x00\x20\x00\x01",  # server id claims 32 bytes, has 2
        b"\x02\x00",  # cut inside the transaction id
    ],
)
def test_garbled_dhcpv6_never_raises(payload: bytes) -> None:
    udp = IPv6(src="fe80::7", dst="fe80::9") / UDP(sport=547, dport=546)
    info = parse_packet(frame(udp / Raw(payload) if payload else udp))
    assert info is not None
    assert info.dhcpv6_server_id is None


def test_dns_query_over_ipv6() -> None:
    query = DNS(rd=1, qd=DNSQR(qname="example.com", qtype="AAAA"))
    pkt = frame(IPv6(src=SRC, dst=DST) / UDP(sport=5353, dport=53) / query)
    info = parse_packet(pkt)
    assert info is not None
    assert (info.dns_qname, info.dns_qtype) == ("example.com", "AAAA")


def test_tls_client_hello_over_ipv6_gets_a_ja3() -> None:
    from tests.test_tls_anomaly import _client_hello_body, _extension, _handshake_record

    extensions = _extension(0x000A, b"\x00\x02\x00\x1d")
    record = _handshake_record(0x01, _client_hello_body(0x0303, [0x1301, 0x1302], extensions))
    pkt = frame(IPv6(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="PA") / Raw(record))
    info = parse_packet(pkt)
    assert info is not None
    assert info.tls_ja3 is not None


def test_default_bpf_filter_includes_ip6_only_when_enabled() -> None:
    assert default_bpf_filter(True) == "ip or ip6 or arp"
    assert default_bpf_filter(False) == "ip or arp"
