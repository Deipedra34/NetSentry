"""Raw Ethernet frames for generated packets, built with struct.

The sniffer parsing benchmark needs the bytes a capture would deliver, so
this encodes a PacketInfo as the frame it describes: ARP; IPv4 or IPv6
with TCP, UDP, ICMP or ICMPv6 (echo, Neighbor Solicitation and
Advertisement, Router Advertisement); DNS queries; TLS ClientHellos.
Kinds it doesn't encode (DHCP, DHCPv6, TLS certificates) become plain UDP
or TCP of the same size. Frames are padded to the packet's length.

Nothing here imports Scapy: src/sniffer.py's decode_frame() dissects the
frames, so the sniffer stays the only module that does.
"""

from __future__ import annotations

import hashlib
import ipaddress
import struct
from typing import Optional

from src.packet_info import PacketInfo

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58
DEFAULT_SRC_MAC = "02:00:00:00:aa:01"
DEFAULT_DST_MAC = "02:00:00:00:aa:02"
DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "HTTPS": 65, "NULL": 10}
_TCP_FLAG_BITS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20, "E": 0x40, "C": 0x80}


def mac_bytes(value: Optional[str]) -> bytes:
    return bytes(int(part, 16) for part in (value or DEFAULT_SRC_MAC).split(":"))


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def dns_query(qname: str, qtype: str, query_id: int = 0x1234) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in qname.split(".") if label)
    return struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(
        "!HH", DNS_TYPES.get(qtype, 1), 1
    )


def client_hello(seed: str) -> bytes:
    """A well-formed TLS 1.2 ClientHello record; seed picks its cipher list,
    so different seeds give different JA3 fingerprints."""
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    ciphers = [0xC02B, 0xC02F, 0xC030, 0x009E] + [0x0001 + byte for byte in digest[:6]]
    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    groups = struct.pack("!HHHH", 6, 0x001D, 0x0017, 0x0018)
    extensions = (
        struct.pack("!HH", 10, len(groups)) + groups
        + struct.pack("!HHB", 11, 2, 1) + b"\0"
    )
    body = (
        b"\x03\x03" + digest + b"\0"  # version, random (32 bytes), empty session id
        + struct.pack("!H", len(cipher_bytes)) + cipher_bytes
        + b"\x01\x00"  # one compression method: null
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _tcp_header(packet: PacketInfo) -> bytes:
    flags = 0
    for letter in packet.tcp_flags or "":
        flags |= _TCP_FLAG_BITS.get(letter, 0)
    return struct.pack("!HHIIBBHHH", packet.src_port or 0, packet.dst_port or 0, 1, 1 if flags & 0x10 else 0,
                       5 << 4, flags, 64240, 0, 0)


def _icmpv6_body(packet: PacketInfo) -> bytes:
    kind = packet.icmp_type or 0
    if kind == 135:
        target = ipaddress.IPv6Address(packet.ndp_target or "::").packed
        option = b"\x01\x01" + mac_bytes(packet.ndp_lladdr) if packet.ndp_lladdr else b""
        return b"\0\0\0\0" + target + option
    if kind == 136:
        flags = (0x40000000 if packet.ndp_solicited else 0) | (0x20000000 if packet.ndp_override else 0)
        target = ipaddress.IPv6Address(packet.ndp_target or "::").packed
        option = b"\x02\x01" + mac_bytes(packet.ndp_lladdr) if packet.ndp_lladdr else b""
        return struct.pack("!I", flags) + target + option
    if kind == 134:
        flags = (0x80 if packet.ra_managed else 0) | (0x40 if packet.ra_other else 0)
        body = struct.pack("!BBHII", 64, flags, packet.ra_router_lifetime or 0, 0, 0)
        for prefix in packet.ra_prefixes or ():
            network = ipaddress.IPv6Network(prefix)
            body += struct.pack("!BBBBIII", 3, 4, network.prefixlen, 0xC0, 2592000, 604800, 0)
            body += network.network_address.packed
        if packet.ndp_lladdr:
            body += b"\x01\x01" + mac_bytes(packet.ndp_lladdr)
        return body
    return struct.pack("!HH", 1, 1)  # echo identifier and sequence


def _transport(packet: PacketInfo) -> tuple[int, bytes]:
    """(IP protocol number, transport header and payload)."""
    if packet.protocol == "TCP":
        payload = client_hello(packet.tls_ja3) if packet.tls_ja3 else b""
        return PROTO_TCP, _tcp_header(packet) + payload
    if packet.protocol == "UDP":
        payload = dns_query(packet.dns_qname, packet.dns_qtype or "A") if packet.dns_qname else b""
        header = struct.pack("!HHHH", packet.src_port or 0, packet.dst_port or 0, 8 + len(payload), 0)
        return PROTO_UDP, header + payload
    if packet.protocol == "ICMP":
        header = struct.pack("!BBHHH", packet.icmp_type or 0, packet.icmp_code or 0, 0, 1, 1)
        return PROTO_ICMP, header
    if packet.protocol == "ICMPv6":
        header = struct.pack("!BBH", packet.icmp_type or 0, packet.icmp_code or 0, 0)
        return PROTO_ICMPV6, header + _icmpv6_body(packet)
    return 255, b""


def _fix_udp_length(proto: int, segment: bytes) -> bytes:
    if proto != PROTO_UDP:
        return segment
    return segment[:4] + struct.pack("!H", len(segment)) + segment[6:]


def encode(packet: PacketInfo) -> bytes:
    """The Ethernet frame packet describes, padded to packet.length."""
    src_mac = mac_bytes(packet.src_mac or DEFAULT_SRC_MAC)
    dst_mac = mac_bytes(packet.dst_mac if packet.dst_mac and not packet.is_arp else DEFAULT_DST_MAC)
    if packet.is_arp:
        body = struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, packet.arp_op or 1)
        body += src_mac + ipaddress.IPv4Address(packet.src_ip or "0.0.0.0").packed  # nosec B104 - a value
        body += b"\0" * 6 + ipaddress.IPv4Address(packet.dst_ip or "0.0.0.0").packed  # nosec B104 - a value
        frame = b"\xff" * 6 + src_mac + struct.pack("!H", ETHERTYPE_ARP) + body
        return frame.ljust(max(packet.length, 60), b"\0")
    proto, segment = _transport(packet)
    if packet.ip_version == 6:
        header_size = 14 + 40
        segment = _fix_udp_length(proto, segment.ljust(max(packet.length - header_size, len(segment)), b"\0"))
        ip = struct.pack("!IHBB", (6 << 28) | (packet.flow_label or 0), len(segment), proto, packet.hop_limit or 64)
        ip += ipaddress.IPv6Address(packet.src_ip or "::").packed + ipaddress.IPv6Address(packet.dst_ip or "::").packed
        return dst_mac + src_mac + struct.pack("!H", ETHERTYPE_IPV6) + ip + segment
    header_size = 14 + 20
    segment = _fix_udp_length(proto, segment.ljust(max(packet.length - header_size, len(segment)), b"\0"))
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 1, 0x4000, 64, proto, 0,
                         ipaddress.IPv4Address(packet.src_ip or "0.0.0.0").packed,  # nosec B104 - a value
                         ipaddress.IPv4Address(packet.dst_ip or "0.0.0.0").packed)  # nosec B104 - a value
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return dst_mac + src_mac + struct.pack("!H", ETHERTYPE_IPV4) + header + segment
