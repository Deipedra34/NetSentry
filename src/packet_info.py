"""Plain representation of a packet, no scapy involved.

Detectors never see raw scapy objects -- sniffer.py converts them into
PacketInfo first. Mostly did this so detector unit tests can just construct
plain dataclasses instead of needing an actual capture running (or root),
plus it decouples the detectors from whatever capture library we're using
under the hood.

The one exception is `raw_packet`: it optionally carries the original Scapy
packet object through for src/pcap_export.py, which needs real packets (not
just their parsed fields) to write .pcap files. Detectors themselves ignore
it entirely, so nothing else in the codebase ends up depending on Scapy.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional, Tuple


@dataclass(frozen=True)
class InterfaceInfo:
    """One capture interface: its name, and the networks it is directly
    attached to in CIDR notation (none when they can't be determined)."""

    name: str
    networks: Tuple[str, ...] = ()


@dataclass
class PacketInfo:
    """Just the fields the detectors actually need out of a packet.

    Most of these are Optional because not every packet has every layer --
    an ARP frame won't have ports, plain IP without TCP/UDP won't have
    tcp_flags, etc. timestamp is unix epoch (float), length is total bytes.
    arp_op is 1 for request (who-has) and 2 for reply (is-at), only set when
    is_arp is True.
    """

    timestamp: float
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    protocol: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None
    # ICMP type/code, only set when protocol == "ICMP" -- e.g. type 8 is an
    # echo request (ping), 0 an echo reply, 3 destination unreachable
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    is_arp: bool = False
    arp_op: Optional[int] = None
    # DNS query fields, only set for DNS query packets (qr == 0) -- see
    # sniffer.py. dns_qname is the queried domain (e.g. "www.example.com"),
    # dns_qtype the record type as a string (e.g. "A", "TXT", "CNAME").
    dns_qname: Optional[str] = None
    dns_qtype: Optional[str] = None
    # True for a DNS response, False for a query, None without DNS
    dns_is_response: Optional[bool] = None
    # TLS handshake fields, only set for packets carrying a parseable
    # ClientHello or Certificate message -- see src/tls_parser.py and
    # sniffer.py. tls_ja3 is the client's JA3 fingerprint (MD5 hex string);
    # the tls_cert_* fields describe the server's leaf certificate.
    tls_ja3: Optional[str] = None
    tls_cert_subject: Optional[str] = None
    tls_cert_issuer: Optional[str] = None
    tls_cert_not_before: Optional[datetime] = None
    tls_cert_not_after: Optional[datetime] = None
    # DHCP fields, only set for well-formed DHCP packets on UDP 67/68 -- see
    # sniffer.py. dhcp_message_type is option 53 as an uppercase name (e.g.
    # "DISCOVER", "OFFER", "REQUEST", "ACK", "NAK"), dhcp_chaddr the client
    # hardware address from the BOOTP header, dhcp_server_id option 54 (the
    # server's IP) when present. The Ethernet source MAC is src_mac as usual.
    dhcp_message_type: Optional[str] = None
    dhcp_chaddr: Optional[str] = None
    dhcp_server_id: Optional[str] = None
    # the address the server gives the client ("your IP address" in the
    # BOOTP header), None when it is 0.0.0.0
    dhcp_yiaddr: Optional[str] = None
    # option 12, what the client calls itself, as it was sent apart from
    # undecodable bytes: treat it as hostile text
    dhcp_hostname: Optional[str] = None
    # option 60, the kind of DHCP client ("MSFT 5.0"); just as untrusted
    dhcp_vendor_class: Optional[str] = None
    length: int = 0
    # the IP packet's length without Ethernet framing, when there is one --
    # see sniffer.py: the IPv4 total length field (header + payload), or for
    # IPv6 the payload length plus the 40-byte fixed header, so both count
    # the same way. Detectors that measure data volume prefer it over
    # `length`, falling back to `length` when it's missing (non-IP,
    # hand-built test packets) or 0 (some capture offloads leave it unset
    # on large segments)
    ip_length: Optional[int] = None
    # 4 or 6 for IP packets (None for ARP and anything without an IP header)
    ip_version: Optional[int] = None
    # IPv6-only fields, None for IPv4 -- see sniffer.py. ICMPv6 packets use
    # protocol "ICMPv6" with icmp_type / icmp_code above (128 is an echo
    # request, 134 a Router Advertisement, 135/136 Neighbor Solicitation /
    # Advertisement). hop_limit and flow_label come from the IPv6 header,
    # ipv6_extension_headers names the extension headers in order (e.g.
    # ("hop-by-hop", "fragment")), and is_fragment is True when there's a
    # fragment header.
    hop_limit: Optional[int] = None
    flow_label: Optional[int] = None
    ipv6_extension_headers: Optional[Tuple[str, ...]] = None
    is_fragment: Optional[bool] = None
    # Neighbor Solicitation / Advertisement: the target address, the
    # link-layer address option (source for NS/RA, target for NA), and the
    # NA override / solicited flags
    ndp_target: Optional[str] = None
    ndp_lladdr: Optional[str] = None
    # the source link-layer address option alone; ndp_lladdr may be either
    ndp_source_lladdr: Optional[str] = None
    ndp_override: Optional[bool] = None
    ndp_solicited: Optional[bool] = None
    # Router Advertisement: router lifetime in seconds (0 = "not a default
    # router"), advertised prefixes ("2001:db8:1::/64"), managed / other
    # configuration flags. The router's MAC is ndp_lladdr or src_mac.
    ra_router_lifetime: Optional[int] = None
    ra_prefixes: Optional[Tuple[str, ...]] = None
    ra_managed: Optional[bool] = None
    ra_other: Optional[bool] = None
    # DHCPv6 (UDP 546/547): message type as an uppercase name ("SOLICIT",
    # "ADVERTISE", "REQUEST", "REPLY", ...) and the server identifier option
    # (the server's DUID as lower-case hex), when present
    dhcpv6_message_type: Optional[str] = None
    dhcpv6_server_id: Optional[str] = None
    # For the device inventory (src/assets/), see sniffer.py. eth_src is the
    # Ethernet source address of the frame: unlike src_mac it is never the
    # address an ARP payload claims.
    eth_src: Optional[str] = None
    # the 802.1Q VLAN id (1-4094) of a tagged frame; of the outer tag when
    # there are two
    vlan_id: Optional[int] = None
    # the IPv4 TTL or IPv6 hop limit as it arrived
    ttl: Optional[int] = None
    # only set for the two handshake packets that carry SYN: the window, and
    # the short names of the TCP options in order ("mss", "nop", "ws", "sok",
    # "ts", "eol", "other")
    tcp_window: Optional[int] = None
    tcp_options: Optional[Tuple[str, ...]] = None
    # original Scapy packet object, if this PacketInfo came from a live
    # capture (sniffer.py sets it) -- None for hand-built test packets
    raw_packet: Optional[Any] = None
    # name of the interface this packet was captured on, when known (set by
    # sniffer.py when capturing on multiple interfaces at once). Purely
    # informational for logging/debugging -- detectors don't depend on it.
    interface: Optional[str] = None

    @property
    def is_syn(self) -> bool:
        """true if SYN flag is set and ACK isn't -- i.e. a connection attempt,
        not part of the handshake response"""
        return self.tcp_flags is not None and "S" in self.tcp_flags and "A" not in self.tcp_flags
