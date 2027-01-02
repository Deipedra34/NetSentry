"""Live capture + turning raw scapy packets into PacketInfo objects.

This is the only file that imports scapy directly (on purpose). Keeping it
isolated here means the rest of the codebase, and all the detector tests,
don't need scapy actually working / root privileges just to run.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from src import tls_parser
from src.addresses import canonical
from src.packet_info import InterfaceInfo, PacketInfo

logger = logging.getLogger("netsentry.sniffer")


# a DHCP option holds at most 255 bytes
MAX_DHCP_TEXT_BYTES = 255


def _dhcp_text(value: Any) -> Optional[str]:
    """A text option as a string, None when it is empty or not text."""
    if isinstance(value, bytes):
        value = value[:MAX_DHCP_TEXT_BYTES].decode("utf-8", "replace")
    return value[:MAX_DHCP_TEXT_BYTES] or None if isinstance(value, str) else None


def _parse_dhcp(packet: Any, info: PacketInfo) -> None:
    """Fills info's dhcp_* fields from a BOOTP/DHCP packet (UDP 67/68).

    Truncated or malformed packets (no BOOTP header, a bad hardware address
    length, missing or garbled options) just leave the fields None, with a
    debug log -- this never raises, so one bad packet can't affect capture.
    """
    from scapy.layers.dhcp import BOOTP, DHCP, DHCPTypes

    try:
        if BOOTP not in packet or DHCP not in packet:
            logger.debug("Skipping truncated/non-DHCP packet on UDP 67/68 from %s", info.src_mac)
            return
        bootp = packet[BOOTP]
        hlen = int(bootp.hlen)
        chaddr = bytes(bootp.chaddr or b"")
        if not 1 <= hlen <= len(chaddr):
            logger.debug("Skipping DHCP packet with bad hardware address length %d", hlen)
            return

        yiaddr = canonical(bootp.yiaddr)
        if yiaddr == "0.0.0.0":  # nosec B104 - a value compared, nothing is bound
            yiaddr = None

        message_type: Optional[str] = None
        server_id: Optional[str] = None
        hostname: Optional[str] = None
        vendor_class: Optional[str] = None
        for option in packet[DHCP].options:
            # garbled options come through as raw bytes instead of tuples
            if not isinstance(option, tuple) or len(option) < 2:
                continue
            name, value = option[0], option[1]
            if name == "message-type":
                message_type = str(DHCPTypes.get(value, value)).upper()
            elif name == "server_id":
                server_id = str(value)
            elif name == "hostname":
                hostname = _dhcp_text(value)
            elif name == "vendor_class_id":
                vendor_class = _dhcp_text(value)
        if message_type is None:
            logger.debug("Skipping DHCP packet without a message type option")
            return
    except Exception:  # noqa: BLE001 - malformed DHCP must never take down capture
        logger.debug("Skipping malformed DHCP packet", exc_info=True)
        return

    info.dhcp_message_type = message_type
    info.dhcp_chaddr = ":".join(f"{b:02x}" for b in chaddr[:hlen])
    info.dhcp_server_id = server_id
    info.dhcp_yiaddr = yiaddr
    info.dhcp_hostname = hostname
    info.dhcp_vendor_class = vendor_class


# Scapy's option names -> the short ones p0f and nmap also use
_TCP_OPTION_NAMES = {"MSS": "mss", "NOP": "nop", "WScale": "ws", "SAckOK": "sok", "Timestamp": "ts", "EOL": "eol"}
# a TCP header has room for 40 bytes of options
MAX_TCP_OPTIONS = 40


def _parse_syn(tcp: Any, info: PacketInfo) -> None:
    """Fills info's window and option order from a SYN or SYN-ACK. Garbled
    options leave both None, with a debug log."""
    try:
        window = int(tcp.window)
        names = [_TCP_OPTION_NAMES.get(option[0], "other") for option in tcp.options[:MAX_TCP_OPTIONS]]
    except Exception:  # noqa: BLE001 - malformed options must never take down capture
        logger.debug("Skipping malformed TCP options from %s", info.src_ip, exc_info=True)
        return
    info.tcp_window = window
    info.tcp_options = tuple(names)


def _parse_tcp(tcp: Any, info: PacketInfo) -> None:
    """Fills info's TCP fields (and the TLS handshake fields, when the
    segment carries a ClientHello or Certificate) from a Scapy TCP layer."""
    info.protocol = "TCP"
    info.src_port = int(tcp.sport)
    info.dst_port = int(tcp.dport)
    info.tcp_flags = str(tcp.flags)
    if "S" in info.tcp_flags:
        _parse_syn(tcp, info)

    # Cheap pre-check (TLS record content type is always the first
    # byte) so plain TCP traffic doesn't pay for handshake parsing.
    payload = bytes(tcp.payload)
    if payload[:1] == b"\x16":
        info.tls_ja3 = tls_parser.parse_client_hello(payload)
        if info.tls_ja3 is None:
            cert_info = tls_parser.parse_certificate(payload)
            if cert_info is not None:
                info.tls_cert_subject = cert_info.subject
                info.tls_cert_issuer = cert_info.issuer
                info.tls_cert_not_before = cert_info.not_before
                info.tls_cert_not_after = cert_info.not_after


def _parse_dns(packet: Any, info: PacketInfo) -> None:
    """Pulls the queried name/type out of DNS *queries* (qr == 0) so the
    DNS tunnel detector can inspect them without re-parsing raw packets."""
    from scapy.layers.dns import DNS, dnsqtypes

    if DNS not in packet:
        return
    dns = packet[DNS]
    info.dns_is_response = bool(getattr(dns, "qr", 0))
    question = dns.qd
    # dns.qd is a list on modern Scapy, a chained packet on older ones
    if isinstance(question, list):
        question = question[0] if question else None
    if int(getattr(dns, "qr", 0) or 0) == 0 and question is not None:
        qname = getattr(question, "qname", b"") or b""
        if isinstance(qname, bytes):
            qname = qname.decode("utf-8", "replace")
        info.dns_qname = qname.rstrip(".") or None
        info.dns_qtype = dnsqtypes.get(int(question.qtype), str(question.qtype))


# IPv6 extension headers are walked one by one to find the upper-layer
# protocol. A crafted packet can chain them endlessly, so the walk stops
# (and the packet is skipped) past this many headers or this many bytes.
MAX_IPV6_EXTENSION_HEADERS = 8
MAX_IPV6_EXTENSION_BYTES = 1024
# extension header protocol numbers -> the short names PacketInfo lists
_IPV6_EXTENSION_HEADERS = {
    0: "hop-by-hop",
    43: "routing",
    44: "fragment",
    50: "esp",
    51: "auth",
    60: "destination-options",
    135: "mobility",
    139: "hip",
    140: "shim6",
}
_ICMPV6 = 58
# ICMPv6 Neighbor Discovery message types
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ROUTER_ADVERTISEMENT = 134
ICMPV6_NEIGHBOR_SOLICITATION = 135
ICMPV6_NEIGHBOR_ADVERTISEMENT = 136
_DHCPV6_PORTS = {546, 547}
DHCPV6_MESSAGE_TYPES = {
    1: "SOLICIT",
    2: "ADVERTISE",
    3: "REQUEST",
    4: "CONFIRM",
    5: "RENEW",
    6: "REBIND",
    7: "REPLY",
    8: "RELEASE",
    9: "DECLINE",
    10: "RECONFIGURE",
    11: "INFORMATION-REQUEST",
    12: "RELAY-FORW",
    13: "RELAY-REPL",
}
_DHCPV6_OPTION_SERVER_ID = 2
# a DUID is at most 128 bytes (RFC 8415 11.1)
_MAX_DUID_BYTES = 130


def _extension_header_length(header: Any, protocol: int) -> int:
    """Bytes one extension header takes: 8 for a fragment header, (len + 2)
    * 4 for an authentication header, (len + 1) * 8 for the rest."""
    if protocol == 44:
        return 8
    length = int(getattr(header, "len", 0) or 0)
    if protocol == 51:
        return (length + 2) * 4
    return (length + 1) * 8


def _parse_dhcpv6(payload: bytes, info: PacketInfo) -> None:
    """Fills info's dhcpv6_* fields from a UDP payload on port 546/547:
    the message type (first byte) and the server identifier option, read
    with bounds checks so a truncated or garbled message just leaves the
    fields None. Relay messages carry no server identifier at this level."""
    if not payload:
        return
    message_type = DHCPV6_MESSAGE_TYPES.get(payload[0])
    if message_type is None:
        logger.debug("Skipping DHCPv6 packet with unknown message type %d", payload[0])
        return
    info.dhcpv6_message_type = message_type
    if message_type in ("RELAY-FORW", "RELAY-REPL"):
        return
    offset = 4  # message type + transaction ID
    while offset + 4 <= len(payload):
        code = int.from_bytes(payload[offset:offset + 2], "big")
        length = int.from_bytes(payload[offset + 2:offset + 4], "big")
        value = payload[offset + 4:offset + 4 + length]
        if len(value) < length:
            logger.debug("Skipping truncated DHCPv6 option %d", code)
            return
        if code == _DHCPV6_OPTION_SERVER_ID and 0 < length <= _MAX_DUID_BYTES:
            info.dhcpv6_server_id = value.hex()
            return
        offset += 4 + length


def _parse_ndp(icmp: Any, info: PacketInfo) -> None:
    """Fills info's ndp_* / ra_* fields from a Neighbor Solicitation,
    Neighbor Advertisement or Router Advertisement layer and its options.
    Options are matched by class: Scapy's attribute lookup falls through to
    later layers, so getattr on the wrong option would read another one."""
    from scapy.layers.inet6 import (
        ICMPv6ND_NA,
        ICMPv6ND_NS,
        ICMPv6ND_RA,
        ICMPv6NDOptDstLLAddr,
        ICMPv6NDOptPrefixInfo,
        ICMPv6NDOptSrcLLAddr,
    )

    if isinstance(icmp, (ICMPv6ND_NS, ICMPv6ND_NA)):
        info.ndp_target = canonical(icmp.tgt)
    if isinstance(icmp, ICMPv6ND_NA):
        info.ndp_override = bool(icmp.O)
        info.ndp_solicited = bool(icmp.S)
    if isinstance(icmp, ICMPv6ND_RA):
        info.ra_router_lifetime = int(icmp.routerlifetime)
        info.ra_managed = bool(icmp.M)
        info.ra_other = bool(icmp.O)

    prefixes: List[str] = []
    option = icmp.payload
    for _ in range(64):  # a frame can't hold more options than this
        if option is None or not option.fields_desc:
            break
        # the target option is a subclass of the source one
        if (
            info.ndp_source_lladdr is None
            and isinstance(option, ICMPv6NDOptSrcLLAddr)
            and not isinstance(option, ICMPv6NDOptDstLLAddr)
        ):
            info.ndp_source_lladdr = str(option.lladdr).lower()
        if isinstance(option, (ICMPv6NDOptSrcLLAddr, ICMPv6NDOptDstLLAddr)) and info.ndp_lladdr is None:
            info.ndp_lladdr = str(option.lladdr).lower()
        elif isinstance(option, ICMPv6NDOptPrefixInfo):
            prefix = canonical(option.prefix)
            length = int(option.prefixlen)
            if prefix is not None and 0 <= length <= 128:
                prefixes.append(f"{prefix}/{length}")
        option = option.payload
    if isinstance(icmp, ICMPv6ND_RA):
        info.ra_prefixes = tuple(prefixes)


def _parse_ipv6(packet: Any, info: PacketInfo) -> Optional[PacketInfo]:
    """Fills info from an IPv6 packet: header fields, the extension header
    chain, then the upper layer (TCP, UDP with DNS and DHCPv6, ICMPv6 with
    Neighbor Discovery). Returns None -- the packet is skipped, with a
    debug log -- when the payload is shorter than the header says or the
    extension header chain is longer than the limits above."""
    from scapy.layers.inet import TCP, UDP
    from scapy.layers.inet6 import IPv6

    ip6 = packet[IPv6]
    try:
        payload_length = int(ip6.plen)
        if len(ip6.payload) < payload_length:
            logger.debug("Skipping truncated IPv6 packet from %s", ip6.src)
            return None
        info.src_ip = canonical(ip6.src)
        info.dst_ip = canonical(ip6.dst)
        info.ip_version = 6
        info.ip_length = payload_length + 40 if payload_length else None
        info.hop_limit = info.ttl = int(ip6.hlim)
        info.flow_label = int(ip6.fl)

        layer = ip6.payload
        protocol = int(ip6.nh)
        names: List[str] = []
        total = 0
        while protocol in _IPV6_EXTENSION_HEADERS and layer is not None and layer.fields_desc:
            if len(names) >= MAX_IPV6_EXTENSION_HEADERS:
                logger.debug("Skipping IPv6 packet from %s with too many extension headers", ip6.src)
                return None
            total += _extension_header_length(layer, protocol)
            if total > MAX_IPV6_EXTENSION_BYTES:
                logger.debug("Skipping IPv6 packet from %s with oversized extension headers", ip6.src)
                return None
            names.append(_IPV6_EXTENSION_HEADERS[protocol])
            if protocol == 44:
                info.is_fragment = True
            if not hasattr(layer, "nh") or protocol == 50:
                # ESP encrypts everything after it
                protocol = -1
                break
            protocol = int(layer.nh)
            layer = layer.payload
        if names:
            info.ipv6_extension_headers = tuple(names)

        if isinstance(layer, TCP):
            _parse_tcp(layer, info)
            _parse_dns(layer, info)
        elif isinstance(layer, UDP):
            info.protocol = "UDP"
            info.src_port = int(layer.sport)
            info.dst_port = int(layer.dport)
            if {info.src_port, info.dst_port} & _DHCPV6_PORTS:
                _parse_dhcpv6(bytes(layer.payload), info)
            _parse_dns(layer, info)
        elif protocol == _ICMPV6 and layer is not None and hasattr(layer, "type"):
            info.protocol = "ICMPv6"
            info.icmp_type = int(layer.type)
            info.icmp_code = int(getattr(layer, "code", 0) or 0)
            if info.icmp_type in (
                ICMPV6_ROUTER_ADVERTISEMENT,
                ICMPV6_NEIGHBOR_SOLICITATION,
                ICMPV6_NEIGHBOR_ADVERTISEMENT,
            ):
                _parse_ndp(layer, info)
        else:
            info.protocol = "IPv6"
    except Exception:  # noqa: BLE001 - a malformed IPv6 packet must never take down capture
        logger.debug("Skipping malformed IPv6 packet", exc_info=True)
        return None
    return info


def parse_packet(packet: Any) -> Optional[PacketInfo]:
    """Converts a raw scapy packet (from sniff()'s prn callback usually) into
    our PacketInfo format. Returns None if packet is empty/None -- shouldn't
    normally happen but better safe.
    """
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Dot1Q, Ether

    if packet is None:
        return None

    timestamp = float(getattr(packet, "time", time.time()))
    info = PacketInfo(timestamp=timestamp, length=len(packet), raw_packet=packet)

    if Ether in packet:
        info.src_mac = info.eth_src = packet[Ether].src
        info.dst_mac = packet[Ether].dst
    if Dot1Q in packet:
        # 0 only carries a priority, it names no VLAN
        info.vlan_id = int(packet[Dot1Q].vlan) or None

    if ARP in packet:
        arp = packet[ARP]
        info.is_arp = True
        info.arp_op = int(arp.op)
        info.protocol = "ARP"
        info.src_ip = arp.psrc
        info.dst_ip = arp.pdst
        info.src_mac = arp.hwsrc
        info.dst_mac = arp.hwdst
        return info

    if IP in packet:
        ip = packet[IP]
        info.src_ip = ip.src
        info.dst_ip = ip.dst
        info.ip_length = ip.len or None
        info.ip_version = 4
        info.ttl = int(ip.ttl)

        if TCP in packet:
            _parse_tcp(packet[TCP], info)
        elif UDP in packet:
            udp = packet[UDP]
            info.protocol = "UDP"
            info.src_port = int(udp.sport)
            info.dst_port = int(udp.dport)
            if {info.src_port, info.dst_port} & {67, 68}:
                _parse_dhcp(packet, info)
        elif ICMP in packet:
            icmp = packet[ICMP]
            info.protocol = "ICMP"
            info.icmp_type = int(icmp.type)
            info.icmp_code = int(icmp.code)
        else:
            info.protocol = "IP"

        _parse_dns(packet, info)
        return info

    if IPv6 in packet:
        return _parse_ipv6(packet, info)

    return info


def decode_frame(data: bytes, timestamp: float) -> Any:
    """Dissects raw Ethernet frame bytes into a Scapy packet stamped with
    timestamp, as a capture would hand it to parse_packet(). For tools
    that have the bytes without a capture (the benchmark suite's frame
    builder and PCAP replay); nothing here opens a socket."""
    # importing the layers parse_packet() reads registers their bindings,
    # so Ether() dissects all the way down to DNS and DHCP
    import scapy.layers.dhcp  # noqa: F401
    import scapy.layers.dns  # noqa: F401
    import scapy.layers.inet  # noqa: F401
    import scapy.layers.inet6  # noqa: F401
    from scapy.layers.l2 import Ether

    packet = Ether(data)
    packet.time = timestamp
    return packet


def list_interfaces() -> List[str]:
    """Names of every interface scapy can see. Raises RuntimeError if scapy
    itself isn't installed (happens if someone skipped requirements.txt)."""
    try:
        from scapy.all import get_if_list
    except ImportError as exc:  # pragma: no cover - exercised only without scapy
        raise RuntimeError(
            "Scapy is not installed. Install project dependencies with "
            "'pip install -r requirements.txt'."
        ) from exc
    return list(get_if_list())


def local_network_addresses() -> Tuple[Set[str], Set[str]]:
    """(this machine's own interface addresses, its default gateway(s)), as
    IP strings -- what manual blocking must never block. Read from scapy's
    routing tables (IPv4 and IPv6), plus whatever the hostname resolves to;
    either source failing just leaves its part out, and both sets come
    back empty if nothing can be determined. Never raises, and never sends
    a packet."""
    addresses: Set[str] = set()
    gateways: Set[str] = set()
    try:
        from scapy.all import conf

        for network, mask, gateway, _iface, address, _metric in conf.route.routes:
            addresses.add(address)
            if network == 0 and mask == 0 and gateway not in ("0.0.0.0", ""):
                gateways.add(gateway)
        for _network, prefix, gateway, _iface, candidates, _metric in conf.route6.routes:
            addresses.update(candidates)
            if prefix == 0 and gateway not in ("::", ""):
                gateways.add(gateway)
    except Exception:  # noqa: BLE001 - scapy missing or no routing info: fall back below
        logger.debug("Could not read scapy's routing tables", exc_info=True)
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addresses.add(str(info[4][0]).split("%")[0])
    except OSError:
        logger.debug("Could not resolve this machine's hostname", exc_info=True)
    return {a for a in addresses if a}, {g for g in gateways if g}


def interface_info(interface: Optional[str] = None) -> InterfaceInfo:
    """The networks an interface is directly attached to, from the routing
    tables Scapy has already read: every route out of it whose network
    contains one of the interface's own addresses. Default, host and
    loopback routes never count. interface None is the one Scapy captures
    on by default. Never raises and never sends a packet; without usable
    data the networks are empty."""
    name = interface or "default"
    networks: Set[str] = set()
    try:
        from scapy.all import conf

        # Windows routes name the device, not the name given on the command line
        names = {interface} if interface else set()
        device = conf.ifaces.dev_from_name(interface) if interface in {i.name for i in conf.ifaces.values()} else (
            None if interface else conf.iface
        )
        names |= {str(getattr(device, attribute, None) or "") for attribute in ("name", "network_name")} - {""}
        if not interface:
            name = str(getattr(device, "name", None) or device or name)
            names.add(name)
        for network, mask, _gateway, route_interface, address, _metric in conf.route.routes:
            if str(route_interface) in names:
                _add_network(networks, network, str(ipaddress.IPv4Address(mask)), [address])
        for start, prefix, _gateway, route_interface, addresses, _metric in conf.route6.routes:
            if str(route_interface) in names:
                _add_network(networks, start, prefix, addresses)
    except Exception:  # noqa: BLE001 - no scapy or no routing data: the networks are unknown
        logger.debug("Could not read the networks of interface %r", interface, exc_info=True)
    return InterfaceInfo(name, tuple(sorted(networks)))


def _add_network(networks: Set[str], start: Union[int, str], length: Union[int, str], addresses: List[str]) -> None:
    """Adds start/length when it is a real subnet and one of addresses, the
    interface's own, lies in it."""
    first = ipaddress.ip_address(start)
    network = ipaddress.ip_network(f"{first}/{length}", strict=False)
    if network.prefixlen in (0, network.max_prefixlen) or network.is_loopback or network.is_multicast:
        return
    own = (ipaddress.ip_address(address.split("%")[0]) for address in addresses)
    if any(address.version == network.version and address in network for address in own):
        networks.add(str(network))


# what's captured by default: IPv4, IPv6 and ARP, or IPv4 and ARP only (the
# 3.3.0 default) with ipv6.enabled off -- see main.py
DEFAULT_BPF_FILTER = "ip or ip6 or arp"
IPV4_ONLY_BPF_FILTER = "ip or arp"


def default_bpf_filter(ipv6_enabled: bool) -> str:
    """The capture filter to use when none is given on the command line."""
    return DEFAULT_BPF_FILTER if ipv6_enabled else IPV4_ONLY_BPF_FILTER


class NetworkSniffer:
    """Captures packets on one or more interfaces and hands them off one by
    one.

    Each packet gets parsed into PacketInfo and passed to whatever handler
    was given at construction time. start() blocks the calling thread until
    stop() gets called from somewhere else (has to be a different thread
    obviously, since this one's stuck waiting on the capture threads).

    Multiple interfaces are captured concurrently, one `threading.Thread`
    per interface (each running its own blocking Scapy `sniff()` loop), all
    feeding the same `packet_handler`. A single bad interface just logs a
    warning and the rest keep going; it's only fatal if every interface
    fails to open.
    """

    # how long to give each interface's sniff() call to fail before we
    # assume it opened fine -- scapy raises immediately (socket open time)
    # for a bad interface name/permission, well before it starts blocking
    # on packets, so this only needs to cover that startup window.
    _OPEN_GRACE_SECONDS = 1.5

    def __init__(
        self,
        interface: Union[str, List[str], None],
        packet_handler: Callable[[PacketInfo], None],
        bpf_filter: Optional[str] = DEFAULT_BPF_FILTER,
    ) -> None:
        # interface=None (or []) lets scapy just pick whatever the default
        # is. A single string is normalized into a one-item list here, same
        # as config.py does for config.yaml, so the rest of this class only
        # ever deals with a list. bpf_filter is a standard BPF expression,
        # defaults to IPv4, IPv6 and ARP only, so we're not drowning in
        # other link-layer noise we don't care about anyway.
        self.interfaces: List[str] = self._normalize_interface(interface)
        self.packet_handler = packet_handler
        self.bpf_filter = bpf_filter
        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []
        self._failures: Dict[Optional[str], Exception] = {}

    @staticmethod
    def _normalize_interface(interface: Union[str, List[str], None]) -> List[str]:
        if interface is None:
            return []
        if isinstance(interface, str):
            return [interface]
        return list(interface)

    def _on_packet(self, packet: object, interface: Optional[str] = None) -> None:
        try:
            info = parse_packet(packet)
        except Exception:  # noqa: BLE001 - a weird/malformed packet shouldn't kill the whole capture
            logger.exception("Failed to parse a captured packet; skipping it")
            return
        if info is not None:
            if interface is not None:
                info.interface = interface
            try:
                self.packet_handler(info)
            except Exception:  # noqa: BLE001 - same deal, a bug in the handler shouldn't crash capture
                logger.exception("Packet handler raised an exception; continuing capture")

    def _capture_loop(self, iface: Optional[str]) -> None:
        """Runs on its own thread, one per interface. Blocks in scapy's
        sniff() until stop() is called (shared stop_event) or the interface
        fails to open, in which case the failure is recorded for start() to
        inspect."""
        from scapy.all import sniff

        try:
            sniff(
                iface=iface,
                prn=lambda pkt: self._on_packet(pkt, iface),
                filter=self.bpf_filter,
                store=False,
                stop_filter=lambda _pkt: self._stop_event.is_set(),
            )
        except (PermissionError, OSError) as exc:
            self._failures[iface] = exc

    def start(self) -> None:
        """Kicks off capture on every configured interface, blocks the
        calling thread until stop() is called (or all capture threads exit
        on their own). Raises RuntimeError if scapy's missing or every
        interface fails to open, and PermissionError if that failure was a
        permissions issue on every interface (need root/admin for raw
        sockets, no way around that). A subset of interfaces failing to open
        is not fatal -- it's logged as a warning and capture continues on
        the rest.
        """
        try:
            from scapy.all import sniff  # noqa: F401 - import check only, see below
        except ImportError as exc:
            raise RuntimeError(
                "Scapy is not installed. Install project dependencies with "
                "'pip install -r requirements.txt'."
            ) from exc

        self._stop_event.clear()
        self._failures = {}
        # None here means "let scapy pick the OS default" -- same meaning a
        # bare `interface=None` used to have before multi-interface support.
        interfaces: List[Optional[str]] = list(self.interfaces) or [None]

        logger.info(
            "Starting capture on interface(s)=%s filter=%r",
            ", ".join(iface or "<default>" for iface in interfaces),
            self.bpf_filter,
        )

        self._threads = [
            threading.Thread(
                target=self._capture_loop,
                args=(iface,),
                name=f"netsentry-sniff-{iface or 'default'}",
                daemon=True,
            )
            for iface in interfaces
        ]
        for thread in self._threads:
            thread.start()

        # give each thread a moment to fail fast (bad name / no permission)
        # before we treat it as successfully capturing.
        for thread in self._threads:
            thread.join(timeout=self._OPEN_GRACE_SECONDS)

        failed = dict(self._failures)
        succeeded = [iface for iface in interfaces if iface not in failed]

        for iface, error in failed.items():
            logger.warning("Interface %r failed to start: %s", iface or "<default>", error)

        if not succeeded:
            reasons = "; ".join(f"{iface or '<default>'}: {error}" for iface, error in failed.items())
            if failed and all(isinstance(error, PermissionError) for error in failed.values()):
                raise PermissionError(
                    "Insufficient privileges to capture packets on any interface "
                    f"({reasons}). Re-run as root (Linux/macOS) or Administrator "
                    "(Windows), and make sure Npcap/libpcap is installed."
                )
            raise RuntimeError(
                f"Failed to start capture on any interface ({reasons}). Run with "
                "--list-interfaces to see available interface names."
            )

        if failed:
            logger.warning(
                "Continuing capture on %d of %d interface(s); failed: %s",
                len(succeeded), len(interfaces), ", ".join(str(iface) for iface in failed),
            )
        logger.info(
            "Started capture on: %s", ", ".join(iface or "<default>" for iface in succeeded)
        )

        try:
            for thread in self._threads:
                thread.join()
        except KeyboardInterrupt:
            self.stop()
            for thread in self._threads:
                thread.join(timeout=5)
            raise

    def stop(self) -> None:
        """Tells every capture thread to stop -- each one finishes up after
        its next packet comes in (scapy checks stop_filter per-packet,
        can't interrupt it mid-wait unfortunately)."""
        self._stop_event.set()
