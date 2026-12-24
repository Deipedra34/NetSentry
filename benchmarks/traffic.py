"""Deterministic synthetic traffic: PacketInfo objects built in memory.

A TrafficGenerator with a given seed, host count and rate always produces
the same packets in the same order, with simulated timestamps that start
at a fixed epoch and never decrease. Nothing here sleeps, captures or
sends anything; the addresses only ever exist in memory.

The profiles and their shares are documented (and justified as
assumptions) in docs/performance-design.md "Profiles"; tests check that
the generated mix stays within tolerance of the tables below.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import random
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Tuple

from benchmarks import DEFAULT_SEED
from src.packet_info import PacketInfo

# the first simulated timestamp (2023-11-14 22:13:20 UTC)
START_TIMESTAMP = 1_700_000_000.0
# simulated packets per second: the mean of the exponential gaps
DEFAULT_RATE = 2_000.0

GATEWAY_IP = "10.0.0.1"
GATEWAY_MAC = "02:00:00:00:00:01"
SSH_SERVER = "10.0.0.22"
SMB_SERVER = "10.0.0.45"
DNS_RESOLVER = "10.0.0.53"
NTP_SERVER = "10.0.0.123"
# the first internal client is 10.0.4.0; 10.0.0.0/22 is for servers
_CLIENT_OFFSET = 1024
EXTERNAL_SERVER_COUNT = 256
_EXTERNAL_PREFIXES = ((151, 101), (142, 250), (104, 16), (93, 184), (13, 107), (52, 96), (172, 217), (23, 45))
BASE_DOMAINS = ("example.com", "example.org", "example.net", "corp.example", "cdn.example.com",
                "api.example.org", "mail.example.net", "updates.example.com")
_WORDS = ("www", "mail", "api", "cdn", "static", "login", "img", "news", "shop", "docs", "files", "app",
          "auth", "portal", "video", "update", "edge", "assets", "search", "maps")

Builder = Callable[["TrafficGenerator", float], PacketInfo]

# attack bursts (docs/performance-design.md "Packets that trigger events")
BURST_LENGTH = 20
BURST_SPACING = 0.001
ATTACKER_COUNT = 20
ATTACK_KINDS = ("attack_port_scan", "attack_brute_force", "attack_dns_tunnel")


def burst_start_probability(event_share: float) -> float:
    """The per-packet chance of starting a burst that makes event_share of
    all packets attack packets: s = pL / (1 + p(L - 1)) solved for p."""
    if event_share <= 0:
        return 0.0
    return event_share / (BURST_LENGTH - event_share * (BURST_LENGTH - 1))


@dataclass(frozen=True)
class Profile:
    """A traffic mix: (kind, share) pairs whose shares add up to 1."""

    name: str
    description: str
    mix: Tuple[Tuple[str, float], ...]

    @property
    def shares(self) -> Dict[str, float]:
        totals: Dict[str, float] = {}
        for kind, share in self.mix:
            totals[kind] = totals.get(kind, 0.0) + share
        return totals


PROFILES: Dict[str, Profile] = {}
KINDS: Dict[str, Builder] = {}


def kind(name: str) -> Callable[[Builder], Builder]:
    """Decorator: registers a packet builder under name."""

    def decorate(builder: Builder) -> Builder:
        KINDS[name] = builder
        return builder

    return decorate


def add_profile(name: str, description: str, mix: List[Tuple[str, float]]) -> Profile:
    """Registers a profile. Shares must be positive and add up to 1 (within
    rounding), and every kind must have a builder."""
    total = sum(share for _, share in mix)
    if abs(total - 1.0) > 1e-9 or any(share <= 0 for _, share in mix):
        raise ValueError(f"profile {name}: shares must be positive and add up to 1, not {total}")
    missing = sorted({k for k, _ in mix} - set(KINDS))
    if missing:
        raise ValueError(f"profile {name}: no builder for {', '.join(missing)}")
    profile = Profile(name, description, tuple(mix))
    PROFILES[name] = profile
    return profile


def blend(*parts: Tuple[float, List[Tuple[str, float]]]) -> List[Tuple[str, float]]:
    """A mix made of weighted parts, e.g. blend((0.5, scan), (0.5, BENIGN))."""
    return [(k, weight * share) for weight, mix in parts for k, share in mix]


def _ipv4(value: int) -> str:
    return f"{(value >> 24) & 255}.{(value >> 16) & 255}.{(value >> 8) & 255}.{value & 255}"


def _mac(value: int) -> str:
    return "02:00:" + ":".join(f"{(value >> shift) & 255:02x}" for shift in (24, 16, 8, 0))


class TrafficGenerator:
    """Builds packets for a profile, deterministically.

    seed fixes the sequence. hosts is how many internal hosts take part
    (and, for many_hosts, how many distinct sources there are). rate is
    the simulated packets per second; event_share the fraction of packets
    that belong to attack bursts (see "Packets that trigger events").
    """

    def __init__(
        self,
        seed: int = DEFAULT_SEED,
        hosts: int = 500,
        rate: float = DEFAULT_RATE,
        event_share: float = 0.0,
        start: float = START_TIMESTAMP,
    ) -> None:
        if hosts < 1:
            raise ValueError("hosts must be at least 1")
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.seed = seed
        self.hosts = hosts
        self.rate = rate
        self.event_share = event_share
        self.start = start
        self.rng = random.Random(seed)  # nosec B311 - synthetic traffic, not security
        self.servers = [
            f"{a}.{b}.{index // 64}.{index % 64 + 1}"
            for index in range(EXTERNAL_SERVER_COUNT)
            for a, b in [_EXTERNAL_PREFIXES[index % len(_EXTERNAL_PREFIXES)]]
        ]
        # attack bursts started so far, and the current burst's attacker
        self.bursts = 0
        self.attacker = 0
        # per scanner: [target index, next port] (see the "scan" kind)
        self.scan_state: List[List[int]] = [[index, 1] for index in range(10)]

    # --- addresses ------------------------------------------------------

    def client_index(self) -> int:
        return self.rng.randrange(self.hosts)

    @staticmethod
    def client_ip(index: int) -> str:
        return _ipv4((10 << 24) + _CLIENT_OFFSET + index)

    @staticmethod
    def client_mac(index: int) -> str:
        return _mac(0x0A000000 + _CLIENT_OFFSET + index)

    def server(self) -> str:
        return self.servers[self.rng.randrange(len(self.servers))]

    def ephemeral_port(self) -> int:
        return self.rng.randrange(32768, 61000)

    # --- sizes ------------------------------------------------------------

    def data_size(self) -> int:
        """A TCP data segment's frame size: bimodal, full-size or an ACK."""
        roll = self.rng.random()
        if roll < 0.50:
            return 1514
        if roll < 0.85:
            return 66
        return self.rng.randint(100, 1000)

    # --- the sequence -------------------------------------------------------

    def stream(self, profile: str, count: int) -> Iterator[Tuple[str, PacketInfo]]:
        """(kind, packet) for count packets of profile, built one at a
        time (for floods too large to keep in memory)."""
        mix = PROFILES[profile].mix
        kinds = [KINDS[name] for name, _ in mix]
        names = [name for name, _ in mix]
        cumulative: List[float] = []
        total = 0.0
        for _, share in mix:
            total += share
            cumulative.append(total)
        rng = self.rng
        now = self.start
        burst_chance = burst_start_probability(self.event_share)
        burst_left = 0
        burst_kind = ""
        for _ in range(count):
            if burst_left == 0 and burst_chance and rng.random() < burst_chance:
                burst_kind = ATTACK_KINDS[self.bursts % len(ATTACK_KINDS)]
                self.bursts += 1
                self.attacker = rng.randrange(ATTACKER_COUNT)
                burst_left = BURST_LENGTH
            if burst_left:
                burst_left -= 1
                now += BURST_SPACING
                yield burst_kind, KINDS[burst_kind](self, now)
                continue
            now += rng.expovariate(self.rate)
            index = min(bisect.bisect_right(cumulative, rng.random() * total), len(kinds) - 1)
            yield names[index], kinds[index](self, now)

    def packets(self, profile: str, count: int) -> List[PacketInfo]:
        """count packets of profile, as a list (pre-generated input for a
        timed run)."""
        return [packet for _, packet in self.stream(profile, count)]


def generate(profile: str, count: int, seed: int = DEFAULT_SEED, hosts: int = 500,
             event_share: float = 0.0, rate: float = DEFAULT_RATE) -> List[PacketInfo]:
    """A fresh generator's packets: the same arguments give the same list."""
    return TrafficGenerator(seed, hosts, rate=rate, event_share=event_share).packets(profile, count)


def fingerprint(packets: List[PacketInfo]) -> str:
    """SHA-256 over a canonical text form of every field of every packet:
    equal fingerprints mean byte-identical sequences."""
    digest = hashlib.sha256()
    for packet in packets:
        digest.update(repr(tuple(sorted(vars(packet).items()))).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def canonical_ipv6(value: int) -> str:
    return str(ipaddress.IPv6Address(value))


# --- packet kinds -------------------------------------------------------------


def _tcp(gen: TrafficGenerator, now: float, src: str, dst: str, sport: int, dport: int, flags: str,
         size: int, version: int = 4) -> PacketInfo:
    if version == 6 and size < 74:
        size += 20  # the IPv6 header is 20 bytes longer than IPv4's
    return PacketInfo(
        timestamp=now, src_ip=src, dst_ip=dst, protocol="TCP", src_port=sport, dst_port=dport,
        tcp_flags=flags, length=size, ip_length=size - 14, ip_version=version,
        hop_limit=64 if version == 6 else None,
    )


def _udp(now: float, src: str, dst: str, sport: int, dport: int, size: int, version: int = 4) -> PacketInfo:
    return PacketInfo(
        timestamp=now, src_ip=src, dst_ip=dst, protocol="UDP", src_port=sport, dst_port=dport,
        length=size, ip_length=size - 14, ip_version=version, hop_limit=64 if version == 6 else None,
    )


def _web(gen: TrafficGenerator, now: float, port: int) -> PacketInfo:
    client = gen.client_ip(gen.client_index())
    server = gen.server()
    sport = gen.ephemeral_port()
    flags = "PA" if gen.rng.random() < 0.5 else "A"
    if gen.rng.random() < 0.6:  # downloads outnumber uploads
        return _tcp(gen, now, server, client, port, sport, flags, gen.data_size())
    return _tcp(gen, now, client, server, sport, port, flags, gen.data_size())


@kind("https")
def _https(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _web(gen, now, 443)


@kind("http")
def _http(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _web(gen, now, 80)


@kind("quic")
def _quic(gen: TrafficGenerator, now: float) -> PacketInfo:
    client = gen.client_ip(gen.client_index())
    size = gen.rng.randint(1250, 1350) if gen.rng.random() < 0.6 else gen.rng.randint(80, 300)
    if gen.rng.random() < 0.6:
        return _udp(now, gen.server(), client, 443, gen.ephemeral_port(), size)
    return _udp(now, client, gen.server(), gen.ephemeral_port(), 443, size)


def short_name(gen: TrafficGenerator) -> str:
    rng = gen.rng
    return f"{_WORDS[rng.randrange(len(_WORDS))]}.{BASE_DOMAINS[rng.randrange(len(BASE_DOMAINS))]}"


def _dns_query(now: float, client: str, qname: str, qtype: str, resolver: str = DNS_RESOLVER,
               sport: int = 53000, version: int = 4) -> PacketInfo:
    packet = _udp(now, client, resolver, sport, 53, min(70 + len(qname), 512), version)
    packet.dns_qname = qname
    packet.dns_qtype = qtype
    return packet


@kind("dns")
def _dns(gen: TrafficGenerator, now: float) -> PacketInfo:
    qtype = "A" if gen.rng.random() < 0.65 else "AAAA"
    return _dns_query(now, gen.client_ip(gen.client_index()), short_name(gen), qtype,
                      sport=gen.ephemeral_port())


@kind("syn")
def _syn(gen: TrafficGenerator, now: float) -> PacketInfo:
    port = 443 if gen.rng.random() < 0.8 else 80
    return _tcp(gen, now, gen.client_ip(gen.client_index()), gen.server(), gen.ephemeral_port(), port, "S", 74)


JA3_POOL = tuple(hashlib.sha256(f"ja3-{index}".encode()).hexdigest()[:32] for index in range(50))
# the fingerprints the benchmark's TLS blocklist lists (see suites)
BLOCKED_JA3 = JA3_POOL[:1]


def _client_hello(gen: TrafficGenerator, now: float, blocked_share: float) -> PacketInfo:
    packet = _tcp(gen, now, gen.client_ip(gen.client_index()), gen.server(), gen.ephemeral_port(), 443, "PA",
                  gen.rng.randint(517, 600))
    if gen.rng.random() < blocked_share:
        packet.tls_ja3 = BLOCKED_JA3[0]
    else:
        packet.tls_ja3 = JA3_POOL[1 + gen.rng.randrange(len(JA3_POOL) - 1)]
    return packet


@kind("tls_client_hello")
def _tls_client_hello(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _client_hello(gen, now, 0.0)


@kind("ssh")
def _ssh(gen: TrafficGenerator, now: float) -> PacketInfo:
    client = gen.client_ip(gen.client_index())
    size = gen.rng.randint(100, 300)
    if gen.rng.random() < 0.5:
        return _tcp(gen, now, SSH_SERVER, client, 22, gen.ephemeral_port(), "PA", size)
    return _tcp(gen, now, client, SSH_SERVER, gen.ephemeral_port(), 22, "PA", size)


@kind("smb")
def _smb(gen: TrafficGenerator, now: float) -> PacketInfo:
    client = gen.client_ip(gen.client_index())
    size = gen.rng.randint(200, 1514)
    if gen.rng.random() < 0.6:
        return _tcp(gen, now, SMB_SERVER, client, 445, gen.ephemeral_port(), "PA", size)
    return _tcp(gen, now, client, SMB_SERVER, gen.ephemeral_port(), 445, "PA", size)


@kind("ntp")
def _ntp(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _udp(now, gen.client_ip(gen.client_index()), NTP_SERVER, 123, 123, 90)


@kind("icmp_echo")
def _icmp_echo(gen: TrafficGenerator, now: float) -> PacketInfo:
    return PacketInfo(timestamp=now, src_ip=gen.client_ip(gen.client_index()), dst_ip=gen.server(),
                      protocol="ICMP", icmp_type=8, icmp_code=0, length=98, ip_length=84, ip_version=4)


@kind("arp")
def _arp(gen: TrafficGenerator, now: float) -> PacketInfo:
    index = gen.client_index()
    return PacketInfo(timestamp=now, src_ip=gen.client_ip(index), dst_ip=GATEWAY_IP,
                      src_mac=gen.client_mac(index), dst_mac="00:00:00:00:00:00", protocol="ARP",
                      is_arp=True, arp_op=1, length=60)


IPV6_CLIENT_PREFIX = int(ipaddress.IPv6Address("fd12:3456:789a:1::"))
IPV6_SERVERS = tuple(canonical_ipv6(int(ipaddress.IPv6Address("2a00:1450:4001:81a::")) + 0x2000 + index)
                     for index in range(64))


def ipv6_client(index: int) -> str:
    return canonical_ipv6(IPV6_CLIENT_PREFIX + 0x1000 + index)


@kind("https6")
def _https6(gen: TrafficGenerator, now: float) -> PacketInfo:
    client = ipv6_client(gen.client_index())
    server = IPV6_SERVERS[gen.rng.randrange(len(IPV6_SERVERS))]
    sport = gen.ephemeral_port()
    size = gen.data_size()
    if gen.rng.random() < 0.6:
        packet = _tcp(gen, now, server, client, 443, sport, "A", size, version=6)
    else:
        packet = _tcp(gen, now, client, server, sport, 443, "PA", size, version=6)
    packet.flow_label = gen.rng.getrandbits(20)
    return packet


BENIGN: List[Tuple[str, float]] = [
    ("https", 0.40),
    ("http", 0.08),
    ("quic", 0.08),
    ("dns", 0.14),
    ("syn", 0.05),
    ("tls_client_hello", 0.04),
    ("ssh", 0.05),
    ("smb", 0.05),
    ("ntp", 0.02),
    ("icmp_echo", 0.02),
    ("arp", 0.02),
    ("https6", 0.05),
]

add_profile("benign_mix", "typical enterprise mix: web, DNS, TLS, SSH, SMB, a bit of ICMP and ARP", BENIGN)

# --- scans and floods -------------------------------------------------------

SCANNERS = tuple(f"198.51.100.{100 + index}" for index in range(10))
SCAN_TARGETS = 64
FLOOD_TARGET = "10.0.0.80"
FLOOD_TARGET6 = "fd12:3456:789a:1::80"
# one public IPv6 /64: an attacker gets 2**64 source addresses in it for free
FLOOD_PREFIX6 = int(ipaddress.IPv6Address("2606:4700:10:1::"))


@kind("scan")
def _scan(gen: TrafficGenerator, now: float) -> PacketInfo:
    """A SYN from one of the scanners; each walks ports 1..65535 upward on
    one target, then moves to the next target."""
    state = gen.scan_state
    scanner = gen.rng.randrange(len(SCANNERS))
    target, port = state[scanner]
    state[scanner] = [target, port + 1] if port < 65535 else [(target + 1) % SCAN_TARGETS, 1]
    return _tcp(gen, now, SCANNERS[scanner], gen.client_ip(target % gen.hosts), 40000 + scanner, port, "S", 60)


def spoofed_ipv4(gen: TrafficGenerator) -> str:
    """A random public IPv4 address (first octet 11-99: no private,
    loopback, shared or link-local ranges)."""
    rng = gen.rng
    return f"{rng.randint(11, 99)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"


@kind("syn_flood")
def _syn_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _tcp(gen, now, spoofed_ipv4(gen), FLOOD_TARGET, gen.rng.randrange(1024, 65536), 80, "S", 60)


@kind("icmp_flood")
def _icmp_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    return PacketInfo(timestamp=now, src_ip=spoofed_ipv4(gen), dst_ip=FLOOD_TARGET, protocol="ICMP",
                      icmp_type=8, icmp_code=0, length=98, ip_length=84, ip_version=4)


@kind("syn_flood6")
def _syn_flood6(gen: TrafficGenerator, now: float) -> PacketInfo:
    source = canonical_ipv6(FLOOD_PREFIX6 + gen.rng.getrandbits(64))
    return _tcp(gen, now, source, FLOOD_TARGET6, gen.rng.randrange(1024, 65536), 443, "S", 74, version=6)


add_profile("scan_heavy", "many distinct destination ports: 10 scanners walking ports across hosts",
            blend((0.5, [("scan", 1.0)]), (0.5, BENIGN)))
add_profile("flood", "SYN and ICMP floods from spoofed sources, and a cheap IPv6 /64 rotation",
            blend((1.0, [("syn_flood", 0.45), ("icmp_flood", 0.25), ("syn_flood6", 0.20)]), (0.1, BENIGN)))

# --- DNS and TLS heavy --------------------------------------------------------

_BASE32 = "abcdefghijklmnopqrstuvwxyz234567"
DNS_QTYPES = (("A", 0.55), ("AAAA", 0.30), ("HTTPS", 0.05), ("TXT", 0.05), ("MX", 0.03), ("CNAME", 0.02))
_QTYPE_CUMULATIVE = tuple(sum(share for _, share in DNS_QTYPES[: index + 1]) for index in range(len(DNS_QTYPES)))


def random_label(gen: TrafficGenerator, low: int, high: int) -> str:
    rng = gen.rng
    return "".join(_BASE32[rng.randrange(32)] for _ in range(rng.randint(low, high)))


def varied_name(gen: TrafficGenerator) -> str:
    """A name whose first label is short (70%), medium (20%) or a long
    random base32 label of 31-63 characters (10%)."""
    roll = gen.rng.random()
    base = BASE_DOMAINS[gen.rng.randrange(len(BASE_DOMAINS))]
    if roll < 0.70:
        return f"{random_label(gen, 3, 12)}.{base}"
    if roll < 0.90:
        return f"{random_label(gen, 13, 30)}.{base}"
    return f"{random_label(gen, 31, 63)}.{base}"


@kind("dns_varied")
def _dns_varied(gen: TrafficGenerator, now: float) -> PacketInfo:
    roll = gen.rng.random()
    qtype = DNS_QTYPES[min(bisect.bisect_right(_QTYPE_CUMULATIVE, roll), len(DNS_QTYPES) - 1)][0]
    resolver = DNS_RESOLVER if gen.rng.random() < 0.8 else "8.8.8.8"
    return _dns_query(now, gen.client_ip(gen.client_index()), varied_name(gen), qtype, resolver,
                      gen.ephemeral_port())


@kind("tls_client_hello_mixed")
def _tls_client_hello_mixed(gen: TrafficGenerator, now: float) -> PacketInfo:
    """A ClientHello whose JA3 is on the benchmark's blocklist 2% of the time."""
    return _client_hello(gen, now, 0.02)


@kind("tls_certificate")
def _tls_certificate(gen: TrafficGenerator, now: float) -> PacketInfo:
    """A server's Certificate message: 5% self-signed, 3% expired, the
    rest issued 30-300 days ago and valid for 90-398 days."""
    from src.utils import to_datetime

    rng = gen.rng
    server = gen.server()
    packet = _tcp(gen, now, server, gen.client_ip(gen.client_index()), 443, gen.ephemeral_port(), "PA",
                  rng.randint(1200, 1514))
    name = f"CN={server.replace('.', '-')}.example.com"
    roll = rng.random()
    issued = now - rng.randint(30, 300) * 86_400
    lifetime = rng.randint(90, 398) * 86_400
    issuer = "CN=Example Issuing CA 1,O=Example Trust"
    if roll < 0.05:
        issuer = name
    elif roll < 0.08:
        issued, lifetime = now - 500 * 86_400, 365 * 86_400
    packet.tls_cert_subject = name
    packet.tls_cert_issuer = issuer
    packet.tls_cert_not_before = to_datetime(issued)
    packet.tls_cert_not_after = to_datetime(issued + lifetime)
    return packet


@kind("tls_data")
def _tls_data(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _web(gen, now, 443)


add_profile("dns_heavy", "mostly DNS queries with varied name lengths and record types",
            blend((0.85, [("dns_varied", 1.0)]), (0.15, BENIGN)))
add_profile("tls_heavy", "TLS handshakes: ClientHellos, certificates and application data",
            [("tls_client_hello_mixed", 0.35), ("tls_certificate", 0.10), ("tls_data", 0.55)])

# --- many hosts ---------------------------------------------------------------

_BENIGN_KINDS = tuple(name for name, _ in BENIGN)
_BENIGN_CUMULATIVE = tuple(sum(share for _, share in BENIGN[: index + 1]) for index in range(len(BENIGN)))
_PUBLIC_SPAN = (100 << 24) - (11 << 24)


def host_address(index: int) -> str:
    """The index-th of the many_hosts sources: even indexes are internal
    10.x addresses, odd ones public addresses (11.0.0.0-99.255.255.255),
    spread with a multiplicative hash so neighbors aren't adjacent."""
    if index % 2 == 0:
        return TrafficGenerator.client_ip(index // 2)
    return _ipv4((11 << 24) + (index * 2654435761) % _PUBLIC_SPAN)


@kind("many_hosts")
def _many_hosts(gen: TrafficGenerator, now: float) -> PacketInfo:
    """A benign packet whose IPv4 source is one of `hosts` distinct
    addresses, drawn uniformly."""
    pick = min(bisect.bisect_right(_BENIGN_CUMULATIVE, gen.rng.random()), len(_BENIGN_KINDS) - 1)
    packet = KINDS[_BENIGN_KINDS[pick]](gen, now)
    source = gen.rng.randrange(gen.hosts)
    if packet.ip_version == 4 or packet.is_arp:
        packet.src_ip = host_address(source)
    return packet


add_profile("many_hosts", "benign traffic from `hosts` distinct sources, to push per-source state to its caps",
            [("many_hosts", 1.0)])

# --- IPv6 -------------------------------------------------------------------------

ROUTER_LINK_LOCAL = "fe80::1"
DHCPV6_SERVER = "fe80::2"
DHCPV6_SERVER_MAC = "02:00:00:00:00:02"
DHCPV6_SERVER_DUID = "000100012a2b3c4d020000000002"
IPV6_PREFIX = "fd12:3456:789a:1::/64"
_LINK_LOCAL = int(ipaddress.IPv6Address("fe80::"))


def link_local(index: int) -> str:
    return canonical_ipv6(_LINK_LOCAL + 0x1000 + index)


def _icmp6(now: float, src: str, dst: str, icmp_type: int, size: int, hop_limit: int = 64) -> PacketInfo:
    return PacketInfo(timestamp=now, src_ip=src, dst_ip=dst, protocol="ICMPv6", icmp_type=icmp_type, icmp_code=0,
                      length=size, ip_length=size - 14, ip_version=6, hop_limit=hop_limit)


@kind("quic6")
def _quic6(gen: TrafficGenerator, now: float) -> PacketInfo:
    client = ipv6_client(gen.client_index())
    server = IPV6_SERVERS[gen.rng.randrange(len(IPV6_SERVERS))]
    size = gen.rng.randint(1250, 1350) if gen.rng.random() < 0.6 else gen.rng.randint(80, 300)
    return _udp(now, server, client, 443, gen.ephemeral_port(), size, version=6)


@kind("dns6")
def _dns6(gen: TrafficGenerator, now: float) -> PacketInfo:
    qtype = "AAAA" if gen.rng.random() < 0.6 else "A"
    return _dns_query(now, ipv6_client(gen.client_index()), short_name(gen), qtype, "fd12:3456:789a:1::53",
                      gen.ephemeral_port(), version=6)


@kind("icmp6_echo")
def _icmp6_echo(gen: TrafficGenerator, now: float) -> PacketInfo:
    server = IPV6_SERVERS[gen.rng.randrange(len(IPV6_SERVERS))]
    return _icmp6(now, ipv6_client(gen.client_index()), server, 128, 118)


@kind("ndp")
def _ndp(gen: TrafficGenerator, now: float) -> PacketInfo:
    """A Neighbor Solicitation or Advertisement; every address always
    pairs with the same MAC, so it is benign."""
    asker, target = gen.client_index(), gen.client_index()
    if gen.rng.random() < 0.5:
        target_address = ipaddress.IPv6Address(ipv6_client(target))
        group = canonical_ipv6(int(ipaddress.IPv6Address("ff02::1:ff00:0")) | (int(target_address) & 0xFFFFFF))
        packet = _icmp6(now, ipv6_client(asker), group, 135, 86, hop_limit=255)
        packet.ndp_target = str(target_address)
        packet.ndp_lladdr = gen.client_mac(asker)
        packet.src_mac = gen.client_mac(asker)
        return packet
    packet = _icmp6(now, ipv6_client(target), ipv6_client(asker), 136, 86, hop_limit=255)
    packet.ndp_target = ipv6_client(target)
    packet.ndp_lladdr = gen.client_mac(target)
    packet.src_mac = gen.client_mac(target)
    packet.ndp_solicited = True
    packet.ndp_override = True
    return packet


@kind("router_advertisement")
def _router_advertisement(gen: TrafficGenerator, now: float) -> PacketInfo:
    packet = _icmp6(now, ROUTER_LINK_LOCAL, "ff02::1", 134, 118, hop_limit=255)
    packet.src_mac = GATEWAY_MAC
    packet.ndp_lladdr = GATEWAY_MAC
    packet.ra_router_lifetime = 1800
    packet.ra_prefixes = (IPV6_PREFIX,)
    packet.ra_managed = False
    packet.ra_other = True
    return packet


@kind("dhcpv6")
def _dhcpv6(gen: TrafficGenerator, now: float) -> PacketInfo:
    index = gen.client_index()
    if gen.rng.random() < 0.5:
        packet = _udp(now, link_local(index), "ff02::1:2", 546, 547, 120, version=6)
        packet.src_mac = gen.client_mac(index)
        packet.dhcpv6_message_type = "SOLICIT"
        return packet
    packet = _udp(now, DHCPV6_SERVER, link_local(index), 547, 546, 160, version=6)
    packet.src_mac = DHCPV6_SERVER_MAC
    packet.dhcpv6_message_type = "ADVERTISE"
    packet.dhcpv6_server_id = DHCPV6_SERVER_DUID
    return packet


add_profile("ipv6_mix", "IPv6 web, QUIC and DNS, ICMPv6, Neighbor Discovery, DHCPv6 and RAs, plus IPv4",
            blend((1.0, [("https6", 0.35), ("quic6", 0.15), ("dns6", 0.10), ("icmp6_echo", 0.05), ("ndp", 0.12),
                         ("dhcpv6", 0.02), ("router_advertisement", 0.01)]),
                  (0.2, [(k, s) for k, s in BENIGN if k != "https6"] + [("https", 0.05)])))

# --- attack bursts ---------------------------------------------------------------

ATTACKERS = tuple(f"198.51.100.{1 + index}" for index in range(ATTACKER_COUNT))
# internal hosts that tunnel data out over DNS
TUNNELING_HOSTS = tuple(f"10.0.250.{1 + index}" for index in range(ATTACKER_COUNT))


@kind("attack_port_scan")
def _attack_port_scan(gen: TrafficGenerator, now: float) -> PacketInfo:
    """One of a burst of SYNs to distinct ports of one host."""
    attacker = gen.attacker
    port = 1 + (gen.bursts * 97 + gen.rng.randrange(1024)) % 1024
    target = gen.client_ip((gen.bursts * 31 + attacker) % gen.hosts)
    return _tcp(gen, now, ATTACKERS[attacker], target, 50000 + attacker, port, "S", 60)


@kind("attack_brute_force")
def _attack_brute_force(gen: TrafficGenerator, now: float) -> PacketInfo:
    """One of a burst of new SSH connection attempts."""
    return _tcp(gen, now, ATTACKERS[gen.attacker], SSH_SERVER, gen.ephemeral_port(), 22, "S", 74)


@kind("attack_dns_tunnel")
def _attack_dns_tunnel(gen: TrafficGenerator, now: float) -> PacketInfo:
    """One of a burst of long, high-entropy TXT queries."""
    qname = f"{random_label(gen, 52, 60)}.{random_label(gen, 20, 30)}.t.example.net"
    return _dns_query(now, TUNNELING_HOSTS[gen.attacker], qname, "TXT", sport=gen.ephemeral_port())

# --- spoofed floods against every detector's state (memory.bounded) ---------


def random_mac(gen: TrafficGenerator) -> str:
    return "02:" + ":".join(f"{gen.rng.randrange(256):02x}" for _ in range(5))


def random_internal(gen: TrafficGenerator) -> str:
    rng = gen.rng
    return f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"


@kind("arp_flood")
def _arp_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    return PacketInfo(timestamp=now, src_ip=random_internal(gen), dst_ip=GATEWAY_IP, src_mac=random_mac(gen),
                      dst_mac="00:00:00:00:00:00", protocol="ARP", is_arp=True, arp_op=2, length=60)


@kind("dns_flood")
def _dns_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _dns_query(now, spoofed_ipv4(gen), varied_name(gen), "A", sport=gen.ephemeral_port())


@kind("brute_force_flood")
def _brute_force_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _tcp(gen, now, spoofed_ipv4(gen), random_internal(gen), gen.ephemeral_port(), 22, "S", 74)


@kind("tls_flood")
def _tls_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    packet = _client_hello(gen, now, 0.5)
    packet.src_ip = spoofed_ipv4(gen)
    return packet


@kind("beacon_flood")
def _beacon_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _tcp(gen, now, random_internal(gen), spoofed_ipv4(gen), gen.ephemeral_port(),
                gen.rng.randrange(1024, 65536), "S", 74)


@kind("exfil_flood")
def _exfil_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    return _tcp(gen, now, random_internal(gen), spoofed_ipv4(gen), gen.ephemeral_port(), 443, "PA", 1514)


@kind("dhcp_flood")
def _dhcp_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    """A DHCP DISCOVER from a random MAC (starvation), or an OFFER from a
    random server (rogue servers)."""
    if gen.rng.random() < 0.8:
        mac = random_mac(gen)
        packet = _udp(now, "0.0.0.0", "255.255.255.255", 68, 67, 342)  # nosec B104 - a packet field
        packet.src_mac, packet.dhcp_chaddr, packet.dhcp_message_type = mac, mac, "DISCOVER"
        return packet
    server = random_internal(gen)
    packet = _udp(now, server, "255.255.255.255", 67, 68, 342)
    packet.src_mac, packet.dhcp_message_type, packet.dhcp_server_id = random_mac(gen), "OFFER", server
    return packet


@kind("ndp_flood")
def _ndp_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    target = canonical_ipv6(IPV6_CLIENT_PREFIX + gen.rng.getrandbits(64))
    packet = _icmp6(now, target, "ff02::1", 136, 86, hop_limit=255)
    mac = random_mac(gen)
    packet.ndp_target, packet.ndp_lladdr, packet.src_mac = target, mac, mac
    packet.ndp_override, packet.ndp_solicited = True, False
    return packet


@kind("ra_flood")
def _ra_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    packet = _router_advertisement(gen, now)
    packet.src_ip = canonical_ipv6(_LINK_LOCAL + gen.rng.getrandbits(64))
    mac = random_mac(gen)
    packet.src_mac = packet.ndp_lladdr = mac
    return packet


@kind("dhcpv6_flood")
def _dhcpv6_flood(gen: TrafficGenerator, now: float) -> PacketInfo:
    packet = _udp(now, canonical_ipv6(_LINK_LOCAL + gen.rng.getrandbits(64)), "fe80::1000", 547, 546, 160,
                  version=6)
    packet.src_mac = random_mac(gen)
    packet.dhcpv6_message_type = "ADVERTISE"
    packet.dhcpv6_server_id = f"{gen.rng.getrandbits(96):024x}"
    return packet


SPOOFED_KINDS = ("syn_flood", "icmp_flood", "syn_flood6", "arp_flood", "dns_flood", "brute_force_flood",
                 "tls_flood", "beacon_flood", "exfil_flood", "dhcp_flood", "ndp_flood", "ra_flood",
                 "dhcpv6_flood")
add_profile("spoofed_flood", "random sources against every detector's per-source state (memory.bounded)",
            [(name, 1.0 / len(SPOOFED_KINDS)) for name in SPOOFED_KINDS])
