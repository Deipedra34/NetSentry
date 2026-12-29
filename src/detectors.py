"""All the traffic detectors live in here.

Each one takes PacketInfo objects one at a time and spits out Event objects
when it spots something sketchy. They keep their own internal state
(counters, sliding windows etc) but don't know anything about the db, Flask,
or how packets are actually captured -- makes it way easier to test them
with just made-up packets instead of a real capture.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import statistics
from abc import ABC, abstractmethod
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, FrozenSet, List, Optional, Tuple, Union

import joblib

from src import ml_features
from src.addresses import (
    DEFAULT_AGGREGATE_PREFIX_LENGTH,
    aggregation_key,
    canonical,
    format_endpoint,
    in_networks,
    ip_from_text,
    is_public_address,
    parse_networks,
)
from src.database import Event
from src.packet_info import PacketInfo
from src.utils import to_datetime

logger = logging.getLogger("netsentry.detectors")

__all__ = [
    "Detector",
    "PortScanDetector",
    "ArpSpoofDetector",
    "DosDetector",
    "TrafficAnomalyDetector",
    "DNSTunnelDetector",
    "TLSAnomalyDetector",
    "MLAnomalyDetector",
    "BruteForceDetector",
    "ICMPDetector",
    "DHCPDetector",
    "BeaconingDetector",
    "ExfiltrationDetector",
]


def _shannon_entropy(text: str) -> float:
    """Shannon entropy of `text` in bits per character.

    Normal hostnames are mostly dictionary words and sit around 3-3.5 bits;
    base32/base64/hex-encoded tunnel payloads pack in far more randomness and
    push well above that, which is what `entropy_threshold` keys off of.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (n / length) * math.log2(n / length) for n in counts.values()
    )


def _subdomain_labels(qname: str) -> List[str]:
    """The subdomain portion of `qname` -- every label except the last two.

    "www.example.com" -> ["www"], "a.b.c.example.com" -> ["a", "b", "c"],
    "example.com" -> []. This is a deliberately cheap eTLD+1 approximation
    (no Public Suffix List), which is plenty for spotting the giant encoded
    labels tunneling tools stack in front of their own domain.
    """
    labels = [label for label in qname.split(".") if label]
    return labels[:-2] if len(labels) > 2 else []


class Detector(ABC):
    """Every detector implements this. process_packet gets called once per
    packet and can keep whatever state it wants between calls (that's how
    the sliding-window stuff works in the concrete detectors)."""

    # used as the event_type string when this detector fires
    name: str = "GENERIC"

    @abstractmethod
    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Look at one packet, return a list of events (empty most of the
        time -- only non-empty when something actually triggers)."""
        raise NotImplementedError


class _SourceAggregator:
    """Maps packet sources to the key the volume and scan detectors count
    them under (see addresses.aggregation_key): an IPv4 source is its own
    key, a public IPv6 source counts under its aggregation prefix (a /64 by
    default), so an attacker rotating through addresses in their prefix is
    still one source with one cooldown.

    For prefix keys it also remembers how often each address was seen, so
    an event can name the most active address (as its source_ip, the one
    to look up and block) alongside the prefix. Memory is bounded like the
    detectors' own state: at most MAX_TRACKED_KEYS prefixes, least recently
    active dropped first, and MAX_ADDRESSES_PER_KEY addresses per prefix
    (later new addresses still count toward the prefix, they just aren't
    listed individually).
    """

    MAX_TRACKED_KEYS = 10_000
    MAX_ADDRESSES_PER_KEY = 1_000

    def __init__(self, prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH) -> None:
        self.prefix_length = prefix_length
        # prefix key -> {address: packets seen}, least recently active first
        self._addresses: Dict[str, Dict[str, int]] = {}

    def key(self, src_ip: str) -> str:
        """The counting key for src_ip, recording the address under it."""
        key = aggregation_key(src_ip, self.prefix_length)
        if key == src_ip:
            return key
        counts = self._addresses.pop(key, None)
        if counts is None:
            if len(self._addresses) >= self.MAX_TRACKED_KEYS:
                del self._addresses[next(iter(self._addresses))]
            counts = {}
        self._addresses[key] = counts
        address = canonical(src_ip) or src_ip
        if address in counts or len(counts) < self.MAX_ADDRESSES_PER_KEY:
            counts[address] = counts.get(address, 0) + 1
        return key

    def source(self, key: str, fallback: str) -> Tuple[str, str]:
        """(the address to report as the event's source, text to append to
        its details). For an IPv4 or unaggregated source that's (fallback,
        ""); for a prefix, its most active address and a note naming the
        prefix."""
        counts = self._addresses.get(key)
        if not counts:
            return fallback, ""
        top = max(counts, key=lambda address: counts[address])
        many = len(counts)
        return top, (
            f"; source prefix {key} ({many} address{'es' if many != 1 else ''} seen, "
            f"most active {top})"
        )


def _bounded_get(store: Dict[str, Any], key: str, factory: Callable[[], Any], limit: int) -> Any:
    """store[key], created with factory() if missing. Re-inserts the key so
    dict order doubles as least-recently-active-first, and evicts the
    oldest key once store is at limit -- the bounded-memory pattern of
    BruteForceDetector._touch, for detectors keyed on a plain string."""
    entry = store.pop(key, None)
    if entry is None:
        if len(store) >= limit:
            del store[next(iter(store))]
        entry = factory()
    store[key] = entry
    return entry


def _remember_alert(store: Dict[Any, float], key: Any, now: float, limit: int) -> None:
    """store[key] = now, keeping at most `limit` cooldown entries."""
    store.pop(key, None)
    if len(store) >= limit:
        del store[next(iter(store))]
    store[key] = now


class PortScanDetector(Detector):
    """Counts distinct destination ports contacted per source ip.

    If a source ip is hitting a ton of different destination ports in a
    short window, that's almost certainly a scan (nmap and friends do
    exactly this to map out what's open on a target).
    """

    name = "PORT_SCAN"

    # cap on tracked sources (and cooldown entries), least recently active
    # dropped first, so spoofed sources can't grow memory without bound
    MAX_TRACKED_SOURCES = 10_000

    def __init__(
        self,
        port_threshold: int = 15,
        time_window: float = 10.0,
        cooldown: float = 30.0,
        aggregate_prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
    ) -> None:
        # port_threshold distinct ports within time_window secs = scan alert.
        # IPv6 sources are counted per aggregate_prefix_length prefix
        self.port_threshold = port_threshold
        self.time_window = time_window
        self.cooldown = cooldown
        self._sources = _SourceAggregator(aggregate_prefix_length)
        # source key -> {dst_port: last_seen_timestamp}
        self._ports_by_ip: Dict[str, Dict[int, float]] = {}
        self._last_alert: Dict[str, float] = {}

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Records the dest port this packet hit, checks if this source ip
        has touched too many distinct ports lately."""
        if not packet.src_ip or packet.dst_port is None:
            return []
        if packet.protocol not in ("TCP", "UDP"):
            return []

        now = packet.timestamp
        key = self._sources.key(packet.src_ip)
        ports = _bounded_get(self._ports_by_ip, key, dict, self.MAX_TRACKED_SOURCES)
        ports[packet.dst_port] = now

        cutoff = now - self.time_window
        for port in [p for p, seen_at in ports.items() if seen_at < cutoff]:
            del ports[port]

        if len(ports) < self.port_threshold:
            return []

        last_alert = self._last_alert.get(key, float("-inf"))
        if now - last_alert < self.cooldown:
            return []

        _remember_alert(self._last_alert, key, now, self.MAX_TRACKED_SOURCES)
        source_ip, prefix_note = self._sources.source(key, packet.src_ip)
        details = (
            f"{len(ports)} distinct ports contacted within {self.time_window:.0f}s "
            f"(threshold: {self.port_threshold}); recent ports: "
            f"{sorted(ports.keys())[:20]}{prefix_note}"
        )
        return [
            Event(
                event_type=self.name,
                source_ip=source_ip,
                details=details,
                timestamp=to_datetime(now),
            )
        ]


class ArpSpoofDetector(Detector):
    """Tracks ip -> mac bindings, flags when one ip has more than one mac.

    Basic idea: if one IP suddenly shows up bound to two (or more) different
    MAC addresses, that's a pretty strong sign of ARP cache poisoning --
    that's literally what tools like arpspoof/ettercap do under the hood.
    """

    name = "ARP_SPOOF"
    # Same bound as the other per-source tables: a flood of ARP replies from
    # random spoofed ips must not grow the bindings table without limit.
    # Past this many ips, the least recently active one is forgotten.
    MAX_TRACKED_SOURCES = 10_000

    def __init__(self, cooldown: float = 60.0) -> None:
        # cooldown = how long to wait before re-alerting on the same ip, so we
        # don't spam the log every single packet while an attack's ongoing
        self.cooldown = cooldown
        # ip -> {mac: last_seen_timestamp}
        self._bindings: Dict[str, Dict[str, float]] = {}
        self._last_alert: Dict[str, float] = {}

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Updates the ip/mac bindings table and flags it if an ip has
        picked up a second (different) mac address."""
        if not packet.is_arp or not packet.src_ip or not packet.src_mac:
            return []
        # 0.0.0.0 shows up during legit ARP probes (DHCP does this), not spoofing
        if packet.src_ip == "0.0.0.0":
            return []

        now = packet.timestamp
        macs = _bounded_get(self._bindings, packet.src_ip, dict, self.MAX_TRACKED_SOURCES)
        is_new_mac = packet.src_mac not in macs
        macs[packet.src_mac] = now

        if len(macs) < 2:
            return []

        last_alert = self._last_alert.get(packet.src_ip, float("-inf"))
        if not is_new_mac and now - last_alert < self.cooldown:
            return []

        _remember_alert(self._last_alert, packet.src_ip, now, self.MAX_TRACKED_SOURCES)
        mac_list = sorted(macs.keys())
        details = (
            f"IP {packet.src_ip} is associated with {len(mac_list)} MAC addresses: "
            f"{mac_list}"
        )
        return [
            Event(
                event_type=self.name,
                source_ip=packet.src_ip,
                details=details,
                timestamp=to_datetime(now),
            )
        ]


def target_note(address: Optional[str]) -> str:
    """" (target <address>)" for flood details: the victim of the packet
    that set the alert off, so incident correlation (src/incidents/) can
    group a flood by its target, from the stored event alone."""
    return f" (target {address})" if address else ""


class DosDetector(Detector):
    """Keeps a sliding-window count of SYN packets per source ip.

    If one source ip is throwing way too many SYN packets at us in a short
    window, that's a SYN flood -- classic DoS technique, half-open
    connections piling up until the target runs out of resources.
    """

    name = "SYN_FLOOD"

    # same bounded-memory cap as PortScanDetector
    MAX_TRACKED_SOURCES = 10_000
    # SYN timestamps kept per source; counts saturate here
    MAX_SYNS_PER_SOURCE = 100_000

    def __init__(
        self,
        syn_threshold: int = 100,
        time_window: float = 5.0,
        cooldown: float = 30.0,
        aggregate_prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
    ) -> None:
        # syn_threshold SYNs within time_window secs from one ip = flood alert.
        # cooldown keeps us from re-firing every packet once we're over threshold
        self.syn_threshold = syn_threshold
        self.time_window = time_window
        self.cooldown = cooldown
        # IPv6 sources are counted per aggregate_prefix_length prefix
        self._sources = _SourceAggregator(aggregate_prefix_length)
        self._max_syns = max(self.MAX_SYNS_PER_SOURCE, syn_threshold)
        # source key -> deque of SYN packet timestamps
        self._syn_times: Dict[str, Deque[float]] = {}
        self._last_alert: Dict[str, float] = {}

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Bumps the SYN count for this packet's source ip and checks if
        it's crossed the threshold within the window."""
        if not packet.src_ip or packet.protocol != "TCP" or not packet.is_syn:
            return []

        now = packet.timestamp
        key = self._sources.key(packet.src_ip)
        times = _bounded_get(
            self._syn_times, key, lambda: deque(maxlen=self._max_syns), self.MAX_TRACKED_SOURCES
        )
        times.append(now)

        cutoff = now - self.time_window
        while times and times[0] < cutoff:
            times.popleft()

        if len(times) < self.syn_threshold:
            return []

        last_alert = self._last_alert.get(key, float("-inf"))
        if now - last_alert < self.cooldown:
            return []

        _remember_alert(self._last_alert, key, now, self.MAX_TRACKED_SOURCES)
        source_ip, prefix_note = self._sources.source(key, packet.src_ip)
        rate = len(times) / self.time_window
        details = (
            f"{len(times)} SYN packets within {self.time_window:.0f}s "
            f"(~{rate:.1f} SYN/s, threshold: {self.syn_threshold}){prefix_note}{target_note(packet.dst_ip)}"
        )
        return [
            Event(
                event_type=self.name,
                source_ip=source_ip,
                details=details,
                timestamp=to_datetime(now),
            )
        ]


class TrafficAnomalyDetector(Detector):
    """Flags traffic volume spikes against a rolling baseline average.

    Chops time into fixed windows, counts packets per window. Once we've got
    enough history to build a baseline, any window that's way above the
    average (more than `multiplier` times) gets flagged. This is meant to
    catch stuff the more specific detectors miss -- like a generic flood
    that isn't technically a SYN flood, or just a weird burst worth a human
    glancing at.
    """

    name = "TRAFFIC_ANOMALY"

    def __init__(
        self,
        window_seconds: float = 10.0,
        baseline_windows: int = 6,
        multiplier: float = 3.0,
        min_baseline_samples: int = 3,
        aggregate_prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
    ) -> None:
        # window_seconds = how big each measurement bucket is.
        # baseline_windows = how many past buckets we average together.
        # multiplier = current window has to beat baseline_avg * multiplier
        # to count as an anomaly.
        # min_baseline_samples = don't even bother checking until we've got
        # at least this many windows recorded, otherwise the first few
        # windows trip false positives while the baseline's still empty
        self.window_seconds = window_seconds
        self.baseline_windows = baseline_windows
        self.multiplier = multiplier
        self.min_baseline_samples = min_baseline_samples

        self._window_start: Optional[float] = None
        self._window_count = 0
        # the window's packets per source key (IPv6 sources per prefix)
        self._window_ip_counts: Counter = Counter()
        self._sources = _SourceAggregator(aggregate_prefix_length)
        self._baseline: Deque[int] = deque(maxlen=baseline_windows)

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Adds this packet to the current window. Once the window's full
        (time-wise) it closes it out and starts a fresh one."""
        if self._window_start is None:
            self._window_start = packet.timestamp

        events: List[Event] = []
        if packet.timestamp - self._window_start >= self.window_seconds:
            events = self._close_window(packet.timestamp)
            self._window_start = packet.timestamp
            self._window_count = 0
            self._window_ip_counts = Counter()

        self._window_count += 1
        if packet.src_ip:
            self._window_ip_counts[self._sources.key(packet.src_ip)] += 1

        return events

    def _close_window(self, closing_timestamp: float) -> List[Event]:
        """Wraps up the window that just ended -- checks it against the
        baseline first, then feeds its count into the baseline regardless
        (so the baseline keeps adapting even after we fire an alert)."""
        events: List[Event] = []
        count = self._window_count

        if len(self._baseline) >= self.min_baseline_samples:
            baseline_avg = sum(self._baseline) / len(self._baseline)
            if baseline_avg > 0 and count > self.multiplier * baseline_avg:
                top_key, top_count = (
                    self._window_ip_counts.most_common(1)[0]
                    if self._window_ip_counts
                    else ("unknown", 0)
                )
                top_ip, prefix_note = self._sources.source(top_key, top_key)
                details = (
                    f"{count} packets in {self.window_seconds:.0f}s window exceeds "
                    f"{self.multiplier}x baseline average ({baseline_avg:.1f} packets); "
                    f"top source: {top_ip} ({top_count} packets){prefix_note}"
                )
                events.append(
                    Event(
                        event_type=self.name,
                        source_ip=top_ip,
                        details=details,
                        timestamp=to_datetime(closing_timestamp),
                    )
                )

        self._baseline.append(count)
        return events


class DNSTunnelDetector(Detector):
    """Flags DNS query patterns that look like tunneling (exfil / C2).

    Tools like iodine, dnscat2 and DNS-based C2 smuggle data through DNS by
    encoding it into the query name and leaning on record types that return
    arbitrary data (TXT, NULL, CNAME). That leaves four observable
    fingerprints, and this detector scores a query on all of them:

      1. an over-long subdomain label (`max_subdomain_length`)
      2. a high-Shannon-entropy subdomain (`entropy_threshold`) -- encoded
         payloads look far more random than real hostnames
      3. a high per-source query rate in a rolling 60s window
         (`max_queries_per_minute`)
      4. a suspicious record type (`suspicious_query_types`)

    No single weak signal fires an alert on its own; a strong signal, or a
    suspicious query type combined with any elevated signal, does. The event
    details spell out exactly which signals tripped. A per-source cooldown
    keeps a sustained tunnel to one alert per `cooldown` seconds.
    """

    name = "DNS_TUNNEL"

    # queries in the rolling window are always measured over 60 seconds --
    # `max_queries_per_minute` is a per-minute figure by definition
    WINDOW_SECONDS = 60.0
    # score needed to raise an alert; strong signals are worth 2, elevated
    # ("close but under threshold") signals and a suspicious query type 1
    TRIGGER_SCORE = 2.0
    # same bounded-memory cap as PortScanDetector
    MAX_TRACKED_SOURCES = 10_000

    def __init__(
        self,
        max_subdomain_length: int = 50,
        max_queries_per_minute: int = 60,
        entropy_threshold: float = 3.5,
        suspicious_query_types: Optional[List[str]] = None,
        cooldown: float = 60.0,
        aggregate_prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
    ) -> None:
        # IPv6 sources are counted per aggregate_prefix_length prefix
        self._sources = _SourceAggregator(aggregate_prefix_length)
        self.max_subdomain_length = max_subdomain_length
        self.max_queries_per_minute = max_queries_per_minute
        self.entropy_threshold = entropy_threshold
        self.suspicious_query_types = [
            qtype.upper()
            for qtype in (
                suspicious_query_types
                if suspicious_query_types is not None
                else ["TXT", "NULL", "CNAME"]
            )
        ]
        self.cooldown = cooldown
        # source key -> deque of DNS query timestamps within the rolling window
        self._query_times: Dict[str, Deque[float]] = {}
        self._last_alert: Dict[str, float] = {}

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Scores one DNS query against all four tunneling signals and emits
        an event if the combined score crosses ``TRIGGER_SCORE``."""
        if packet.protocol not in ("UDP", "TCP") or not packet.src_ip:
            return []
        # DNS runs on port 53; sniffer.py only fills dns_qname for actual
        # queries (qr == 0), so a missing name means "not a DNS query".
        if 53 not in (packet.src_port, packet.dst_port) or not packet.dns_qname:
            return []

        now = packet.timestamp
        source = self._sources.key(packet.src_ip)
        times = _bounded_get(self._query_times, source, deque, self.MAX_TRACKED_SOURCES)
        times.append(now)
        cutoff = now - self.WINDOW_SECONDS
        while times and times[0] < cutoff:
            times.popleft()

        score = 0.0
        signals: List[str] = []

        labels = _subdomain_labels(packet.dns_qname)
        longest = max((len(label) for label in labels), default=0)
        if longest > self.max_subdomain_length:
            score += 2.0
            signals.append(f"subdomain length: {longest}")
        elif longest > self.max_subdomain_length * 0.6:
            score += 1.0
            signals.append(f"subdomain length: {longest} (elevated)")

        entropy = _shannon_entropy("".join(labels))
        if entropy > self.entropy_threshold:
            score += 2.0
            signals.append(f"entropy: {entropy:.1f}")
        elif entropy > self.entropy_threshold * 0.85:
            score += 1.0
            signals.append(f"entropy: {entropy:.1f} (elevated)")

        rate = len(times)
        if rate > self.max_queries_per_minute:
            score += 2.0
            signals.append(f"query rate: {rate}/min")
        elif rate > self.max_queries_per_minute * 0.75:
            score += 1.0
            signals.append(f"query rate: {rate}/min (elevated)")

        qtype = (packet.dns_qtype or "").upper()
        if qtype in self.suspicious_query_types:
            score += 1.0
            signals.append(f"query type: {qtype}")

        if score < self.TRIGGER_SCORE:
            return []

        last_alert = self._last_alert.get(source, float("-inf"))
        if now - last_alert < self.cooldown:
            return []

        _remember_alert(self._last_alert, source, now, self.MAX_TRACKED_SOURCES)
        source_ip, prefix_note = self._sources.source(source, packet.src_ip)
        details = (
            f"Suspicious DNS query for '{packet.dns_qname}' -- "
            + ", ".join(signals)
            + f" (score {score:.0f}/{self.TRIGGER_SCORE:.0f}){prefix_note}"
        )
        return [
            Event(
                event_type=self.name,
                source_ip=source_ip,
                details=details,
                timestamp=to_datetime(now),
            )
        ]


def _load_ja3_blocklist(path: str) -> FrozenSet[str]:
    """Reads a plain-text JA3 blocklist: one hash per line, blank lines and
    `#`-prefixed comments ignored. Hashes are lowercased so lookups are
    case-insensitive. A missing file just means an empty blocklist -- it's
    the shipped default path and most installs won't have populated it yet
    (see data/ja3_blocklist.txt), so this logs a warning rather than raising.
    """
    file_path = Path(path)
    if not file_path.exists():
        logger.warning(
            "JA3 blocklist file %s not found; TLSAnomalyDetector will not "
            "flag any JA3 hashes until one is supplied",
            file_path,
        )
        return frozenset()

    hashes = set()
    for line in file_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        hashes.add(line.lower())
    return frozenset(hashes)


class TLSAnomalyDetector(Detector):
    """Flags malicious-looking TLS handshakes: known-bad JA3 client
    fingerprints, and server certificates with C2-style red flags.

    JA3 (https://github.com/salesforce/ja3) fingerprints a TLS client by
    hashing its ClientHello -- SSL/TLS version, cipher list, extensions,
    elliptic curves, and elliptic curve point formats -- into a single MD5
    digest that's stable per TLS library/config, regardless of destination.
    Malware families and C2 frameworks tend to reuse the same TLS stack
    across infections, so a known-bad JA3 hash is a strong signal even when
    the destination IP/domain is brand new.

    Certificates get checked independently for signs of hastily-stood-up
    infrastructure: self-signed, expired/not-yet-valid, unusually
    short-lived, or very recently issued certs are all common on C2 servers,
    which don't tend to bother with (or can't get) a long-lived cert from a
    real CA the way a legitimate long-running service would.

    JA3 hashes and certificate fields are extracted upstream in
    src/sniffer.py (the actual TLS parsing lives in src/tls_parser.py) --
    this detector only deals with the already-parsed PacketInfo fields,
    mirroring how DNSTunnelDetector only looks at dns_qname/dns_qtype rather
    than parsing DNS packets itself.
    """

    name = "TLS_ANOMALY"
    # Bound on the alert cooldown table: certificates and ClientHellos from
    # random spoofed sources must not grow it without limit.
    MAX_TRACKED_SOURCES = 10_000

    def __init__(
        self,
        ja3_blocklist_path: str = "data/ja3_blocklist.txt",
        flag_self_signed: bool = True,
        flag_expired_certs: bool = True,
        flag_short_validity_days: int = 7,
        flag_recently_issued_days: int = 2,
        cooldown: float = 60.0,
    ) -> None:
        self.flag_self_signed = flag_self_signed
        self.flag_expired_certs = flag_expired_certs
        self.flag_short_validity_days = flag_short_validity_days
        self.flag_recently_issued_days = flag_recently_issued_days
        self.cooldown = cooldown
        # loaded once at construction -- see src/config.py, no config-reload
        # mechanism exists anywhere else in NetSentry either
        self._ja3_blocklist = _load_ja3_blocklist(ja3_blocklist_path)
        self._last_alert: Dict[str, float] = {}

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Checks a JA3-carrying packet (ClientHello) against the blocklist,
        or a certificate-carrying packet (Certificate message) against the
        four cert red flags -- whichever this particular packet has."""
        if packet.tls_ja3:
            event = self._check_ja3(packet)
            if event is not None:
                return [event]
        if packet.tls_cert_subject is not None:
            event = self._check_certificate(packet)
            if event is not None:
                return [event]
        return []

    def _on_cooldown(self, src_ip: str, now: float) -> bool:
        last_alert = self._last_alert.get(src_ip, float("-inf"))
        return now - last_alert < self.cooldown

    def _check_ja3(self, packet: PacketInfo) -> Optional[Event]:
        if not packet.src_ip or not packet.tls_ja3 or packet.tls_ja3.lower() not in self._ja3_blocklist:
            return None
        if self._on_cooldown(packet.src_ip, packet.timestamp):
            return None

        _remember_alert(self._last_alert, packet.src_ip, packet.timestamp, self.MAX_TRACKED_SOURCES)
        details = f"JA3 fingerprint {packet.tls_ja3} matches known-malicious blocklist"
        return Event(
            event_type=self.name,
            source_ip=packet.src_ip,
            details=details,
            timestamp=to_datetime(packet.timestamp),
        )

    def _check_certificate(self, packet: PacketInfo) -> Optional[Event]:
        signals: List[str] = []
        now = to_datetime(packet.timestamp)

        if self.flag_self_signed and packet.tls_cert_issuer == packet.tls_cert_subject:
            signals.append(f"self-signed certificate (subject: {packet.tls_cert_subject})")

        not_before = packet.tls_cert_not_before
        not_after = packet.tls_cert_not_after
        if self.flag_expired_certs and not_after is not None and not_after < now:
            signals.append(f"certificate expired (notAfter: {not_after.isoformat()})")
        if self.flag_expired_certs and not_before is not None and not_before > now:
            signals.append(f"certificate not yet valid (notBefore: {not_before.isoformat()})")

        if not_before is not None and not_after is not None:
            validity_days = (not_after - not_before).total_seconds() / 86400
            if validity_days < self.flag_short_validity_days:
                signals.append(
                    f"unusually short validity period ({validity_days:.1f} days)"
                )

            issued_days_ago = (now - not_before).total_seconds() / 86400
            if 0 <= issued_days_ago < self.flag_recently_issued_days:
                signals.append(f"recently issued ({issued_days_ago:.1f} days ago)")

        if not signals or not packet.src_ip:
            return None
        if self._on_cooldown(packet.src_ip, packet.timestamp):
            return None

        _remember_alert(self._last_alert, packet.src_ip, packet.timestamp, self.MAX_TRACKED_SOURCES)
        details = "Suspicious TLS certificate -- " + "; ".join(signals)
        return Event(
            event_type=self.name,
            source_ip=packet.src_ip,
            details=details,
            timestamp=now,
        )


def _load_ml_model(path: str) -> Optional[Dict[str, Any]]:
    """Loads the joblib-serialized model bundle produced by
    scripts/train_ml_model.py. Returns None (never raises) if the file is
    missing or fails to load -- MLAnomalyDetector treats that as "no model
    available yet" and disables itself for the run instead of crashing
    NetSentry, since this feature requires a trained model that a fresh
    install won't have.
    """
    file_path = Path(path)
    if not file_path.exists():
        logger.warning(
            "ML model file %s not found; MLAnomalyDetector is disabled for "
            "this run. Run 'python scripts/train_ml_model.py' first to train "
            "a model from your own captured traffic, then set ml_anomaly.model_path "
            "(or leave it at the default) and ml_anomaly.enabled: true in config.yaml.",
            file_path,
        )
        return None
    try:
        bundle = joblib.load(file_path)
    except Exception:  # noqa: BLE001 - any load failure just means no model
        logger.exception(
            "Failed to load ML model from %s; MLAnomalyDetector is disabled "
            "for this run. Run 'python scripts/train_ml_model.py' to "
            "(re)train a model.",
            file_path,
        )
        return None
    return bundle


class MLAnomalyDetector(Detector):
    """Flags source IPs whose recent traffic pattern looks statistically
    abnormal, using an offline-trained Isolation Forest or Random Forest
    model instead of a fixed threshold.

    Per-source-IP traffic features (packet rate, destination port/IP
    fan-out, packet size, protocol mix, SYN ratio -- see src/ml_features.py
    for the exact vector) are accumulated over a rolling
    `feature_window_seconds` window. Once a window closes with enough
    packets in it, the resulting feature vector is scored against the model
    loaded from `model_path`, and an event fires if the score crosses
    `anomaly_score_threshold`.

    The model itself is trained entirely offline by
    scripts/train_ml_model.py and only ever loaded here -- this class never
    fits anything, it just scores. If no model is present (or it fails to
    load), a warning explaining how to train one is logged once at startup
    and this detector quietly does nothing for the rest of the run, the same
    way TLSAnomalyDetector's JA3 blocklist check no-ops when the blocklist
    file is missing rather than crashing NetSentry.
    """

    name = "ML_ANOMALY"

    def __init__(
        self,
        model_path: str = "data/ml_model.joblib",
        algorithm: str = "isolation_forest",
        anomaly_score_threshold: float = -0.5,
        feature_window_seconds: float = 10.0,
        cooldown: float = 60.0,
        aggregate_prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
    ) -> None:
        self.model_path = model_path
        self.algorithm = algorithm
        self.anomaly_score_threshold = anomaly_score_threshold
        self.feature_window_seconds = feature_window_seconds
        self.cooldown = cooldown

        # loaded once at construction -- see src/config.py, no config-reload
        # mechanism exists anywhere else in NetSentry either
        self._bundle = _load_ml_model(model_path)
        # IPv6 sources are windowed per aggregate_prefix_length prefix
        self._windows = ml_features.SourceIPFeatureWindows(
            feature_window_seconds, aggregate_prefix_length=aggregate_prefix_length
        )
        self._last_alert: Dict[str, float] = {}

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Feeds the packet into its source IP's feature window; once that
        window closes, scores the resulting feature vector and alerts if it
        crosses `anomaly_score_threshold`. No-ops entirely if no model was
        loaded."""
        bundle = self._bundle
        if bundle is None:
            return []

        vector = self._windows.add_packet(packet)
        # add_packet only completes a window for packets with a source IP
        source_ip = packet.src_ip
        if vector is None or source_ip is None:
            return []

        score = self._score(bundle, vector)
        if score >= self.anomaly_score_threshold:
            return []

        key = self._windows.key(source_ip)
        last_alert = self._last_alert.get(key, float("-inf"))
        if packet.timestamp - last_alert < self.cooldown:
            return []

        _remember_alert(self._last_alert, key, packet.timestamp, ml_features.SourceIPFeatureWindows.MAX_TRACKED_SOURCES)
        details = self._describe(bundle, vector, score)
        if key != source_ip:
            details += f"; source prefix {key}"
        return [
            Event(
                event_type=self.name,
                source_ip=source_ip,
                details=details,
                timestamp=to_datetime(packet.timestamp),
            )
        ]

    def _score(self, bundle: Dict[str, Any], vector: List[float]) -> float:
        """Scores one feature vector on a single "lower is more anomalous"
        scale, so one `anomaly_score_threshold` works for either algorithm:

          - isolation_forest: IsolationForest.decision_function's own score,
            roughly in [-0.5, 0.5], negative meaning anomalous. Used as-is.
          - random_forest: no equivalent decision_function, so this maps
            RandomForestClassifier.predict_proba's P(anomaly) onto the same
            convention via `1 - 2 * P(anomaly)` -- P(anomaly)=1 (the model is
            sure this is anomalous) becomes -1, P(anomaly)=0 becomes +1.
        """
        model = bundle["model"]
        algorithm = bundle.get("algorithm", self.algorithm)
        sample = [vector]
        if algorithm == "random_forest":
            classes = list(getattr(model, "classes_", [0, 1]))
            anomaly_index = classes.index(1) if 1 in classes else len(classes) - 1
            proba = model.predict_proba(sample)[0][anomaly_index]
            return 1.0 - 2.0 * proba
        return float(model.decision_function(sample)[0])

    def _describe(self, bundle: Dict[str, Any], vector: List[float], score: float) -> str:
        """Human-readable details string: the score plus whichever raw
        features are most unusual against the training set's mean/std, when
        the loaded model bundle carries them (it does when trained via
        scripts/train_ml_model.py); otherwise just the raw feature values."""
        names = bundle.get("feature_names") or ml_features.FEATURE_NAMES
        mean = bundle.get("feature_mean")
        std = bundle.get("feature_std")
        raw = ", ".join(f"{name}={value:.2f}" for name, value in zip(names, vector, strict=False))

        if mean and std and len(mean) == len(vector) and len(std) == len(vector):
            z_scores = [
                (name, (value - m) / s if s else 0.0)
                for name, value, m, s in zip(names, vector, mean, std, strict=False)
            ]
            top = sorted(z_scores, key=lambda item: abs(item[1]), reverse=True)[:3]
            unusual = ", ".join(f"{name} (z={z:.1f})" for name, z in top)
            return (
                f"Anomalous traffic pattern (score {score:.3f}, threshold "
                f"{self.anomaly_score_threshold:.3f}) -- most unusual: {unusual}; "
                f"raw features: {raw}"
            )

        return (
            f"Anomalous traffic pattern (score {score:.3f}, threshold "
            f"{self.anomaly_score_threshold:.3f}); raw features: {raw}"
        )


class BruteForceDetector(Detector):
    """Flags repeated login attempts against SSH, RDP, SMB and friends.

    Counts *new* TCP connection attempts only (SYN set, ACK not) to the
    monitored login ports -- password-guessing tools open a fresh connection
    for every guess (or every handful), while a legit user opens one and
    keeps using it, so counting every packet would make one long session
    look like an attack. Two patterns are checked in a sliding
    `window_seconds` window:

      1. single-target: one source IP hammering one host:port past
         `max_attempts` (or that service's `per_service_thresholds` entry)
      2. multi-target: one source IP spreading attempts across several
         hosts/services past `multi_target_threshold` in total -- credential
         spraying / lateral movement, which deliberately stays under the
         per-target threshold

    NetSentry only sees headers, so this counts connection attempts -- it
    can't tell whether a login actually failed.
    """

    name = "BRUTE_FORCE"

    # same defaults as BruteForceConfig.monitored_ports in src/config.py
    DEFAULT_MONITORED_PORTS: Dict[str, List[int]] = {
        "SSH": [22],
        "RDP": [3389],
        "FTP": [21],
        "Telnet": [23],
        "SMB": [445],
        "MySQL": [3306],
        "PostgreSQL": [5432],
        "VNC": [5900],
    }
    # cap on tracked (src, dst, port) keys / source IPs / cooldown entries,
    # so a flood of spoofed source IPs can't grow memory without bound --
    # once it's hit, the least recently active key gets dropped first
    MAX_TRACKED_KEYS = 10_000
    # cap on timestamps kept per key; counts saturate here, which is far
    # above any sane threshold
    MAX_ATTEMPTS_PER_KEY = 10_000
    # how many targets a multi-target alert lists before truncating
    MAX_LISTED_TARGETS = 10

    def __init__(
        self,
        monitored_ports: Optional[Dict[str, Any]] = None,
        max_attempts: int = 10,
        window_seconds: float = 60.0,
        per_service_thresholds: Optional[Dict[str, int]] = None,
        multi_target_threshold: int = 20,
        cooldown: float = 60.0,
        aggregate_prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
    ) -> None:
        # monitored_ports maps service name -> port or list of ports. IPv6
        # sources are counted per aggregate_prefix_length prefix
        self._sources = _SourceAggregator(aggregate_prefix_length)
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.multi_target_threshold = multi_target_threshold
        self.cooldown = cooldown
        # dst_port -> service name
        self._services: Dict[int, str] = {}
        for service, ports in (
            monitored_ports if monitored_ports is not None else self.DEFAULT_MONITORED_PORTS
        ).items():
            for port in [ports] if isinstance(ports, int) else ports:
                self._services[int(port)] = service
        # lowercased service name -> threshold, so "rdp" and "RDP" both work
        self._thresholds: Dict[str, int] = {
            service.lower(): int(limit)
            for service, limit in (per_service_thresholds or {}).items()
        }
        # (src_ip, dst_ip, dst_port) -> deque of attempt timestamps
        self._attempts: Dict[Tuple[str, str, int], Deque[float]] = {}
        # src_ip -> deque of (timestamp, (dst_ip, dst_port), service) across
        # every monitored target, for the multi-target pattern
        self._source_attempts: Dict[str, Deque[Tuple[float, Tuple[str, int], str]]] = {}
        self._last_alert: Dict[str, float] = {}

    def _touch(self, store: Dict[Any, Deque[Any]], key: Any) -> Deque[Any]:
        """store[key], created if missing. Re-inserts the key so dict order
        doubles as least-recently-active-first, and evicts the oldest key
        once store is at MAX_TRACKED_KEYS."""
        entries = store.pop(key, None)
        if entries is None:
            if len(store) >= self.MAX_TRACKED_KEYS:
                del store[next(iter(store))]
            entries = deque(maxlen=self.MAX_ATTEMPTS_PER_KEY)
        store[key] = entries
        return entries

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Records a connection attempt to a monitored login port and checks
        both the single-target and multi-target thresholds."""
        if not packet.src_ip or not packet.dst_ip or packet.protocol != "TCP":
            return []
        if not packet.is_syn or packet.dst_port is None:
            return []
        service = self._services.get(packet.dst_port)
        if service is None:
            return []

        now = packet.timestamp
        cutoff = now - self.window_seconds
        target = (packet.dst_ip, packet.dst_port)
        source = self._sources.key(packet.src_ip)

        attempts = self._touch(self._attempts, (source, *target))
        attempts.append(now)
        while attempts and attempts[0] < cutoff:
            attempts.popleft()

        source_attempts = self._touch(self._source_attempts, source)
        source_attempts.append((now, target, service))
        while source_attempts and source_attempts[0][0] < cutoff:
            source_attempts.popleft()

        threshold = self._thresholds.get(service.lower(), self.max_attempts)
        targets = {t for _, t, _ in source_attempts}
        if len(attempts) >= threshold:
            details = (
                f"{service} brute force: {len(attempts)} attempts to "
                f"{format_endpoint(packet.dst_ip, packet.dst_port)} in {self.window_seconds:.0f}s "
                f"(threshold: {threshold}); pattern: single-target"
            )
        elif len(targets) >= 2 and len(source_attempts) >= self.multi_target_threshold:
            services = sorted({s for _, _, s in source_attempts})
            listed = sorted(targets)[: self.MAX_LISTED_TARGETS]
            target_list = ", ".join(format_endpoint(ip, port) for ip, port in listed)
            if len(targets) > len(listed):
                target_list += ", ..."
            details = (
                f"{'/'.join(services)} brute force: {len(source_attempts)} attempts "
                f"across {len(targets)} targets in {self.window_seconds:.0f}s "
                f"(threshold: {self.multi_target_threshold}); pattern: multi-target; "
                f"targets: {target_list}"
            )
        else:
            return []

        last_alert = self._last_alert.get(source, float("-inf"))
        if now - last_alert < self.cooldown:
            return []

        _remember_alert(self._last_alert, source, now, self.MAX_TRACKED_KEYS)
        source_ip, prefix_note = self._sources.source(source, packet.src_ip)
        return [
            Event(
                event_type=self.name,
                source_ip=source_ip,
                details=details + prefix_note,
                timestamp=to_datetime(now),
            )
        ]


class ICMPDetector(Detector):
    """Flags ICMP floods, ping sweeps and oversized pings.

    Only ICMP echo requests (type 8) are looked at -- echo replies and error
    messages (destination unreachable, time exceeded, ...) are what a busy
    host sends *back*, so counting them would flag the victim instead of the
    sender. Three independent checks, each raising its own event type:

      1. ICMP_FLOOD: one source IP sending `flood_max_packets` echo requests
         within `flood_window_seconds`
      2. PING_SWEEP: one source IP pinging `sweep_max_hosts` distinct
         destination IPs within `sweep_window_seconds` -- host discovery,
         the usual first step of network reconnaissance
      3. ICMP_OVERSIZED: a single echo request bigger than
         `large_packet_bytes` -- ping-of-death style packets, or data being
         smuggled through ICMP tunneling (only when `flag_large_packets`)

    Cooldowns are tracked per (source IP, event type), so an ongoing flood
    doesn't hide a sweep from the same source.
    """

    # this detector raises the three event types below rather than `name`,
    # which is just what the engine calls it in logs
    name = "ICMP"
    FLOOD_EVENT = "ICMP_FLOOD"
    SWEEP_EVENT = "PING_SWEEP"
    OVERSIZED_EVENT = "ICMP_OVERSIZED"

    ECHO_REQUEST = 8
    # the ICMPv6 echo request (protocol "ICMPv6"), counted the same way
    ICMPV6_ECHO_REQUEST = 128
    # same memory caps as BruteForceDetector: tracked source IPs (and
    # cooldown entries) are capped, dropping the least recently active one
    # first, so a spoofed-source flood can't grow memory without bound...
    MAX_TRACKED_SOURCES = 10_000
    # ...and so are the timestamps / destination hosts kept per source
    MAX_PACKETS_PER_SOURCE = 10_000
    MAX_HOSTS_PER_SOURCE = 1_000
    # how many hosts a sweep alert lists
    MAX_LISTED_HOSTS = 10

    def __init__(
        self,
        flood_max_packets: int = 100,
        flood_window_seconds: float = 10.0,
        sweep_max_hosts: int = 15,
        sweep_window_seconds: float = 30.0,
        flag_large_packets: bool = True,
        large_packet_bytes: int = 1000,
        cooldown: float = 60.0,
        aggregate_prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
    ) -> None:
        # IPv6 sources are counted per aggregate_prefix_length prefix
        self._sources = _SourceAggregator(aggregate_prefix_length)
        self.flood_max_packets = flood_max_packets
        self.flood_window_seconds = flood_window_seconds
        self.sweep_max_hosts = sweep_max_hosts
        self.sweep_window_seconds = sweep_window_seconds
        self.flag_large_packets = flag_large_packets
        self.large_packet_bytes = large_packet_bytes
        self.cooldown = cooldown
        # per-source caps never go below the thresholds, or nothing could fire
        self._max_packets = max(self.MAX_PACKETS_PER_SOURCE, flood_max_packets)
        self._max_hosts = max(self.MAX_HOSTS_PER_SOURCE, sweep_max_hosts)
        # src_ip -> deque of echo request timestamps (flood)
        self._echo_times: Dict[str, Deque[float]] = {}
        # src_ip -> {dst_ip: last_seen_timestamp}, oldest first (sweep)
        self._hosts_by_ip: Dict[str, Dict[str, float]] = {}
        # (src_ip, event_type) -> last alert timestamp
        self._last_alert: Dict[Tuple[str, str], float] = {}

    def _touch(self, store: Dict[Any, Any], key: Any, factory: Callable[[], Any]) -> Any:
        """store[key], created with factory() if missing. Re-inserts the key
        so dict order doubles as least-recently-active-first, and evicts the
        oldest key once store is at MAX_TRACKED_SOURCES."""
        entries = store.pop(key, None)
        if entries is None:
            if len(store) >= self.MAX_TRACKED_SOURCES:
                del store[next(iter(store))]
            entries = factory()
        store[key] = entries
        return entries

    def _alert(self, packet: PacketInfo, event_type: str, details: str, source: str = "") -> List[Event]:
        """One event for packet.src_ip (or, for an aggregated IPv6 source,
        its prefix's most active address), unless the source key is still
        on cooldown for this event_type."""
        if not packet.src_ip:  # process_packet only gets here for packets that have one
            return []
        source = source or packet.src_ip
        source_ip, prefix_note = self._sources.source(source, packet.src_ip)
        details += prefix_note
        key = (source, event_type)
        now = packet.timestamp
        last_alert = self._last_alert.get(key, float("-inf"))
        if now - last_alert < self.cooldown:
            return []
        self._last_alert.pop(key, None)
        if len(self._last_alert) >= self.MAX_TRACKED_SOURCES:
            del self._last_alert[next(iter(self._last_alert))]
        self._last_alert[key] = now
        return [
            Event(
                event_type=event_type,
                source_ip=source_ip,
                details=details,
                timestamp=to_datetime(now),
            )
        ]

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Records an echo request and checks it against the flood, sweep
        and oversized-packet thresholds -- can return more than one event."""
        if not packet.src_ip:
            return []
        if (packet.protocol, packet.icmp_type) not in (
            ("ICMP", self.ECHO_REQUEST),
            ("ICMPv6", self.ICMPV6_ECHO_REQUEST),
        ):
            return []

        now = packet.timestamp
        events: List[Event] = []
        source = self._sources.key(packet.src_ip)

        times = self._touch(
            self._echo_times, source, lambda: deque(maxlen=self._max_packets)
        )
        times.append(now)
        cutoff = now - self.flood_window_seconds
        while times and times[0] < cutoff:
            times.popleft()
        if len(times) >= self.flood_max_packets:
            rate = len(times) / self.flood_window_seconds
            events += self._alert(
                packet,
                self.FLOOD_EVENT,
                f"ICMP flood: {len(times)} echo requests in {self.flood_window_seconds:.0f}s "
                f"(~{rate:.1f}/s, threshold: {self.flood_max_packets}){target_note(packet.dst_ip)}",
                source,
            )

        if packet.dst_ip:
            hosts = self._touch(self._hosts_by_ip, source, dict)
            # re-insert so the dict stays ordered oldest-seen first, which
            # lets expiry stop at the first host still inside the window
            hosts.pop(packet.dst_ip, None)
            hosts[packet.dst_ip] = now
            cutoff = now - self.sweep_window_seconds
            while hosts:
                oldest = next(iter(hosts))
                if hosts[oldest] >= cutoff:
                    break
                del hosts[oldest]
            if len(hosts) > self._max_hosts:
                del hosts[next(iter(hosts))]
            if len(hosts) >= self.sweep_max_hosts:
                recent = list(hosts)[-self.MAX_LISTED_HOSTS:]
                events += self._alert(
                    packet,
                    self.SWEEP_EVENT,
                    f"Ping sweep: {len(hosts)} distinct hosts probed in "
                    f"{self.sweep_window_seconds:.0f}s (threshold: {self.sweep_max_hosts}); "
                    f"recent hosts: {recent}",
                    source,
                )

        if self.flag_large_packets and packet.length > self.large_packet_bytes:
            events += self._alert(
                packet,
                self.OVERSIZED_EVENT,
                f"Oversized ICMP echo request: {packet.length} bytes to {packet.dst_ip} "
                f"(threshold: {self.large_packet_bytes} bytes)",
                source,
            )

        return events


class DHCPDetector(Detector):
    """Flags DHCP starvation and rogue DHCP servers.

      1. DHCP_STARVATION: one Ethernet source MAC sending DISCOVER/REQUEST
         messages for `starvation_max_clients` distinct client MACs (the
         BOOTP chaddr field) within `starvation_window_seconds`. A normal
         host only ever asks for itself; tools like Yersinia or DHCPStarv
         fake a fresh chaddr per request to drain the address pool.
      2. ROGUE_DHCP_SERVER: an OFFER/ACK from a server (option 54, or the IP
         source if that's missing) that isn't trusted. Trusted means listed
         in `trusted_servers`, covered by the global whitelist, or -- only
         when `trusted_servers` is empty and `learn_trusted_server` is on --
         the first server seen in the first `learning_seconds` of capture.
         With nothing trusted at all, `alert_on_multiple_servers` instead
         alerts once a second distinct server answers within
         `server_window_seconds`.

    DISCOVERs come from 0.0.0.0, so starvation events keep the packet's IP
    as source_ip (like ARP spoofing, which also puts the MACs in the
    details) and are tracked/cooled down per source MAC. Rogue server events
    use the server's IP. Cooldowns are per (source, event type).
    """

    # this detector raises the two event types below rather than `name`,
    # which is just what the engine calls it in logs
    name = "DHCP"
    STARVATION_EVENT = "DHCP_STARVATION"
    ROGUE_EVENT = "ROGUE_DHCP_SERVER"

    CLIENT_MESSAGES = frozenset({"DISCOVER", "REQUEST"})
    # server message type -> how a rogue alert describes it
    SERVER_MESSAGES = {"OFFER": "offered a lease", "ACK": "acknowledged a lease"}
    # same memory caps as ICMPDetector: tracked source MACs, servers and
    # cooldown entries are capped (least recently active dropped first)...
    MAX_TRACKED_SOURCES = 10_000
    # ...and so are the client MACs kept per source
    MAX_CLIENTS_PER_SOURCE = 1_000
    # how many client MACs a starvation alert lists
    MAX_LISTED_CLIENTS = 10

    def __init__(
        self,
        starvation_max_clients: int = 20,
        starvation_window_seconds: float = 30.0,
        trusted_servers: Optional[List[str]] = None,
        learn_trusted_server: bool = True,
        learning_seconds: float = 120.0,
        alert_on_multiple_servers: bool = True,
        server_window_seconds: float = 300.0,
        cooldown: float = 60.0,
        whitelist: Optional[List[str]] = None,
    ) -> None:
        # whitelist = the global config whitelist; whitelisted server IPs
        # count as trusted, same as everywhere else the whitelist applies
        self.starvation_max_clients = starvation_max_clients
        self.starvation_window_seconds = starvation_window_seconds
        self.trusted_servers = {_normalize_ip(s) for s in (trusted_servers or [])}
        self.learn_trusted_server = learn_trusted_server
        self.learning_seconds = learning_seconds
        self.alert_on_multiple_servers = alert_on_multiple_servers
        self.server_window_seconds = server_window_seconds
        self.cooldown = cooldown
        self._whitelist_networks = parse_networks(whitelist, "whitelist")
        # the server trusted by learning mode, if any
        self.learned_server: Optional[str] = None
        # learning window closes this long after the first packet seen
        self._learning_until: Optional[float] = None
        self._max_clients = max(self.MAX_CLIENTS_PER_SOURCE, starvation_max_clients)
        # src_mac -> {chaddr: last_seen_timestamp}, oldest first
        self._clients_by_mac: Dict[str, Dict[str, float]] = {}
        # server IP -> last_seen_timestamp, oldest first (multi-server mode)
        self._servers_seen: Dict[str, float] = {}
        # (src_mac or server IP, event_type) -> last alert timestamp
        self._last_alert: Dict[Tuple[str, str], float] = {}

    def _touch(self, store: Dict[Any, Any], key: Any, value: Any) -> Any:
        """Sets store[key] (keeping an existing value if there is one),
        re-inserting it so dict order doubles as least-recently-active-first,
        and evicts the oldest key once store is at MAX_TRACKED_SOURCES."""
        existing = store.pop(key, None)
        if existing is None:
            if len(store) >= self.MAX_TRACKED_SOURCES:
                del store[next(iter(store))]
            existing = value
        store[key] = existing
        return existing

    @staticmethod
    def _expire(entries: Dict[str, float], cutoff: float) -> None:
        """Drops entries last seen before cutoff -- entries are kept oldest
        first, so this stops at the first one still inside the window."""
        while entries:
            oldest = next(iter(entries))
            if entries[oldest] >= cutoff:
                break
            del entries[oldest]

    def _alert(
        self, key: str, event_type: str, source_ip: str, now: float, details: str
    ) -> List[Event]:
        """One event, unless key is still on cooldown for this event_type."""
        alert_key = (key, event_type)
        last_alert = self._last_alert.get(alert_key, float("-inf"))
        if now - last_alert < self.cooldown:
            return []
        self._last_alert.pop(alert_key, None)
        if len(self._last_alert) >= self.MAX_TRACKED_SOURCES:
            del self._last_alert[next(iter(self._last_alert))]
        self._last_alert[alert_key] = now
        return [
            Event(
                event_type=event_type,
                source_ip=source_ip,
                details=details,
                timestamp=to_datetime(now),
            )
        ]

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Routes DHCP client messages to the starvation check and server
        replies to the rogue server check; everything else is ignored."""
        if self._learning_until is None:
            self._learning_until = packet.timestamp + self.learning_seconds
        if packet.protocol != "UDP" or not packet.dhcp_message_type:
            return []
        if packet.dhcp_message_type in self.CLIENT_MESSAGES:
            return self._check_starvation(packet)
        if packet.dhcp_message_type in self.SERVER_MESSAGES:
            return self._check_server(packet)
        return []

    def _check_starvation(self, packet: PacketInfo) -> List[Event]:
        # clients send from UDP 68; a relay agent forwards *every* client's
        # request from port 67 under its own MAC, which would otherwise look
        # exactly like starvation
        if packet.src_port != 68 or not packet.src_mac or not packet.dhcp_chaddr:
            return []

        now = packet.timestamp
        clients = self._touch(self._clients_by_mac, packet.src_mac, {})
        clients.pop(packet.dhcp_chaddr, None)
        clients[packet.dhcp_chaddr] = now
        self._expire(clients, now - self.starvation_window_seconds)
        if len(clients) > self._max_clients:
            del clients[next(iter(clients))]
        if len(clients) < self.starvation_max_clients:
            return []

        recent = list(clients)[-self.MAX_LISTED_CLIENTS:]
        details = (
            f"DHCP starvation: {len(clients)} distinct client MACs from {packet.src_mac} "
            f"in {self.starvation_window_seconds:.0f}s "
            f"(threshold: {self.starvation_max_clients}); recent client MACs: {recent}"
        )
        return self._alert(
            packet.src_mac, self.STARVATION_EVENT, packet.src_ip or "0.0.0.0", now, details
        )

    def _is_trusted(self, server: str) -> bool:
        if server in self.trusted_servers or server == self.learned_server:
            return True
        return in_networks(server, self._whitelist_networks)

    def _check_server(self, packet: PacketInfo) -> List[Event]:
        server = _normalize_ip(packet.dhcp_server_id or packet.src_ip or "")
        if not server or self._is_trusted(server):
            return []

        now = packet.timestamp
        action = self.SERVER_MESSAGES[packet.dhcp_message_type or ""]
        seen_as = f"client {packet.dhcp_chaddr}, server MAC {packet.src_mac}"

        if self.trusted_servers or self.learned_server:
            trusted = sorted(self.trusted_servers) or [f"{self.learned_server} (learned)"]
            details = (
                f"Rogue DHCP server {server} {action} (trusted: {', '.join(trusted)}); {seen_as}"
            )
            return self._alert(server, self.ROGUE_EVENT, server, now, details)

        if self.learn_trusted_server and self._learning_until is not None and now <= self._learning_until:
            self.learned_server = server
            logger.warning(
                "No dhcp.trusted_servers configured -- learned DHCP server %s (MAC %s) "
                "as trusted. Set dhcp.trusted_servers explicitly so a rogue server that "
                "was already present can never be learned instead.",
                server,
                packet.src_mac,
            )
            return []

        if not self.alert_on_multiple_servers:
            return []
        self._touch(self._servers_seen, server, now)
        self._servers_seen[server] = now
        self._expire(self._servers_seen, now - self.server_window_seconds)
        others = [s for s in self._servers_seen if s != server]
        if not others:
            return []
        details = (
            f"Multiple DHCP servers answering within {self.server_window_seconds:.0f}s: "
            f"{server} {action}, also seen: {', '.join(others)} "
            f"(no trusted servers configured); {seen_as}"
        )
        return self._alert(server, self.ROGUE_EVENT, server, now, details)


@dataclass
class _BeaconTrack:
    """BeaconingDetector's state for one (src_ip, dst_ip, dst_port) triple."""

    # start times of the connection events seen within the observation
    # window, oldest first (bursts already collapsed into one)
    events: Deque[float]
    # last time a new connection (TCP SYN, or any UDP packet) was seen --
    # what bursts are collapsed against and expiry keys off of
    last_seen: float = float("-inf")
    last_evaluated: float = float("-inf")


def _is_internal(addr: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """True for anything that isn't a public unicast address: RFC1918,
    loopback, link-local, CGNAT, documentation ranges, broadcast and
    multicast (Python counts multicast as global, but mDNS/SSDP-style
    chatter never leaves the local network), and for IPv6 unique local and
    link-local addresses -- the shared definition from src/addresses.py."""
    return not is_public_address(addr)


def _format_span(seconds: float) -> str:
    """'45s', '31 min' or '5.5 h' -- whichever reads best."""
    if seconds < 120:
        return f"{seconds:.0f}s"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


class BeaconingDetector(Detector):
    """Flags hosts calling the same destination back at suspiciously regular
    intervals -- the check-in pattern of malware polling its command-and-
    control (C2) server for instructions.

    Works per (source IP, destination IP, destination port) triple and only
    counts *new* connections: TCP SYNs (ACK not set), and the first UDP
    packet of a triple after BURST_GAP_SECONDS of silence. Connections to a
    triple closer together than BURST_GAP_SECONDS collapse into one
    connection event, so an app opening several parallel sockets is one
    beat, not several.

    Once a triple has `min_connections` events within
    `observation_window_seconds` (re-checked at most every
    `evaluate_every_seconds`), the intervals between consecutive events are
    measured. Intervals outside [`min_interval_seconds`,
    `max_interval_seconds`] are dropped; the rest are compared against their
    median. An interval within the tolerance band around the median -- or
    around a whole multiple of it, i.e. a missed beat -- is on-beat. If at
    least MIN_ON_BEAT_RATIO of the intervals are on-beat, the coefficient of
    variation (stdev / mean) of the on-beat intervals is the jitter, and the
    triple alerts when it's at or below `max_jitter_ratio`. A single late
    connection or one-off manual visit is left out instead of failing the
    whole series.

    Traffic with both ends internal is skipped unless `include_internal` is
    on, as are `ignore_ports` (on either end) and `ignore_destinations`.
    Cooldowns are per triple, so one beacon never hides another from the
    same host. The destination is set as the event's destination_ip, so
    threat intel looks up the likely C2 server, not just the beaconing host.
    """

    name = "BEACONING"

    # connections to one triple closer together than this are one event
    BURST_GAP_SECONDS = 1.0
    # share of in-range intervals that must be on-beat, and of
    # min_connections - 1 that must be on-beat intervals
    MIN_ON_BEAT_RATIO = 0.8
    # the on-beat band is +/- this many times max_jitter_ratio around the
    # median (roughly two standard deviations), capped at MAX_TOLERANCE so
    # bands around neighbouring multiples of the median never meet
    TOLERANCE_FACTOR = 2.0
    MAX_TOLERANCE = 0.5
    # same memory caps as BruteForceDetector: tracked triples (and cooldown
    # entries) are capped, dropping the least recently active one first, so
    # scanning or spoofed traffic can't grow memory without bound...
    MAX_TRACKED_KEYS = 10_000
    # ...and so are the connection events kept per triple
    MAX_EVENTS_PER_KEY = 1_000

    def __init__(
        self,
        min_connections: int = 12,
        observation_window_seconds: float = 3600.0,
        max_jitter_ratio: float = 0.15,
        min_interval_seconds: float = 5.0,
        max_interval_seconds: float = 900.0,
        ignore_ports: Optional[List[int]] = None,
        ignore_destinations: Optional[List[str]] = None,
        include_internal: bool = False,
        evaluate_every_seconds: float = 30.0,
        cooldown: float = 3600.0,
    ) -> None:
        self.min_connections = min_connections
        self.observation_window_seconds = observation_window_seconds
        self.max_jitter_ratio = max_jitter_ratio
        self.min_interval_seconds = min_interval_seconds
        self.max_interval_seconds = max_interval_seconds
        self.ignore_ports = {
            int(port)
            for port in (ignore_ports if ignore_ports is not None else [53, 123, 67, 68, 5353, 1900])
        }
        self._ignore_networks = parse_networks(ignore_destinations, "beaconing.ignore_destinations")
        self.include_internal = include_internal
        self.evaluate_every_seconds = evaluate_every_seconds
        self.cooldown = cooldown
        self._tolerance = min(self.MAX_TOLERANCE, self.TOLERANCE_FACTOR * max_jitter_ratio)
        self._min_on_beat = max(2, math.ceil(self.MIN_ON_BEAT_RATIO * (min_connections - 1)))
        # per-triple cap never goes below the threshold, or nothing could fire
        self._max_events = max(self.MAX_EVENTS_PER_KEY, min_connections)
        # (src_ip, dst_ip, dst_port) -> state, least recently active first
        self._tracks: Dict[Tuple[str, str, int], _BeaconTrack] = {}
        # (src_ip, dst_ip, dst_port) -> last alert timestamp
        self._last_alert: Dict[Tuple[str, str, int], float] = {}

    def _touch(self, key: Tuple[str, str, int]) -> _BeaconTrack:
        """self._tracks[key], created if missing. Re-inserts the key so dict
        order doubles as least-recently-active-first, and evicts the oldest
        key once the store is at MAX_TRACKED_KEYS."""
        track = self._tracks.pop(key, None)
        if track is None:
            if len(self._tracks) >= self.MAX_TRACKED_KEYS:
                del self._tracks[next(iter(self._tracks))]
            track = _BeaconTrack(events=deque(maxlen=self._max_events))
        self._tracks[key] = track
        return track

    def _expire_idle(self, now: float) -> None:
        """Drops triples with no new connection within the observation
        window -- they're kept least recently active first, so this stops at
        the first one still active."""
        cutoff = now - self.observation_window_seconds
        while self._tracks:
            oldest = next(iter(self._tracks))
            if self._tracks[oldest].last_seen >= cutoff:
                break
            del self._tracks[oldest]

    def _is_candidate(self, packet: PacketInfo) -> bool:
        """New-connection packets of a triple worth tracking at all."""
        if not packet.src_ip or not packet.dst_ip or packet.dst_port is None:
            return False
        if packet.protocol == "TCP":
            if not packet.is_syn:
                return False
        elif packet.protocol != "UDP":
            return False
        if packet.dst_port in self.ignore_ports or packet.src_port in self.ignore_ports:
            return False
        try:
            src = ip_from_text(packet.src_ip)
            dst = ip_from_text(packet.dst_ip)
        except ValueError:
            return False
        if not self.include_internal and _is_internal(src) and _is_internal(dst):
            return False
        return not in_networks(dst, self._ignore_networks)

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Records a new connection for this packet's triple and, at most
        every `evaluate_every_seconds`, checks the triple's connection
        intervals for a regular beat."""
        if not self._is_candidate(packet):
            return []
        # _is_candidate already turned away packets missing any of these
        src_ip, dst_ip, dst_port = packet.src_ip, packet.dst_ip, packet.dst_port
        if src_ip is None or dst_ip is None or dst_port is None:
            return []

        now = packet.timestamp
        self._expire_idle(now)
        key = (src_ip, dst_ip, dst_port)
        track = self._touch(key)
        gap = now - track.last_seen
        track.last_seen = max(track.last_seen, now)
        if gap < self.BURST_GAP_SECONDS:
            return []

        events = track.events
        events.append(now)
        cutoff = now - self.observation_window_seconds
        while events and events[0] < cutoff:
            events.popleft()
        if len(events) < self.min_connections:
            return []
        if now - track.last_evaluated < self.evaluate_every_seconds:
            return []
        last_alert = self._last_alert.get(key, float("-inf"))
        if now - last_alert < self.cooldown:
            return []

        track.last_evaluated = now
        beat = self._measure(list(events))
        if beat is None:
            return []
        median, mean, jitter, missed, irregular = beat

        self._last_alert.pop(key, None)
        if len(self._last_alert) >= self.MAX_TRACKED_KEYS:
            del self._last_alert[next(iter(self._last_alert))]
        self._last_alert[key] = now
        details = (
            f"Beaconing: {packet.src_ip} -> {format_endpoint(packet.dst_ip, packet.dst_port)} every "
            f"~{median:.0f}s (jitter {jitter:.0%}, {len(events)} connections over "
            f"{_format_span(events[-1] - events[0])}); median interval {median:.1f}s, "
            f"mean {mean:.1f}s, threshold {self.max_jitter_ratio:.0%}"
        )
        if missed:
            details += f", {missed} missed beat{'s' if missed != 1 else ''}"
        if irregular:
            details += f", {irregular} irregular interval{'s' if irregular != 1 else ''} ignored"
        return [
            Event(
                event_type=self.name,
                source_ip=src_ip,
                details=details,
                timestamp=to_datetime(now),
                # the likely C2 server -- what threat intel should look up
                destination_ip=packet.dst_ip,
            )
        ]

    def _measure(self, events: List[float]) -> Optional[Tuple[float, float, float, int, int]]:
        """(median, mean, jitter, missed beats, irregular intervals) for a
        series of connection times that beats regularly enough to alert on,
        or None if it doesn't."""
        intervals = [
            later - earlier
            for earlier, later in zip(events, events[1:], strict=False)
            if self.min_interval_seconds <= later - earlier <= self.max_interval_seconds
        ]
        if len(intervals) < self._min_on_beat:
            return None

        median = statistics.median(intervals)
        if median <= 0:
            return None
        on_beat: List[float] = []
        missed = 0
        for interval in intervals:
            # an interval near 2x, 3x... the median is a beat (or more) that
            # never arrived -- normalize it back to one beat's worth
            beats = max(1, round(interval / median))
            if abs(interval / beats - median) <= self._tolerance * median:
                on_beat.append(interval / beats)
                missed += beats - 1
        if len(on_beat) < self._min_on_beat:
            return None
        if len(on_beat) < self.MIN_ON_BEAT_RATIO * len(intervals):
            return None

        mean = statistics.mean(on_beat)
        jitter = statistics.stdev(on_beat) / mean
        if jitter > self.max_jitter_ratio:
            return None
        return median, mean, jitter, missed, len(intervals) - len(on_beat)


_MB = 1024 * 1024


def _format_bytes(count: float) -> str:
    """'512 KB', '4.2 MB', '412 MB' or '1.3 GB'."""
    if count >= 1024 * _MB:
        return f"{count / (1024 * _MB):.1f} GB"
    if count >= 10 * _MB:
        return f"{count / _MB:.0f} MB"
    if count >= _MB:
        return f"{count / _MB:.1f} MB"
    return f"{count / 1024:.0f} KB"


@dataclass
class _ExfilDestination:
    """Outbound bytes from one internal host to one external IP."""

    # [bucket_start, outbound bytes] per BUCKET_SECONDS, oldest first
    buckets: Deque[List[float]] = field(default_factory=deque)
    # running sum of the buckets above
    total: float = 0.0


@dataclass
class _ExfilHost:
    """ExfiltrationDetector's state for one internal source IP."""

    # [bucket_start, outbound bytes, inbound bytes] per BUCKET_SECONDS,
    # oldest first, plus running sums of both
    buckets: Deque[List[float]] = field(default_factory=deque)
    outbound: float = 0.0
    inbound: float = 0.0
    # external dst_ip -> its share of the outbound bytes
    destinations: Dict[str, _ExfilDestination] = field(default_factory=dict)
    # baseline: consecutive window_seconds periods of outbound volume, and
    # an exponentially weighted moving average of the non-alerting ones
    period_start: Optional[float] = None
    period_outbound: float = 0.0
    period_alerted: bool = False
    baseline: Optional[float] = None
    baseline_samples: int = 0


class ExfiltrationDetector(Detector):
    """Flags an internal host sending an abnormally large amount of data to
    external destinations -- data being stolen after a compromise.

    A packet is outbound when its source is internal (private, loopback,
    link-local...) and its destination public, and inbound the other way
    round; internal-to-internal and public-to-public traffic is ignored.
    Inbound only counts from external hosts the internal host has itself
    sent to, which is what the out/in ratio is about. Volumes are kept per
    internal source IP in BUCKET_SECONDS buckets over a sliding
    `window_seconds` window -- total outbound, outbound per destination, and
    inbound -- rather than per packet, so busy networks stay cheap. Four
    conditions are checked, and the event names whichever fired:

      1. volume: total outbound above `max_outbound_mb`
      2. destination: outbound to one external IP above
         `max_single_destination_mb`
      3. ratio: outbound/inbound above `min_out_in_ratio`, once outbound
         reaches `min_bytes_for_ratio` -- upload-heavy behaviour, which
         normal browsing, downloads and streaming never are
      4. baseline: outbound above `baseline_multiplier` times the host's own
         moving average, once `baseline_min_samples` windows have been
         learned (and outbound reaches `min_bytes_for_ratio`, so a host that
         normally sends next to nothing can't trip it with a small upload)

    The baseline is learned from consecutive `window_seconds` periods in
    which the host sent anything (idle periods aren't learned, so a quiet
    night doesn't make the morning look anomalous), and only from periods
    in which no condition fired -- an ongoing exfiltration can't teach the
    detector that it's normal.

    One event type for all four; the source is the internal host and the
    destination it sent the most to is named in the details (and set as
    the event's destination_ip, for threat intel). Cooldowns are per
    (source IP, condition), so a volume alert never hides a ratio alert.
    """

    name = "DATA_EXFILTRATION"

    BUCKET_SECONDS = 10.0
    # weight of the newest period in the baseline's moving average
    BASELINE_ALPHA = 0.1
    # same memory cap as BruteForceDetector: tracked source hosts (and
    # cooldown entries) are capped, dropping the least recently active one
    # first, so a flood of spoofed internal sources can't grow memory
    # without bound...
    MAX_TRACKED_SOURCES = 10_000
    # ...and so are the destinations kept per host -- once full, the one
    # with the least volume in the window makes way for a new one
    MAX_DESTINATIONS_PER_SOURCE = 100

    def __init__(
        self,
        window_seconds: float = 300.0,
        max_outbound_mb: float = 100.0,
        max_single_destination_mb: float = 50.0,
        min_out_in_ratio: float = 10.0,
        min_bytes_for_ratio: int = 10 * _MB,
        baseline_enabled: bool = True,
        baseline_multiplier: float = 5.0,
        baseline_min_samples: int = 24,
        ignore_destinations: Optional[List[str]] = None,
        ignore_ports: Optional[List[int]] = None,
        cooldown: float = 300.0,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_outbound_mb = max_outbound_mb
        self.max_single_destination_mb = max_single_destination_mb
        self.min_out_in_ratio = min_out_in_ratio
        self.min_bytes_for_ratio = min_bytes_for_ratio
        self.baseline_enabled = baseline_enabled
        self.baseline_multiplier = baseline_multiplier
        self.baseline_min_samples = baseline_min_samples
        self._ignore_networks = parse_networks(ignore_destinations, "exfiltration.ignore_destinations")
        self.ignore_ports = {int(port) for port in (ignore_ports or [])}
        self.cooldown = cooldown
        # internal src_ip -> state, least recently active first
        self._hosts: Dict[str, _ExfilHost] = {}
        # (src_ip, condition) -> last alert timestamp
        self._last_alert: Dict[Tuple[str, str], float] = {}

    def _is_ignored(
        self, packet: PacketInfo, external: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
    ) -> bool:
        """ignore_ports on either end, or ignore_destinations covering the
        external end."""
        if packet.src_port in self.ignore_ports or packet.dst_port in self.ignore_ports:
            return True
        return in_networks(external, self._ignore_networks)

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        """Adds an outbound packet's bytes to its source host's window and
        checks the four conditions; an inbound packet's bytes only feed the
        out/in ratio."""
        if packet.is_arp or not packet.src_ip or not packet.dst_ip:
            return []
        try:
            src = ip_from_text(packet.src_ip)
            dst = ip_from_text(packet.dst_ip)
        except ValueError:
            return []
        src_internal = _is_internal(src)
        if src_internal == _is_internal(dst):
            return []
        if self._is_ignored(packet, dst if src_internal else src):
            return []
        size = packet.ip_length or packet.length
        if size <= 0:
            return []

        now = packet.timestamp
        if not src_internal:
            # inbound: only counts toward a host we're already tracking, from
            # an external IP that host has sent to
            host = self._hosts.get(packet.dst_ip)
            if host is not None and packet.src_ip in host.destinations:
                self._expire(host, now)
                self._bucket(host, now)[2] += size
                host.inbound += size
            return []

        host = self._touch(packet.src_ip)
        self._close_period(host, now)
        self._expire(host, now)
        self._bucket(host, now)[1] += size
        host.outbound += size
        host.period_outbound += size
        destination = self._destination(host, packet.dst_ip, now)
        if destination.buckets and destination.buckets[-1][0] >= self._bucket_start(now):
            destination.buckets[-1][1] += size
        else:
            destination.buckets.append([self._bucket_start(now), size])
        destination.total += size
        return self._check(packet.src_ip, host, destination, now)

    def _touch(self, src_ip: str) -> _ExfilHost:
        """self._hosts[src_ip], created if missing. Re-inserts the key so
        dict order doubles as least-recently-active-first, and evicts the
        oldest host once the store is at MAX_TRACKED_SOURCES."""
        host = self._hosts.pop(src_ip, None)
        if host is None:
            if len(self._hosts) >= self.MAX_TRACKED_SOURCES:
                del self._hosts[next(iter(self._hosts))]
            host = _ExfilHost()
        self._hosts[src_ip] = host
        return host

    def _bucket_start(self, now: float) -> float:
        return math.floor(now / self.BUCKET_SECONDS) * self.BUCKET_SECONDS

    def _bucket(self, host: _ExfilHost, now: float) -> List[float]:
        """The host's bucket for now, started if needed. A packet older than
        the newest bucket (capture threads aren't perfectly ordered) just
        lands in the newest one."""
        start = self._bucket_start(now)
        if host.buckets and host.buckets[-1][0] >= start:
            return host.buckets[-1]
        bucket = [start, 0.0, 0.0]
        host.buckets.append(bucket)
        # a new bucket starts at most every BUCKET_SECONDS per host -- a
        # cheap moment to also drop destinations that went quiet
        cutoff = now - self.window_seconds
        for dst_ip in list(host.destinations):
            destination = host.destinations[dst_ip]
            self._expire_destination(destination, cutoff)
            if not destination.buckets:
                del host.destinations[dst_ip]
        return bucket

    def _expire(self, host: _ExfilHost, now: float) -> None:
        """Drops the host's buckets that started window_seconds or more ago."""
        cutoff = now - self.window_seconds
        while host.buckets and host.buckets[0][0] <= cutoff:
            _, outbound, inbound = host.buckets.popleft()
            host.outbound -= outbound
            host.inbound -= inbound

    @staticmethod
    def _expire_destination(destination: _ExfilDestination, cutoff: float) -> None:
        while destination.buckets and destination.buckets[0][0] <= cutoff:
            destination.total -= destination.buckets.popleft()[1]

    def _destination(self, host: _ExfilHost, dst_ip: str, now: float) -> _ExfilDestination:
        """host.destinations[dst_ip], expired up to now, created if missing.
        Once the host is at MAX_DESTINATIONS_PER_SOURCE, the destination
        with the least volume in the window is dropped to make room, so the
        top destinations are always the ones kept."""
        destination = host.destinations.get(dst_ip)
        if destination is None:
            if len(host.destinations) >= self.MAX_DESTINATIONS_PER_SOURCE:
                smallest = min(host.destinations, key=lambda ip: host.destinations[ip].total)
                del host.destinations[smallest]
            destination = host.destinations[dst_ip] = _ExfilDestination()
        self._expire_destination(destination, now - self.window_seconds)
        return destination

    def _close_period(self, host: _ExfilHost, now: float) -> None:
        """Ends the host's baseline period once window_seconds have passed
        since it started, learning its volume unless it alerted. The next
        period starts at this packet, so idle stretches are never learned."""
        if host.period_start is not None and now - host.period_start < self.window_seconds:
            return
        if host.period_start is not None and not host.period_alerted:
            if host.baseline is None:
                host.baseline = host.period_outbound
            else:
                host.baseline += self.BASELINE_ALPHA * (host.period_outbound - host.baseline)
            host.baseline_samples += 1
        host.period_start = now
        host.period_outbound = 0.0
        host.period_alerted = False

    def _check(
        self, src_ip: str, host: _ExfilHost, destination: _ExfilDestination, now: float
    ) -> List[Event]:
        outbound = host.outbound
        ratio = outbound / host.inbound if host.inbound > 0 else math.inf
        ratio_text = "no inbound traffic" if math.isinf(ratio) else (
            f"{ratio:.1f}" if ratio < 10 else f"{ratio:.0f}"
        )
        multiple: Optional[float] = None
        if (
            self.baseline_enabled
            and host.baseline_samples >= self.baseline_min_samples
            and host.baseline
        ):
            multiple = outbound / host.baseline

        # (condition, the rule it broke) -- the measured values themselves
        # go in the head of the details, since an alert fires on the packet
        # that only just crosses a threshold
        fired: List[Tuple[str, str]] = []
        if outbound > self.max_outbound_mb * _MB:
            fired.append(("volume", f"total volume over {self.max_outbound_mb:g} MB"))
        if destination.total > self.max_single_destination_mb * _MB:
            fired.append(
                ("destination", f"over {self.max_single_destination_mb:g} MB to one destination")
            )
        if outbound >= self.min_bytes_for_ratio and ratio > self.min_out_in_ratio:
            fired.append(("ratio", f"out/in ratio over {self.min_out_in_ratio:g}"))
        if (
            multiple is not None
            and outbound >= self.min_bytes_for_ratio
            and multiple > self.baseline_multiplier
        ):
            fired.append(("baseline", f"over {self.baseline_multiplier:g}x its baseline"))
        if not fired:
            return []

        # any condition firing keeps this period out of the baseline, even
        # while its alerts are on cooldown
        host.period_alerted = True
        fresh = [
            (condition, text)
            for condition, text in fired
            if now - self._last_alert.get((src_ip, condition), float("-inf")) >= self.cooldown
        ]
        if not fresh:
            return []
        for condition, _ in fresh:
            key = (src_ip, condition)
            self._last_alert.pop(key, None)
            if len(self._last_alert) >= self.MAX_TRACKED_SOURCES:
                del self._last_alert[next(iter(self._last_alert))]
            self._last_alert[key] = now

        top_ip, top = max(host.destinations.items(), key=lambda item: item[1].total)
        if len(host.destinations) == 1:
            sent = f"sent {_format_bytes(outbound)} to {top_ip} in {self.window_seconds:.0f}s"
        else:
            sent = (
                f"sent {_format_bytes(outbound)} to {len(host.destinations)} external hosts "
                f"in {self.window_seconds:.0f}s, {_format_bytes(top.total)} of it to {top_ip}"
            )
        context = f"out/in ratio {ratio_text}"
        if multiple is not None:
            context += f", {multiple:.1f}x its baseline"
        details = (
            f"Possible exfiltration: {src_ip} {sent} ({context}); triggered: "
            + "; ".join(text for _, text in fresh)
        )
        return [
            Event(
                event_type=self.name,
                source_ip=src_ip,
                details=details,
                timestamp=to_datetime(now),
                destination_ip=top_ip,
            )
        ]


def _normalize_ip(value: str) -> str:
    """Canonical form of an IP string (so "192.168.001.1"-style variants
    still match), or the stripped input unchanged if it isn't an IP."""
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value
