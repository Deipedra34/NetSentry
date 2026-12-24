"""Each detector alone: microseconds per packet and events produced, on
every profile the detector is relevant to.

Detectors are built the way the engine builds them (build_detectors()
with one name), fresh for every repetition so no state carries over.
The authoritative detector list is src/engine.py's DETECTOR_NAMES; a
test checks that every name is benchmarked here.
"""

from __future__ import annotations

from functools import partial
from typing import Dict, List, Tuple

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import LOWER_IS_BETTER
from benchmarks.suites.common import bench_config
from src.config import Config
from src.detectors import Detector
from src.engine import build_detectors
from src.packet_info import PacketInfo

# detector name -> the profiles it is measured on
VOLUME: Dict[str, Tuple[str, ...]] = {
    "port_scan": ("benign_mix", "scan_heavy", "flood", "many_hosts"),
    "dos": ("benign_mix", "flood", "many_hosts"),
    "traffic_anomaly": ("benign_mix", "flood", "many_hosts"),
    "icmp": ("benign_mix", "flood"),
    "brute_force": ("benign_mix", "scan_heavy", "flood"),
}

CONTENT: Dict[str, Tuple[str, ...]] = {
    "arp_spoof": ("benign_mix", "many_hosts"),
    "dns_tunnel": ("benign_mix", "dns_heavy"),
    "tls_anomaly": ("benign_mix", "tls_heavy"),
    "ml_anomaly": ("benign_mix", "many_hosts"),
    # the profiles carry no DHCPv4: this measures the cost every other
    # packet pays for the detector being on
    "dhcp": ("benign_mix",),
    "beaconing": ("benign_mix", "many_hosts"),
    "exfiltration": ("benign_mix", "many_hosts"),
}

# the IPv6 link-local detectors (they run only with ipv6.enabled, the default)
IPV6: Dict[str, Tuple[str, ...]] = {
    "ndp_spoofing": ("ipv6_mix", "benign_mix"),
    "rogue_ra": ("ipv6_mix", "benign_mix"),
    "rogue_dhcpv6": ("ipv6_mix", "benign_mix"),
}
GROUPS = {"volume": VOLUME, "content": CONTENT, "ipv6": IPV6}


def fresh_detector(config: Config, name: str) -> Detector:
    return build_detectors(config, [name])[0]


def run_detector(detector: Detector, packets: List[PacketInfo]) -> int:
    process = detector.process_packet
    events = 0
    for packet in packets:
        events += len(process(packet))
    return events


def measure_detectors(ctx: BenchContext, group: str, table: Dict[str, Tuple[str, ...]],
                      with_ml_model: bool = False) -> None:
    config = bench_config(ctx, with_ml_model=with_ml_model)
    for name, profiles in table.items():
        for profile in profiles:
            packets = ctx.traffic(profile)
            timing = ctx.runner.measure(partial(run_detector, packets=packets),
                                        setup=partial(fresh_detector, config, name))
            events = timing.results
            ctx.metric(f"detectors.{name}.{profile}.us_per_packet", "us/packet", LOWER_IS_BETTER,
                       timing.per_unit(len(packets)),
                       params={"detector": name, "profile": profile, "packets": len(packets), "events": events[0],
                               "group": group},
                       description=f"{name} alone, per packet")
            if len(set(events)) > 1:
                ctx.note(f"detectors.{name}.{profile}: event counts differed between repetitions: {events}")


@register("detectors", "volume", "port scan, SYN flood, traffic anomaly, ICMP and brute-force detectors alone")
def volume(ctx: BenchContext) -> list:
    measure_detectors(ctx, "volume", VOLUME)
    return []


@register("detectors", "content", "ARP, DNS tunneling, TLS, ML (tiny synthetic model), DHCP, beaconing and "
          "exfiltration detectors alone")
def content(ctx: BenchContext) -> list:
    measure_detectors(ctx, "content", CONTENT, with_ml_model=True)
    ctx.note("detectors.ml_anomaly uses a tiny Isolation Forest trained on synthetic traffic; a real model's "
             "cost depends on its size")
    return []


@register("detectors", "ipv6", "NDP spoofing, rogue RA and rogue DHCPv6 detectors alone")
def ipv6(ctx: BenchContext) -> list:
    measure_detectors(ctx, "ipv6", IPV6)
    return []
