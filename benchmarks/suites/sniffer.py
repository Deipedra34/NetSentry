"""Sniffer parsing: raw frames through Scapy's dissection and
src/sniffer.py's parse_packet(), as live capture does for every packet.

The frames are encoded before anything is timed (benchmarks/frames.py),
so only decode_frame() + parse_packet() are measured. This is usually
the hardest ceiling of the whole pipeline, which is why it is measured
on its own.
"""

from __future__ import annotations

from typing import List, Tuple

from benchmarks import frames
from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER, LOWER_IS_BETTER

PROFILES = ("benign_mix", "ipv6_mix", "dns_heavy", "tls_heavy")


def parse_all(encoded: List[Tuple[float, bytes]]) -> int:
    from src.sniffer import decode_frame, parse_packet

    parsed = 0
    for timestamp, data in encoded:
        if parse_packet(decode_frame(data, timestamp)) is not None:
            parsed += 1
    return parsed


def measure_frames(ctx: BenchContext, label: str, encoded: List[Tuple[float, bytes]], params: dict) -> None:
    timing = ctx.runner.measure(lambda state: parse_all(encoded))
    count = len(encoded)
    ctx.metric(f"sniffer.parse.{label}.packets_per_second", "packets/s", HIGHER_IS_BETTER, timing.rates(count),
               params={**params, "packets": count},
               description="raw frames through Scapy dissection and parse_packet()")
    ctx.metric(f"sniffer.parse.{label}.us_per_packet", "us/packet", LOWER_IS_BETTER, timing.per_unit(count),
               params={**params, "packets": count})
    if timing.results and timing.results[0] != count:
        ctx.note(f"sniffer.parse.{label}: {count - timing.results[0]} frame(s) were rejected by parse_packet()")


@register("sniffer", "parse", "raw Ethernet frames to PacketInfo through Scapy (packets/s)")
def parse(ctx: BenchContext) -> list:
    for profile in PROFILES:
        count = min(ctx.settings.packets, ctx.settings.parse_packets)
        encoded = [(p.timestamp, frames.encode(p)) for p in ctx.traffic(profile)[:count]]
        measure_frames(ctx, profile, encoded, {"profile": profile})
    if ctx.settings.pcap is not None:
        from benchmarks.pcap import read_frames

        replayed = list(read_frames(ctx.settings.pcap, limit=ctx.settings.parse_packets))
        measure_frames(ctx, "pcap", replayed, {"pcap": ctx.settings.pcap.name})
    ctx.note("sniffer.parse measures dissection of frames already in memory; capture itself (NIC, driver, "
             "libpcap, kernel buffers) is not included")
    return []
