"""The device inventory (src/assets/): what it adds per packet.

- Throughput: packets per second through the inventory alone, its writes
  to a database file included. The simulated clock runs at the traffic's
  rate, so there are as many flushes as in a capture at that rate.
- The whole engine pipeline with the inventory off and on.
- A flood of new MAC addresses, more than the inventory may keep. A check
  confirms both bounds.
- The memory a full inventory holds.
"""

from __future__ import annotations

from dataclasses import replace
from functools import partial
from importlib.util import find_spec
from ipaddress import ip_address
from itertools import count
from typing import Any, Callable, Dict, List

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER, LOWER_IS_BETTER
from benchmarks.suites.database import fresh_database
from benchmarks.suites.memory import footprint
from benchmarks.suites.pipeline import Pipeline, build_pipeline, close_pipeline, pipeline_config, run_pipeline
from benchmarks.traffic import DEFAULT_RATE, GATEWAY_MAC, START_TIMESTAMP
from src.packet_info import PacketInfo

NETWORK = "10.0.0.0/8"
# new addresses in the flood benchmark per device the inventory may keep
FLOOD_FACTOR = 4


def available(ctx: BenchContext) -> bool:
    """False, with a note, when the measured code has no inventory: the
    benchmark workflow also runs this harness against older releases."""
    if find_spec("src.assets") is not None:
        return True
    ctx.note("assets: this version has no device inventory; nothing measured")
    return False


def with_senders(packets: List[PacketInfo]) -> List[PacketInfo]:
    """The packets as frames on a switched segment: a MAC address of its
    own for every 10.0.0.0/8 address, the router's for everything else."""
    macs: Dict[str, str] = {}

    def sender(packet: PacketInfo) -> str:
        source = packet.src_ip or ""
        if not source.startswith("10."):
            return packet.src_mac or GATEWAY_MAC
        if source not in macs:
            macs[source] = ":".join(f"{byte:02x}" for byte in b"\x00\x16" + ip_address(source).packed)
        return macs[source]

    return [replace(packet, interface="bench0", eth_src=sender(packet)) for packet in packets]


def simulated_clock() -> Callable[[], float]:
    """Moves on by one packet of the default rate at every call."""
    ticks = count()
    return lambda: START_TIMESTAMP + next(ticks) / DEFAULT_RATE


def build_service(ctx: BenchContext, database: Any, **settings: Any) -> Any:
    from src.assets.service import AssetService
    from src.config import AssetsConfig, MacFloodConfig
    from src.packet_info import InterfaceInfo

    config = pipeline_config(ctx)
    # every generated host is new in the first seconds; at the default
    # allowance most would be refused, which costs less than keeping them
    config.assets = AssetsConfig(local_networks=[NETWORK], oui_paths=[], mac_flood=MacFloodConfig(max_new_macs=10**9),
                                 **settings)
    return AssetService(database, config, simulated_clock(), lambda name: InterfaceInfo(name or "bench0", ()))


def observe_all(service: Any, packets: List[PacketInfo]) -> int:
    events = 0
    for packet in packets:
        events += len(service.observe(packet))
    service.close()  # the last changes are written, too
    return events


@register("assets", "observe", "packets per second through the device inventory alone")
def observe(ctx: BenchContext) -> list:
    if not available(ctx):
        return []
    for profile in (ctx.settings.profile, "many_hosts"):
        packets = with_senders(ctx.traffic(profile))
        timing = ctx.runner.measure(
            partial(observe_all, packets=packets),
            setup=lambda: build_service(ctx, fresh_database(str(ctx.scratch / "assets.db"))),
            teardown=lambda service: service.database.close())
        devices = len({packet.eth_src for packet in packets})
        params = {"packets": len(packets), "senders": devices}
        ctx.metric(f"assets.observe.{profile}.packets_per_second", "packets/s", HIGHER_IS_BETTER,
                   timing.rates(len(packets)), params=params, description="AssetService.observe(), flushes included")
        ctx.metric(f"assets.observe.{profile}.cpu_us_per_packet", "us/packet", LOWER_IS_BETTER,
                   timing.per_unit(len(packets), cpu=True), params=params, description="CPU time per packet")
    return []


@register("assets", "pipeline", "the full engine pipeline with the device inventory off and on")
def pipeline_cost(ctx: BenchContext) -> list:
    if not available(ctx):
        return []
    config = pipeline_config(ctx)
    profile = ctx.settings.profile
    packets = with_senders(ctx.traffic(profile))
    counter = iter(range(1_000_000))

    def setup(keeping: bool) -> Pipeline:
        built = build_pipeline(config, ctx.scratch / f"assets-{next(counter)}.db")
        if keeping:
            built.engine.assets = build_service(ctx, built.database)
        return built

    for label, keeping in (("off", False), ("on", True)):
        timing = ctx.runner.measure(partial(run_pipeline, packets=packets), setup=partial(setup, keeping),
                                    teardown=close_pipeline)
        params = {"packets": len(packets), "events": timing.results[0]}
        ctx.metric(f"assets.pipeline.{label}.packets_per_second", "packets/s", HIGHER_IS_BETTER,
                   timing.rates(len(packets)), params=params,
                   description=f"the full pipeline on {profile}, device inventory {label}")
        ctx.metric(f"assets.pipeline.{label}.cpu_us_per_packet", "us/packet", LOWER_IS_BETTER,
                   timing.per_unit(len(packets), cpu=True), params=params, description="CPU time per packet")
    return []


def flood_packets(number: int) -> List[PacketInfo]:
    """number frames 1 ms apart, each from a MAC address of its own."""
    return [PacketInfo(timestamp=START_TIMESTAMP + index / 1000, interface="bench0", length=60,
                       eth_src=f"00:16:{index >> 24 & 255:02x}:{index >> 16 & 255:02x}:"
                               f"{index >> 8 & 255:02x}:{index & 255:02x}")
            for index in range(number)]


@register("assets", "flood", "a flood of new MAC addresses, with the inventory bounded")
def flood(ctx: BenchContext) -> list:
    if not available(ctx):
        return []
    from src.assets.inventory import MAX_REFUSED

    packets = flood_packets(ctx.settings.packets)
    limit = max(1, len(packets) // FLOOD_FACTOR)
    kept: List[int] = []
    refused: List[int] = []

    def run(service: Any) -> int:
        for packet in packets:
            service.observe(packet)
        return len(packets)

    def teardown(service: Any) -> None:
        for segment in service._inventory._segments.values():
            kept.append(len(segment.devices))
            refused.append(len(segment.refused))
        service.close()
        service.database.close()

    timing = ctx.runner.measure(
        run, setup=lambda: build_service(ctx, fresh_database(":memory:"), max_assets=limit), teardown=teardown)
    ctx.metric("assets.flood.packets_per_second", "packets/s", HIGHER_IS_BETTER, timing.rates(len(packets)),
               params={"packets": len(packets), "max_assets": limit},
               description="AssetService.observe() on frames that each have a new source address, in memory")
    ctx.check("assets.flood.bounded", max(kept) <= limit and max(refused) <= MAX_REFUSED,
              f"{max(kept)} devices (limit {limit}) and {max(refused)} refused addresses (limit {MAX_REFUSED}) kept "
              f"after {len(packets)} new addresses")
    return []


@register("assets", "memory", "what a full inventory holds (tracemalloc)")
def memory(ctx: BenchContext) -> list:
    if not available(ctx):
        return []
    devices = min(ctx.settings.packets, 5000)  # the default max_assets
    packets = with_senders([
        PacketInfo(timestamp=START_TIMESTAMP + index / 1000, length=60, ip_version=4, protocol="UDP",
                   src_ip=f"10.1.{index >> 8}.{index & 255}", dst_ip="10.0.0.1")
        for index in range(devices)])

    def run(service: Any) -> None:
        for packet in packets:
            service.observe(packet)

    retained, peak = footprint(lambda: build_service(ctx, fresh_database(":memory:")), run,
                               lambda service: service.database.close(), ctx.settings.repetitions)
    params = {"devices": devices}
    ctx.metric("assets.memory.retained_bytes", "bytes", LOWER_IS_BETTER, retained, params=params,
               description="the inventory with one IP address per device (tracemalloc)")
    ctx.metric("assets.memory.peak_bytes", "bytes", LOWER_IS_BETTER, peak, params=params)
    return []
