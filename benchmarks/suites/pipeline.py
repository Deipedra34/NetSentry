"""The full engine pipeline: DetectionEngine.handle_packet() with every
default-enabled detector, real SQLite writes, and every output main.py
wires up. The outputs that are off by default stay off and are passed in
anyway, as main.py does; SIEM forwarding is switched on with in-memory
transports, and its records are rendered and delivered inside the timed
section, as the sender threads would on the same core. The auto-blocker
is a stub (benchmarks/suites/common.py): the firewall code never runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Callable, List, Optional

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER, LOWER_IS_BETTER
from benchmarks.runner import Runner
from benchmarks.suites.common import MemoryTransport, StubBlocker, bench_config, drain, siem_forwarder, with_memory_siem
from src.config import Config
from src.database import Database
from src.engine import DetectionEngine, build_detectors
from src.packet_info import PacketInfo


@dataclass
class Pipeline:
    """One fresh engine with everything around it."""

    engine: DetectionEngine
    database: Database
    path: Path
    blocker: StubBlocker
    transports: List[MemoryTransport] = field(default_factory=list)


def build_pipeline(config: Config, path: Path, plugin_host: object = None) -> Pipeline:
    from src.geoip import GeoIPLookup
    from src.notifications import NotificationDispatcher
    from src.pcap_export import PcapExporter
    from src.reports.scheduler import ReportScheduler
    from src.threat_intel import ThreatIntelLookup

    database = Database(path)
    geoip = GeoIPLookup(config, database)
    transports: List[MemoryTransport] = []
    siem = siem_forwarder(config, transports) if config.siem.enabled else None
    blocker = StubBlocker()
    engine = DetectionEngine(
        database,
        build_detectors(config),
        whitelist=config.whitelist,
        notifier=NotificationDispatcher(config, database=database, geoip=geoip, background=False),
        pcap_exporter=PcapExporter(config),
        auto_blocker=blocker,  # type: ignore[arg-type]
        threat_intel=ThreatIntelLookup(config, database, whitelist=config.whitelist),
        geoip=geoip,
        report_scheduler=ReportScheduler(config, database),
        siem=siem,
        plugin_host=plugin_host,  # type: ignore[arg-type]
    )
    return Pipeline(engine, database, path, blocker, transports)


def close_pipeline(pipeline: Pipeline) -> None:
    pipeline.database.close()
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(f"{pipeline.path}{suffix}").unlink(missing_ok=True)


def run_pipeline(pipeline: Pipeline, packets: List[PacketInfo]) -> int:
    handle = pipeline.engine.handle_packet
    for packet in packets:
        handle(packet)
    if pipeline.engine.siem is not None:
        drain(pipeline.engine.siem)
    return pipeline.engine.event_count


def pipeline_config(ctx: BenchContext) -> Config:
    return with_memory_siem(bench_config(ctx))


def measure_pipeline(ctx: BenchContext, label: str, packets: List[PacketInfo], config: Config,
                     plugin_host_factory: object = None) -> List[float]:
    """Times the pipeline over packets; records packets/s and CPU µs per
    packet under pipeline.<label>; returns the packets/s samples."""
    counter = iter(range(1_000_000))

    def setup() -> Pipeline:
        host = plugin_host_factory() if callable(plugin_host_factory) else None
        return build_pipeline(config, ctx.scratch / f"pipeline-{next(counter)}.db", host)

    timing = ctx.runner.measure(partial(run_pipeline, packets=packets), setup=setup, teardown=close_pipeline)
    count = len(packets)
    params = {"packets": count, "events": timing.results[0], "detectors": len(build_detectors(config))}
    rates = timing.rates(count)
    ctx.metric(f"pipeline.{label}.packets_per_second", "packets/s", HIGHER_IS_BETTER, rates, params=params,
               description="DetectionEngine.handle_packet with every default detector, SQLite and SIEM")
    ctx.metric(f"pipeline.{label}.cpu_us_per_packet", "us/packet", LOWER_IS_BETTER,
               timing.per_unit(count, cpu=True), params=params, description="CPU time per packet")
    return rates


@register("pipeline", "engine", "the full engine pipeline: all default detectors, database writes, dispatch")
def engine(ctx: BenchContext) -> list:
    profile = ctx.settings.profile
    measure_pipeline(ctx, f"engine.{profile}", ctx.traffic(profile), pipeline_config(ctx))
    ctx.note("pipeline: notifications, threat intelligence, GeoIP, PCAP export and reports are off (the "
             "defaults); auto-block is a stub; SIEM goes to in-memory transports")
    return []


# every other profile, for comparing traffic shapes; the run's own profile
# is measured by pipeline.engine
OTHER_PROFILES = ("scan_heavy", "flood", "dns_heavy", "tls_heavy", "many_hosts", "ipv6_mix")


@register("pipeline", "profiles", "the full engine pipeline on every other traffic profile")
def profiles(ctx: BenchContext) -> list:
    config = pipeline_config(ctx)
    for profile in OTHER_PROFILES:
        if profile != ctx.settings.profile:
            measure_pipeline(ctx, f"engine.{profile}", ctx.traffic(profile), config)
    return []


# the processing time may use at most this share of the simulated time
SUSTAINABLE_UTILIZATION = 0.90
START_RATE = 1_000.0
MAX_RATE = 10_000_000.0
BISECT_STEPS = 4
SEARCH_PACKETS = 20_000
# confirming the found rate with every repetition: tries, and the step down
CONFIRM_STEPS = 12
CONFIRM_BACKOFF = 0.9


@dataclass
class Trial:
    rate: float
    utilizations: List[float]

    @property
    def sustainable(self) -> bool:
        return max(self.utilizations) <= SUSTAINABLE_UTILIZATION


def run_trial(ctx: BenchContext, config: Config, rate: float, count: int, runner: Optional[Runner] = None) -> Trial:
    """The pipeline at one simulated rate: processing time over simulated
    time, per repetition (of runner, by default the run's own)."""
    packets = ctx.generator(rate=rate).packets(ctx.settings.profile, count)
    span = max(packets[-1].timestamp - packets[0].timestamp, 1e-9)
    counter = iter(range(1_000_000))
    timing = (runner or ctx.runner).measure(partial(run_pipeline, packets=packets),
                                setup=lambda: build_pipeline(config, ctx.scratch / f"rate-{next(counter)}.db"),
                                teardown=close_pipeline)
    return Trial(rate, [ns / 1e9 / span for ns in timing.wall_ns])


def search_sustainable_rate(trial: Callable[[float], Trial], start: float = START_RATE, maximum: float = MAX_RATE,
                            steps: int = BISECT_STEPS) -> tuple[float, List[Trial]]:
    """The highest sustainable rate: doubling from start until a rate
    fails, then bisecting between the last good and the first bad rate.
    0.0 when even start is too fast (then it halves down to start / 16)."""
    trials: List[Trial] = []

    def attempt(rate: float) -> bool:
        result = trial(rate)
        trials.append(result)
        return result.sustainable

    good, bad = 0.0, None
    rate = start
    while rate <= maximum:
        if attempt(rate):
            good = rate
            rate *= 2
        else:
            bad = rate
            break
    if bad is None:
        return good, trials
    if good == 0.0:
        rate = start / 2
        while rate >= start / 16 and not attempt(rate):
            bad, rate = rate, rate / 2
        if rate < start / 16:
            return 0.0, trials
        good = rate
    for _ in range(steps):
        middle = (good + bad) / 2
        if attempt(middle):
            good = middle
        else:
            bad = middle
    return good, trials


@register("pipeline", "sustainable", "highest simulated packet rate the pipeline keeps up with on one core")
def sustainable(ctx: BenchContext) -> list:
    config = pipeline_config(ctx)
    count = min(ctx.settings.packets, SEARCH_PACKETS)
    # the search tries one timed run per rate; only the rate it settles on
    # is confirmed with every repetition, and stepped down until it holds
    base = ctx.runner
    single = Runner(repetitions=1, warmup=min(base.warmup, 1), clock=base.clock, cpu_clock=base.cpu_clock,
                    gc_module=base.gc)
    best, trials = search_sustainable_rate(lambda rate: run_trial(ctx, config, rate, count, single))
    at_best: Optional[Trial] = None
    for _ in range(CONFIRM_STEPS if best > 0 else 0):
        confirmed = run_trial(ctx, config, best, count)
        trials.append(confirmed)
        if confirmed.sustainable:
            at_best = confirmed
            break
        best = best * CONFIRM_BACKOFF
    profile = ctx.settings.profile
    if at_best is None:
        # on a busy shared machine no rate may hold in every repetition:
        # that says nothing about the code, so it is a note, not a failure
        ctx.note(f"pipeline.sustainable.{profile} is missing: no rate down to {best:,.0f} packets/s held in "
                 "every repetition; the machine was too slow or too noisy")
        return []
    params = {"profile": profile, "packets": count, "utilization_limit": SUSTAINABLE_UTILIZATION,
              "trials": [{"rate": t.rate, "max_utilization": max(t.utilizations)} for t in trials]}
    ctx.metric(f"pipeline.sustainable.{profile}.packets_per_second", "packets/s", HIGHER_IS_BETTER, [best],
               params=params, description="highest simulated rate whose processing time stayed within "
               f"{SUSTAINABLE_UTILIZATION:.0%} of the simulated time in every repetition of the confirming "
               "run (single core)")
    ctx.metric(f"pipeline.sustainable.{profile}.utilization", "ratio", LOWER_IS_BETTER, at_best.utilizations,
               params={"profile": profile, "rate": best},
               description="processing time / simulated time at the sustainable rate")
    ctx.check(f"pipeline.sustainable.{profile}", True, f"{best:,.0f} packets/s sustained")
    ctx.note("pipeline.sustainable is one Python process on one core with synthetic traffic; real capture "
             "also depends on the NIC, libpcap, the kernel and Scapy dissection (see sniffer.parse)")
    return []
