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
from typing import List

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER, LOWER_IS_BETTER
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
