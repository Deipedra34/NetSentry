"""``python -m benchmarks profile``: where the time goes.

Runs one target once under cProfile on the same synthetic traffic as
``run`` (generated before the profiler starts) and writes two files:

- <name>.pstats, for ``python -m pstats`` or snakeviz;
- <name>.txt, the top functions by cumulative time and by own time.

cProfile adds a cost per function call, so absolute times here are
higher than in ``run``; use them to rank hotspots, not as results.
"""

from __future__ import annotations

import cProfile
import io
import pstats
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import IO, Callable, Dict, List, Optional

from benchmarks import environment
from benchmarks.context import BenchContext, quiet_netsentry_logs
from benchmarks.results import Result
from benchmarks.safety import guard_network
from benchmarks.settings import RunSettings

TOP = 25


@dataclass
class Target:
    description: str
    # (context) -> the body to profile; preparation happens outside it
    prepare: Callable[[BenchContext], Callable[[], object]]


def _pipeline(ctx: BenchContext) -> Callable[[], object]:
    from benchmarks.suites.pipeline import build_pipeline, close_pipeline, pipeline_config, run_pipeline

    packets = ctx.traffic(ctx.settings.profile)
    built = build_pipeline(pipeline_config(ctx), ctx.scratch / "profile.db")

    def body() -> object:
        try:
            return run_pipeline(built, packets)
        finally:
            close_pipeline(built)
    return body


def _sniffer(ctx: BenchContext) -> Callable[[], object]:
    from benchmarks.frames import encode
    from benchmarks.suites.sniffer import parse_all

    packets = ctx.traffic(ctx.settings.profile)[: ctx.settings.parse_packets]
    encoded = [(packet.timestamp, encode(packet)) for packet in packets]
    return partial(parse_all, encoded)


def _detectors(ctx: BenchContext) -> Callable[[], object]:
    from benchmarks.suites.common import bench_config
    from src.engine import build_detectors

    packets = ctx.traffic(ctx.settings.profile)
    detectors = build_detectors(bench_config(ctx))

    def body() -> object:
        events = 0
        for packet in packets:
            for detector in detectors:
                events += len(detector.process_packet(packet))
        return events
    return body


TARGETS: Dict[str, Target] = {
    "pipeline": Target("the full engine pipeline (as the pipeline.engine benchmark)", _pipeline),
    "detectors": Target("every default detector, no database or outputs", _detectors),
    "sniffer": Target("Scapy decoding and PacketInfo extraction", _sniffer),
}


def summarize(stats: pstats.Stats, header: List[str], top: int = TOP) -> str:
    text = io.StringIO()
    text.write("\n".join(header) + "\n")
    for key, title in (("cumulative", "cumulative time (the function and everything it calls)"),
                       ("tottime", "own time (excluding calls)")):
        text.write(f"\n=== top {top} by {title} ===\n")
        stats.stream = text  # type: ignore[attr-defined]
        stats.sort_stats(key).print_stats(top)
    return text.getvalue()


def profile(settings: RunSettings, target: str, out: IO[str], now: Optional[datetime] = None,
            top: int = TOP) -> Dict[str, Path]:
    """Profiles target; returns the paths written ({"pstats": ..., "text": ...})."""
    chosen = TARGETS[target]
    env = environment.capture()
    result = Result(environment=env, settings=settings.to_dict())
    profiler = cProfile.Profile()
    with guard_network(), quiet_netsentry_logs(), tempfile.TemporaryDirectory(prefix="netsentry-bench-") as scratch:
        ctx = BenchContext(settings, result, Path(scratch), out)
        ctx.log(f"preparing {target}: {chosen.description}")
        body = chosen.prepare(ctx)
        ctx.log("profiling ...")
        profiler.enable()
        try:
            body()
        finally:
            profiler.disable()
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    commit = str(env.get("git_commit") or "unknown")[:10]
    output_dir = settings.output_dir or Path(tempfile.mkdtemp(prefix="netsentry-bench-profile-"))
    output_dir.mkdir(parents=True, exist_ok=True)
    name = f"netsentry-profile-{target}-{settings.profile}-{commit}-{stamp}"
    paths = {"pstats": output_dir / f"{name}.pstats", "text": output_dir / f"{name}.txt"}
    profiler.dump_stats(str(paths["pstats"]))
    header = [
        f"NetSentry {env.get('netsentry_version')} at {env.get('git_commit')}, {env.get('cpu_model')}, "
        f"Python {env.get('python_version')}",
        f"target {target}: {chosen.description}",
        f"profile {settings.profile}, seed {settings.seed}, {settings.packets} packets, {settings.hosts} hosts",
        "cProfile adds overhead per call: rank hotspots with this, measure with `run`.",
    ]
    paths["text"].write_text(summarize(pstats.Stats(str(paths["pstats"])), header, top), encoding="utf-8")
    return paths
