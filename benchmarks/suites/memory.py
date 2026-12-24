"""Memory: what the pipeline and each detector hold after N packets, and
whether their state stays bounded under spoofed-source floods.

Footprints use tracemalloc (Python allocations only) with the garbage
collector on, as in production: "retained" is what is still allocated
after the run with the objects under test alive, "peak" the highest
point during it. The process's peak resident set size comes from
resource.getrusage where the platform has it (not on Windows); it covers
the whole interpreter, so only differences between runs mean anything.
"""

from __future__ import annotations

import gc
import sys
import tracemalloc
from functools import partial
from pathlib import Path
from typing import Any, Callable, List, Optional, Tuple

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import LOWER_IS_BETTER
from benchmarks.suites.common import bench_config
from benchmarks.suites.detectors import fresh_detector, run_detector
from benchmarks.suites.pipeline import build_pipeline, close_pipeline, pipeline_config, run_pipeline
from src.engine import DETECTOR_NAMES
from src.packet_info import PacketInfo

FOOTPRINT_PACKETS = 20_000


def _keep(subject: Any) -> None:
    """Nothing to release."""


def peak_rss_bytes() -> Optional[int]:
    """The process's peak resident set size, or None where the OS doesn't
    report it (Windows has no resource module)."""
    try:
        import resource
    except ImportError:
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports kilobytes, macOS bytes
    return int(peak if sys.platform == "darwin" else peak * 1024)


def footprint(build: Callable[[], Any], run: Callable[[Any], Any], release: Callable[[Any], None],
              repetitions: int) -> Tuple[List[float], List[float]]:
    """(retained bytes, peak bytes) per repetition of run(build())."""
    retained, peaks = [], []
    for _ in range(repetitions):
        gc.collect()
        tracemalloc.start()
        try:
            before = tracemalloc.get_traced_memory()[0]
            subject = build()
            tracemalloc.reset_peak()
            run(subject)
            gc.collect()
            current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        retained.append(float(current - before))
        peaks.append(float(peak - before))
        release(subject)
    return retained, peaks


@register("memory", "footprint", "retained and peak memory of the pipeline and each detector (tracemalloc)")
def footprint_benchmark(ctx: BenchContext) -> list:
    count = min(ctx.settings.packets, FOOTPRINT_PACKETS)
    repetitions = ctx.settings.repetitions
    profile = ctx.settings.profile
    packets: List[PacketInfo] = ctx.traffic(profile)[:count]
    config = pipeline_config(ctx)
    paths = iter(range(1_000_000))
    retained, peaks = footprint(
        lambda: build_pipeline(config, Path(ctx.scratch) / f"memory-{next(paths)}.db"),
        lambda pipeline: run_pipeline(pipeline, packets), close_pipeline, repetitions)
    params = {"profile": profile, "packets": count}
    ctx.metric(f"memory.pipeline.{profile}.retained_bytes", "bytes", LOWER_IS_BETTER, retained, params=params,
               description="Python allocations still held after the run (tracemalloc)")
    ctx.metric(f"memory.pipeline.{profile}.peak_bytes", "bytes", LOWER_IS_BETTER, peaks, params=params)

    detector_config = bench_config(ctx)
    state_heavy = ctx.traffic("many_hosts")[:count]
    for name in DETECTOR_NAMES:
        if name == "ml_anomaly":
            continue  # off by default; its windows are measured by the bounded check
        retained, peaks = footprint(partial(fresh_detector, detector_config, name),
                                    partial(run_detector, packets=state_heavy), _keep, repetitions)
        ctx.metric(f"memory.detector.{name}.many_hosts.retained_bytes", "bytes", LOWER_IS_BETTER, retained,
                   params={"profile": "many_hosts", "packets": count, "detector": name})

    rss = peak_rss_bytes()
    if rss is None:
        ctx.note("memory: resident set size is not available on this OS (no resource module)")
    else:
        ctx.metric("memory.process.peak_rss_bytes", "bytes", LOWER_IS_BETTER, [float(rss)],
                   params={"source": "resource.getrusage ru_maxrss"},
                   description="the whole process's peak RSS so far in this run (interpreter and libraries)")
    return []
