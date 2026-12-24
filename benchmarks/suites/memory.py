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
from collections import deque
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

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


# --- bounded memory under spoofed-source floods -------------------------------

CHECKPOINTS = 100
# with no cap to compare against, a container may grow this much (and at
# least PLATEAU_SLACK entries) in the second half of the flood
PLATEAU_GROWTH = 0.05
PLATEAU_SLACK = 100
_CONTAINERS = (dict, list, set, frozenset, deque)


def tracked_sizes(owner: Any) -> Dict[str, Tuple[Any, int]]:
    """path -> (the object that owns the container, its length) for every
    container attribute of owner and of the NetSentry helper objects it
    holds (one level down, e.g. a detector's _SourceAggregator)."""
    sizes: Dict[str, Tuple[Any, int]] = {}
    for name, value in vars(owner).items():
        if isinstance(value, _CONTAINERS):
            sizes[name] = (owner, len(value))
        elif hasattr(value, "__dict__") and type(value).__module__.startswith("src."):
            for inner, inner_value in vars(value).items():
                if isinstance(inner_value, _CONTAINERS):
                    sizes[f"{name}.{inner}"] = (value, len(inner_value))
    return sizes


def tracked_cap(owner: Any) -> Optional[int]:
    """The cap on how many keys owner tracks: the largest MAX_*TRACKED* or
    MAX_*KEYS constant of its class, or MAX_TRACKED of its module; None if
    it declares none."""
    caps = [
        value for cls in type(owner).__mro__ for name, value in vars(cls).items()
        if name.startswith("MAX_") and ("TRACKED" in name or name.endswith("KEYS")) and isinstance(value, int)
    ]
    module_cap = getattr(sys.modules.get(type(owner).__module__), "MAX_TRACKED", None)
    if isinstance(module_cap, int):
        caps.append(module_cap)
    return max(caps) if caps else None


@dataclass
class Growth:
    """One container's size at every checkpoint."""

    detector: str
    path: str
    cap: Optional[int]
    sizes: List[int] = field(default_factory=list)

    @property
    def peak(self) -> int:
        return max(self.sizes, default=0)

    def problem(self, packets: int) -> Optional[str]:
        """Why this container isn't bounded, or None if it is."""
        if self.cap is not None:
            if self.peak > self.cap:
                return (f"{self.detector}: {self.path} held {self.peak:,} entries, above its cap of {self.cap:,} "
                        f"(after {packets:,} spoofed packets)")
            return None
        if len(self.sizes) < 2:
            return None
        # peaks of each half, not single samples: a table emptied at the
        # end of every time window is caught at a different point of its
        # cycle at each checkpoint, but its peaks stay level
        half = len(self.sizes) // 2
        first, second = max(self.sizes[:half]), max(self.sizes[half:])
        if second - first > max(PLATEAU_GROWTH * first, PLATEAU_SLACK):
            return (f"{self.detector}: {self.path} grows without bound and has no cap: it peaked at {first:,} "
                    f"entries in the first half and {second:,} in the second of {packets:,} spoofed packets")
        return None


def bounded_check(detectors: List[Any], packets: Iterable[PacketInfo], total: int,
                  checkpoints: int = CHECKPOINTS) -> List[Growth]:
    """Feeds packets to every detector, recording the size of every tracked
    container at checkpoints evenly spread over total packets."""
    every = max(total // checkpoints, 1)
    growth: Dict[Tuple[str, str], Growth] = {}
    processors = [detector.process_packet for detector in detectors]
    for index, packet in enumerate(packets, start=1):
        for process in processors:
            process(packet)
        if index % every == 0 or index == total:
            for detector in detectors:
                for path, (owner, size) in tracked_sizes(detector).items():
                    key = (detector.name, path)
                    if key not in growth:
                        growth[key] = Growth(detector.name, path, tracked_cap(owner))
                    growth[key].sizes.append(size)
    return list(growth.values())


@register("memory", "bounded", "every detector's state stays under its cap during a spoofed-source flood")
def bounded(ctx: BenchContext) -> list:
    from src.engine import build_detectors

    config = bench_config(ctx, with_ml_model=True)
    detectors = build_detectors(config)
    total = ctx.settings.flood_packets
    stream = (packet for _, packet in ctx.generator(event_share=0.0).stream("spoofed_flood", total))
    findings = bounded_check(detectors, stream, total)
    by_detector: Dict[str, List[Growth]] = {}
    for item in findings:
        by_detector.setdefault(item.detector, []).append(item)
    for name, items in by_detector.items():
        problems = [p for p in (item.problem(total) for item in items) if p]
        largest = max(items, key=lambda item: item.peak)
        ctx.metric(f"memory.bounded.{name}.peak_entries", "entries", LOWER_IS_BETTER, [float(largest.peak)],
                   params={"container": largest.path, "cap": largest.cap, "packets": total,
                           "profile": "spoofed_flood"},
                   description="the largest tracked table during the flood")
        if problems:
            ctx.check(f"memory.bounded.{name}", False, "; ".join(problems))
        else:
            ctx.check(f"memory.bounded.{name}", True,
                      f"largest table {largest.path} peaked at {largest.peak:,} entries"
                      + (f" (cap {largest.cap:,})" if largest.cap is not None
                         else " (no cap of its own; it stopped growing during the flood)"))
    ctx.note("memory.bounded checks each detector's top-level tables; per-key inner tables have their own "
             "caps (e.g. ports per source), which this check doesn't walk")
    return []
