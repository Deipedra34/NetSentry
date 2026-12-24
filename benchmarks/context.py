"""What a benchmark function gets: the settings, a configured runner, a
scratch directory, cached synthetic traffic, and the result to add its
metrics and checks to."""

from __future__ import annotations

import logging
import tempfile
import time
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any, Dict, Iterator, List, Optional, Sequence, Tuple

from benchmarks import environment, registry
from benchmarks.results import Check, Metric, Result, make_metric, write_result
from benchmarks.runner import Runner
from benchmarks.safety import guard_network
from benchmarks.settings import RunSettings
from benchmarks.traffic import TrafficGenerator
from src.packet_info import PacketInfo


class BenchContext:
    """The state one run shares between its benchmarks."""

    def __init__(self, settings: RunSettings, result: Result, scratch: Path, out: IO[str],
                 runner: Optional[Runner] = None) -> None:
        self.settings = settings
        self.result = result
        self.scratch = scratch
        self.out = out
        self.runner = runner or Runner(settings.repetitions, settings.warmup)
        self._traffic: Dict[Tuple[Any, ...], List[PacketInfo]] = {}

    def traffic(self, profile: Optional[str] = None, count: Optional[int] = None, hosts: Optional[int] = None,
                event_share: Optional[float] = None, rate: Optional[float] = None) -> List[PacketInfo]:
        """The run's packets for profile (the run's own profile by default),
        generated once and shared. Benchmarks must not mutate them."""
        settings = self.settings
        key = (profile or settings.profile, count or settings.packets, hosts or settings.hosts,
               settings.event_share if event_share is None else event_share, rate)
        if key not in self._traffic:
            generator = TrafficGenerator(settings.seed, key[2], event_share=key[3],
                                         **({"rate": rate} if rate else {}))
            self._traffic[key] = generator.packets(key[0], key[1])
        return self._traffic[key]

    def generator(self, hosts: Optional[int] = None, event_share: Optional[float] = None,
                  rate: Optional[float] = None) -> TrafficGenerator:
        """A fresh generator with the run's seed (for streamed traffic)."""
        settings = self.settings
        return TrafficGenerator(settings.seed, hosts or settings.hosts,
                                event_share=settings.event_share if event_share is None else event_share,
                                **({"rate": rate} if rate else {}))

    def metric(self, name: str, unit: str, direction: str, samples: Sequence[float],
               params: Optional[Dict[str, Any]] = None, description: str = "") -> Metric:
        metric = make_metric(name, unit, direction, samples, self.settings.noisy_threshold, params, description)
        self.result.add(metric)
        return metric

    def check(self, name: str, passed: bool, message: str) -> Check:
        check = Check(name, passed, message)
        self.result.checks.append(check)
        self.log(f"  [{'PASS' if passed else 'FAIL'}] {name}: {message}")
        return check

    def note(self, text: str) -> None:
        if text not in self.result.notes:
            self.result.notes.append(text)

    def log(self, text: str) -> None:
        self.out.write(text + "\n")
        self.out.flush()


@contextmanager
def quiet_netsentry_logs() -> Iterator[None]:
    """NetSentry's loggers keep their levels, so log records are still
    created as in production, but they go to a NullHandler instead of the
    console: formatting and writing log output aren't measured."""
    root = logging.getLogger("netsentry")
    saved = (root.handlers[:], root.propagate, root.level)
    root.handlers = [logging.NullHandler()]
    root.propagate = False
    if root.level == logging.NOTSET:
        root.setLevel(logging.INFO)
    try:
        yield
    finally:
        root.handlers, root.propagate, level = saved[0], saved[1], saved[2]
        root.setLevel(level)


def result_name(settings: RunSettings, env: Dict[str, Any], now: datetime) -> str:
    commit = (env.get("git_commit") or "nocommit")[:10]
    return f"netsentry-bench-{settings.scale}-{settings.profile}-{commit}-{now.strftime('%Y%m%dT%H%M%SZ')}.json"


def run_suite(settings: RunSettings, out: IO[str], runner: Optional[Runner] = None,
              now: Optional[datetime] = None) -> Tuple[Result, Path]:
    """Runs the selected benchmarks and writes the result file: into
    settings.output_dir, or into a new temporary directory that is kept.
    A benchmark that raises is recorded as an error; the others still run.
    Returns (result, path of the result file)."""
    benchmarks = registry.select(settings.only)
    env = environment.capture()
    result = Result(environment=env, settings=settings.to_dict())
    result.notes.extend(settings.warnings)
    with guard_network(), quiet_netsentry_logs(), tempfile.TemporaryDirectory(prefix="netsentry-bench-") as scratch:
        context = BenchContext(settings, result, Path(scratch), out, runner)
        context.log(f"seed {settings.seed}, scale {settings.scale}, profile {settings.profile}, "
                    f"{settings.packets} packets, {settings.hosts} hosts")
        for benchmark in benchmarks:
            context.log(f"{benchmark.full_name} ...")
            started = time.perf_counter()
            try:
                benchmark.function(context)
            except Exception as exc:  # noqa: BLE001 - one broken benchmark must not hide the others
                result.errors.append({"benchmark": benchmark.full_name, "error": f"{type(exc).__name__}: {exc}"})
                context.log(traceback.format_exc().rstrip())
            # how long it took, for choosing --only and scales (not a result)
            context.log(f"{benchmark.full_name} took {time.perf_counter() - started:.1f} s")
    output_dir = settings.output_dir or Path(tempfile.mkdtemp(prefix="netsentry-bench-results-"))
    path = write_result(result, output_dir / result_name(settings, env, now or datetime.now(timezone.utc)))
    return result, path
