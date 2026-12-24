"""The benchmark runner: warmup, timed repetitions, GC control.

For every repetition, outside the timed section, setup() builds fresh
state and teardown() disposes of it. Inside, the body runs with the
garbage collector disabled (after a gc.collect()), timed with
time.perf_counter_ns for wall time and time.process_time_ns for CPU
time; the collector is restored to its previous state right after.
Warmup repetitions run exactly the same way and are discarded.
"""

from __future__ import annotations

import gc
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Generic, List, Optional, TypeVar

S = TypeVar("S")
Clock = Callable[[], int]


@dataclass
class Timing(Generic[S]):
    """The timed repetitions of one body: wall and CPU nanoseconds, and
    whatever the body returned each time (event counts, for example)."""

    wall_ns: List[int] = field(default_factory=list)
    cpu_ns: List[int] = field(default_factory=list)
    results: List[Any] = field(default_factory=list)

    def rates(self, units: float) -> List[float]:
        """units per wall-clock second, per repetition (e.g. packets/s)."""
        return [units * 1e9 / max(ns, 1) for ns in self.wall_ns]

    def per_unit(self, units: float, scale_ns: float = 1_000.0, cpu: bool = False) -> List[float]:
        """Time per unit, per repetition, in units of scale_ns nanoseconds
        (1,000 gives µs per unit, 1,000,000 ms per unit)."""
        samples = self.cpu_ns if cpu else self.wall_ns
        return [ns / max(units, 1) / scale_ns for ns in samples]


class Runner:
    """Runs bodies warmup + repetitions times. The clocks and the gc
    module are injectable so tests can check the procedure without
    timing anything real."""

    def __init__(
        self,
        repetitions: int = 5,
        warmup: int = 1,
        clock: Clock = time.perf_counter_ns,
        cpu_clock: Clock = time.process_time_ns,
        gc_module: Any = gc,
    ) -> None:
        if repetitions < 1:
            raise ValueError("at least one timed repetition is needed")
        if warmup < 0:
            raise ValueError("warmup can't be negative")
        self.repetitions = repetitions
        self.warmup = warmup
        self.clock = clock
        self.cpu_clock = cpu_clock
        self.gc = gc_module

    def measure(
        self,
        body: Callable[[S], Any],
        setup: Optional[Callable[[], S]] = None,
        teardown: Optional[Callable[[S], None]] = None,
    ) -> Timing[S]:
        """Times body(state) where state = setup() for each repetition."""
        timing: Timing[S] = Timing()
        for run in range(self.warmup + self.repetitions):
            state = setup() if setup is not None else None
            try:
                wall, cpu, result = self._timed(body, state)  # type: ignore[arg-type]
            finally:
                if teardown is not None:
                    teardown(state)  # type: ignore[arg-type]
            if run >= self.warmup:
                timing.wall_ns.append(wall)
                timing.cpu_ns.append(cpu)
                timing.results.append(result)
        return timing

    def _timed(self, body: Callable[[S], Any], state: S) -> tuple[int, int, Any]:
        self.gc.collect()
        was_enabled = self.gc.isenabled()
        self.gc.disable()
        try:
            cpu_start = self.cpu_clock()
            start = self.clock()
            result = body(state)
            end = self.clock()
            cpu_end = self.cpu_clock()
        finally:
            if was_enabled:
                self.gc.enable()
        return end - start, cpu_end - cpu_start, result
