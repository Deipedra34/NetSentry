"""The benchmarks the suite knows about, by name and group."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List

# a benchmark gets a run context (benchmarks/context.py) and returns its
# metrics; typed loosely here so this module imports nothing heavy
BenchmarkFunction = Callable[[Any], List[Any]]


@dataclass(frozen=True)
class Benchmark:
    """One benchmark: `group.name` is how --only and `list` refer to it."""

    group: str
    name: str
    description: str
    function: BenchmarkFunction

    @property
    def full_name(self) -> str:
        return f"{self.group}.{self.name}"


_BENCHMARKS: Dict[str, Benchmark] = {}


def register(group: str, name: str, description: str) -> Callable[[BenchmarkFunction], BenchmarkFunction]:
    """Decorator: registers function as benchmark group.name. Names are
    unique; registering one twice raises ValueError."""

    def decorate(function: BenchmarkFunction) -> BenchmarkFunction:
        benchmark = Benchmark(group, name, description, function)
        if benchmark.full_name in _BENCHMARKS:
            raise ValueError(f"benchmark {benchmark.full_name} is registered twice")
        _BENCHMARKS[benchmark.full_name] = benchmark
        return function

    return decorate


def all_benchmarks() -> List[Benchmark]:
    """Every registered benchmark, in registration order."""
    _load_suites()
    return list(_BENCHMARKS.values())


def select(only: Iterable[str]) -> List[Benchmark]:
    """The benchmarks named by only (full names or group names); every
    benchmark when only is empty. Raises ValueError for an unknown name."""
    benchmarks = all_benchmarks()
    wanted = [item for item in only if item]
    if not wanted:
        return benchmarks
    known = {b.full_name for b in benchmarks} | {b.group for b in benchmarks}
    unknown = sorted(set(wanted) - known)
    if unknown:
        raise ValueError(f"unknown benchmark(s): {', '.join(unknown)} (see `python -m benchmarks list`)")
    return [b for b in benchmarks if b.full_name in wanted or b.group in wanted]


def _load_suites() -> None:
    """Imports the benchmark modules, which register themselves."""
    import benchmarks.suites  # noqa: F401 - imported for its registrations
