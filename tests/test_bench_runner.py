"""Tests for the benchmark runner (benchmarks/runner.py), on fake clocks
and a fake gc module: nothing here depends on real timing."""

from __future__ import annotations

from typing import List

import pytest

from benchmarks.runner import Runner, Timing


class Recorder:
    """A fake clock, CPU clock and gc module writing one shared log."""

    def __init__(self, step: int = 100, enabled: bool = True) -> None:
        self.log: List[str] = []
        self.now = 0
        self.cpu = 0
        self.step = step
        self.enabled = enabled

    def clock(self) -> int:
        self.log.append("clock")
        self.now += self.step
        return self.now

    def cpu_clock(self) -> int:
        self.log.append("cpu")
        self.cpu += self.step // 2
        return self.cpu

    def collect(self) -> None:
        self.log.append("collect")

    def isenabled(self) -> bool:
        return self.enabled

    def disable(self) -> None:
        self.log.append("disable")
        self.enabled = False

    def enable(self) -> None:
        self.log.append("enable")
        self.enabled = True


def make_runner(recorder: Recorder, repetitions: int = 3, warmup: int = 2) -> Runner:
    return Runner(repetitions, warmup, clock=recorder.clock, cpu_clock=recorder.cpu_clock, gc_module=recorder)


def test_warmups_run_but_are_not_recorded() -> None:
    recorder = Recorder()
    calls: List[int] = []
    timing = make_runner(recorder).measure(lambda state: calls.append(state) or len(calls), setup=lambda: len(calls))
    assert calls == [0, 1, 2, 3, 4]
    assert timing.results == [3, 4, 5]
    assert len(timing.wall_ns) == len(timing.cpu_ns) == 3


def test_setup_and_teardown_stay_outside_the_timed_section() -> None:
    recorder = Recorder()
    runner = make_runner(recorder, repetitions=1, warmup=0)
    runner.measure(lambda state: recorder.log.append("body"), setup=lambda: recorder.log.append("setup"),
                   teardown=lambda state: recorder.log.append("teardown"))
    assert recorder.log == ["setup", "collect", "disable", "cpu", "clock", "body", "clock", "cpu", "enable",
                            "teardown"]


def test_the_collector_is_only_disabled_while_timing() -> None:
    recorder = Recorder()
    seen: List[bool] = []
    make_runner(recorder).measure(lambda state: seen.append(recorder.enabled))
    assert seen == [False] * 5
    assert recorder.enabled is True
    assert recorder.log.count("collect") == 5


def test_a_disabled_collector_stays_disabled() -> None:
    recorder = Recorder(enabled=False)
    make_runner(recorder).measure(lambda state: None)
    assert "enable" not in recorder.log and recorder.enabled is False


def test_the_collector_is_restored_when_the_body_fails() -> None:
    recorder = Recorder()
    torn_down: List[object] = []

    def boom(state: object) -> None:
        raise RuntimeError("broken benchmark")

    with pytest.raises(RuntimeError):
        make_runner(recorder).measure(boom, setup=lambda: "state", teardown=torn_down.append)
    assert recorder.enabled is True
    assert torn_down == ["state"]


def test_wall_and_cpu_nanoseconds() -> None:
    recorder = Recorder(step=1_000)
    timing = make_runner(recorder, repetitions=2, warmup=0).measure(lambda state: None)
    assert timing.wall_ns == [1_000, 1_000]
    assert timing.cpu_ns == [500, 500]


def test_derived_samples() -> None:
    timing: Timing = Timing(wall_ns=[2_000_000_000, 1_000_000_000], cpu_ns=[1_000_000_000, 500_000_000])
    assert timing.rates(1_000) == [500.0, 1_000.0]
    assert timing.per_unit(1_000) == [2_000.0, 1_000.0]  # µs per unit
    assert timing.per_unit(1_000, cpu=True) == [1_000.0, 500.0]
    assert timing.per_unit(1_000, scale_ns=1_000_000) == [2.0, 1.0]


def test_bad_arguments() -> None:
    with pytest.raises(ValueError):
        Runner(repetitions=0)
    with pytest.raises(ValueError):
        Runner(warmup=-1)


def test_real_clocks_work() -> None:
    timing = Runner(repetitions=2, warmup=1).measure(lambda state: sum(range(100)))
    assert timing.results == [4950, 4950]
    assert all(ns >= 0 for ns in timing.wall_ns + timing.cpu_ns)
