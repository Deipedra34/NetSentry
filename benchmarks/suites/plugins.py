"""The plugin host's cost per packet and its two safety nets.

- Overhead: the full pipeline with no plugin host, then with 1 and 5
  trivial plugins (process_packet returns None), plus the host's own time
  per packet measured directly.
- Time budget: a plugin whose every call takes 2 ms on the host's
  injectable perf_counter (no sleeping) must be disabled after the first
  window of calls, and the engine must go on.
- Circuit breaker: a plugin that raises on every packet must be disabled
  after max_errors errors.

The plugins are written to the run's scratch directory and imported the
way NetSentry imports any plugin; nothing outside it is read.
"""

from __future__ import annotations

import sys
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import LOWER_IS_BETTER
from benchmarks.suites.pipeline import measure_pipeline, pipeline_config
from src.config import PluginsConfig, parse_plugin_entries
from src.packet_info import PacketInfo
from src.plugins import registry as plugin_registry
from src.plugins.host import ACTIVE, PluginHost
from src.plugins.naming import module_name
from src.plugins.runtime import BUDGET_WINDOW_CALLS

PLUGIN_COUNTS = (1, 5)
SLOW_CALL_SECONDS = 0.002


def plugin_source(name: str, body: str) -> str:
    return (
        "from src.plugins.api import BasePlugin, PluginInfo\n\n\n"
        "class Plugin(BasePlugin):\n"
        f"    info = PluginInfo(name={name!r}, version='1.0', api_version=1, description='benchmark plugin',\n"
        "                      author='benchmarks',\n"
        "                      event_types={'bench_hit': {'label': 'Bench hit', 'default_severity': 'low'}})\n\n"
        "    def process_packet(self, packet):\n"
        f"        {body}\n"
    )


def write_plugins(directory: Path, bodies: Dict[str, str]) -> None:
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    directory.chmod(0o755)
    for name, body in bodies.items():
        path = directory / f"{name}.py"
        path.write_text(plugin_source(name, body), encoding="utf-8")
        path.chmod(0o644)


def unload(names: List[str]) -> None:
    """Forgets the plugin modules and event types, so the next host can
    import them again."""
    for name in names:
        plugin_registry.unregister_plugin(name)
        prefix = module_name(name)
        for key in [k for k in sys.modules if k == prefix or k.startswith(prefix + ".")]:
            del sys.modules[key]


def make_host(directory: Path, names: List[str], perf_counter: Optional[Callable[[], float]] = None) -> PluginHost:
    load = [{"name": name} for name in names]
    entries, problems = parse_plugin_entries(load)
    if problems:
        raise RuntimeError(f"plugin entries refused: {problems}")
    unload(names)
    extra: Dict[str, Any] = {"perf_counter": perf_counter} if perf_counter is not None else {}
    host = PluginHost(PluginsConfig(enabled=True, directory=str(directory), load=load), entries,
                      state_root=None, cwd=directory.parent, **extra)
    host.load()
    loaded = [record.name for record in host.active]
    if loaded != names:
        raise RuntimeError(f"only {loaded} of {names} loaded: {[r.reason for r in host.records]}")
    return host


def trivial_names(count: int) -> List[str]:
    return [f"bench_trivial_{index}" for index in range(count)]


def same(host: PluginHost) -> PluginHost:
    return host


def run_host(host: PluginHost, packets: List[PacketInfo]) -> int:
    process = host.process_packet
    for packet in packets:
        process(packet)
    return len(packets)


class SteppingCounter:
    """perf_counter for the time-budget check: each read is step seconds
    after the last, so every plugin call appears to take step seconds."""

    def __init__(self, step: float) -> None:
        self.step = step
        self.now = 0.0

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def calls_until_disabled(host: PluginHost, name: str, packets: List[PacketInfo]) -> Optional[int]:
    """Packets fed before plugin name stopped being active, or None."""
    for count, packet in enumerate(packets, start=1):
        host.process_packet(packet)
        record = host.record(name)
        if record is not None and record.status != ACTIVE:
            return count
    return None


def check_limits(ctx: BenchContext, directory: Path, packets: List[PacketInfo]) -> None:
    feed = (packets * (BUDGET_WINDOW_CALLS // max(len(packets), 1) + 2))[: BUDGET_WINDOW_CALLS + 10]
    slow = make_host(directory, ["bench_slow"], perf_counter=SteppingCounter(SLOW_CALL_SECONDS))
    disabled_after = calls_until_disabled(slow, "bench_slow", feed)
    reason = (slow.record("bench_slow") or slow.records[0]).reason
    ctx.check("plugins.time_budget", disabled_after == BUDGET_WINDOW_CALLS,
              f"a plugin taking {SLOW_CALL_SECONDS * 1000:g} ms per packet was disabled after "
              f"{disabled_after} packets ({reason})")
    unload(["bench_slow"])

    failing = make_host(directory, ["bench_failing"])
    limit = failing.records[0].entry.max_errors
    disabled_after = calls_until_disabled(failing, "bench_failing", feed)
    ctx.check("plugins.circuit_breaker", disabled_after == limit + 1,
              f"a plugin raising on every packet was disabled after {disabled_after} errors "
              f"(max_errors is {limit}): {failing.records[0].reason}")
    unload(["bench_failing"])


@register("plugins", "host", "plugin host overhead with 0, 1 and 5 trivial plugins; time budget and breaker")
def host_overhead(ctx: BenchContext) -> list:
    profile = ctx.settings.profile
    packets = ctx.traffic(profile)
    directory = ctx.scratch / "plugins"
    names = trivial_names(max(PLUGIN_COUNTS))
    write_plugins(directory, {**{name: "return None" for name in names},
                              "bench_slow": "return None",
                              "bench_failing": "raise ValueError('benchmark failure')"})
    config = pipeline_config(ctx)
    baseline = measure_pipeline(ctx, f"plugins_0.{profile}", packets, config)
    for count in PLUGIN_COUNTS:
        chosen = names[:count]
        factory = partial(make_host, directory, chosen)
        rates = measure_pipeline(ctx, f"plugins_{count}.{profile}", packets, config, plugin_host_factory=factory)
        host = factory()
        timing = ctx.runner.measure(partial(run_host, packets=packets), setup=partial(same, host))
        ctx.metric(f"plugins.host_{count}.{profile}.us_per_packet", "us/packet", LOWER_IS_BETTER,
                   timing.per_unit(len(packets)), params={"plugins": count, "packets": len(packets)},
                   description="PluginHost.process_packet alone: one PacketView, then each plugin, timed")
        unload(chosen)
        slower = 1 - sorted(rates)[len(rates) // 2] / sorted(baseline)[len(baseline) // 2]
        ctx.note(f"plugins: {count} trivial plugin(s) cost {slower * 100:.1f}% of pipeline throughput "
                 "(medians)")
    check_limits(ctx, directory, packets)
    return []
