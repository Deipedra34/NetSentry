"""Incident correlation (src/incidents/): what it adds per event.

- Throughput: stored events correlated per second, with every event a
  transaction on a database file, as in a capture; and in memory, which
  leaves the disk out. The insert of the event itself isn't part of it
  (database.insert measures that).
- A flood of new sources: more actors than the correlator may keep open,
  so most events take the overflow path. A check confirms the bound.
- The whole engine pipeline with correlation off and on, on the profile
  that raises the most events.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import partial
from importlib.util import find_spec
from ipaddress import ip_address
from typing import List

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER
from benchmarks.suites.database import fresh_database, insert_all, synthetic_events
from benchmarks.suites.pipeline import Pipeline, build_pipeline, close_pipeline, pipeline_config, run_pipeline
from src.database import Event

# raises an event for about every fourth packet, so correlation weighs most
PIPELINE_PROFILE = "dns_heavy"
# actors in the flood benchmark per incident it may keep open
FLOOD_FACTOR = 10
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def correlate_all(correlator: object, events: List[Event]) -> int:
    process = correlator.process  # type: ignore[attr-defined]
    for event in events:
        process(event)
    return len(events)


def available(ctx: BenchContext) -> bool:
    """False, with a note, when the measured code has no correlator: the
    benchmark workflow also runs this harness against older releases."""
    if find_spec("src.incidents") is not None:
        return True
    ctx.note("incidents: this version has no incident correlation; nothing measured")
    return False


def measure_correlator(ctx: BenchContext, name: str, path: str, events: List[Event], description: str) -> None:
    """Correlates events, already stored in a new database at path."""
    from src.config import IncidentsConfig
    from src.incidents.correlator import Correlator

    def setup() -> object:
        database = fresh_database(path)
        insert_all(database, events)
        return Correlator(database, IncidentsConfig())

    timing = ctx.runner.measure(partial(correlate_all, events=events), setup=setup,
                                teardown=lambda correlator: correlator.database.close())
    rates = timing.rates(len(events))
    ctx.metric(name, "events/s", HIGHER_IS_BETTER, rates, params={"events": len(events)}, description=description)


@register("incidents", "correlate", "events correlated into incidents per second")
def correlate(ctx: BenchContext) -> list:
    if not available(ctx):
        return []
    events = sorted(synthetic_events(ctx.settings.seed, ctx.settings.insert_events, NOW), key=lambda e: e.timestamp)
    for label, path in (("file", str(ctx.scratch / "incidents.db")), ("memory", ":memory:")):
        measure_correlator(ctx, f"incidents.correlate.{label}.events_per_second", path, events,
                           f"Correlator.process() on stored events, database: {label}")
    return []


def flood_events(count: int) -> List[Event]:
    """count events 1 ms apart, each from a source of its own."""
    base = int(ip_address("198.18.0.0"))
    return [Event(event_type="PORT_SCAN", source_ip=str(ip_address(base + index)), details="synthetic scan",
                  timestamp=NOW + timedelta(milliseconds=index)) for index in range(count)]


@register("incidents", "flood", "correlating a flood of new sources, with open incidents bounded")
def flood(ctx: BenchContext) -> list:
    if not available(ctx):
        return []
    from src.config import IncidentsConfig
    from src.incidents.correlator import Correlator

    # 198.18.0.0/15 has 131,072 addresses
    events = flood_events(min(ctx.settings.insert_events, 100_000))
    limit = max(1, len(events) // FLOOD_FACTOR)
    peaks: List[int] = []

    def setup() -> object:
        database = fresh_database(":memory:")
        insert_all(database, events)
        return Correlator(database, IncidentsConfig(max_open_incidents=limit))

    def teardown(correlator: object) -> None:
        peaks.append(correlator.open_count)  # type: ignore[attr-defined]
        correlator.database.close()  # type: ignore[attr-defined]

    timing = ctx.runner.measure(partial(correlate_all, events=events), setup=setup, teardown=teardown)
    ctx.metric("incidents.flood.events_per_second", "events/s", HIGHER_IS_BETTER, timing.rates(len(events)),
               params={"events": len(events), "max_open_incidents": limit},
               description="Correlator.process() on events that each have a new source, in memory")
    # one overflow incident per stage comes on top of the limit
    ctx.check("incidents.flood.bounded", max(peaks) <= limit + 1,
              f"{max(peaks)} incidents open after {len(events)} new sources (limit {limit}, plus 1 overflow)")
    return []


@register("incidents", "pipeline", "the full engine pipeline with incident correlation off and on")
def pipeline_cost(ctx: BenchContext) -> list:
    if not available(ctx):
        return []
    from src.incidents.service import build_incident_service

    config = pipeline_config(ctx)
    packets = ctx.traffic(PIPELINE_PROFILE)
    counter = iter(range(1_000_000))

    def setup(correlating: bool) -> Pipeline:
        built = build_pipeline(config, ctx.scratch / f"incidents-{next(counter)}.db")
        if correlating:
            built.engine.incidents = build_incident_service(built.database, config)
        return built

    for label, correlating in (("off", False), ("on", True)):
        timing = ctx.runner.measure(partial(run_pipeline, packets=packets), setup=partial(setup, correlating),
                                    teardown=close_pipeline)
        ctx.metric(f"incidents.pipeline.{label}.packets_per_second", "packets/s", HIGHER_IS_BETTER,
                   timing.rates(len(packets)), params={"packets": len(packets), "events": timing.results[0]},
                   description=f"the full pipeline on {PIPELINE_PROFILE}, incident correlation {label}")
    return []
