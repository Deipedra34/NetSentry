"""Incident correlation (src/incidents/): what it adds per event.

- Throughput: stored events correlated per second, with every event a
  transaction on a database file, as in a capture; and in memory, which
  leaves the disk out. The insert of the event itself isn't part of it
  (database.insert measures that).
"""

from __future__ import annotations

from datetime import datetime, timezone
from functools import partial
from importlib.util import find_spec
from typing import List

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER
from benchmarks.suites.database import fresh_database, insert_all, synthetic_events
from src.database import Event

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
