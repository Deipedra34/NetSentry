"""The database: event insert throughput with the real schema and indexes,
and the dashboard's read queries on tables of 10k, 100k and 1M events.

Database.log_event() is the only write path: it inserts and commits one
event at a time (there is no batched path to compare it with). Inserts are
measured on a file in the scratch directory (with the platform's normal
fsync behavior) and in memory, which separates SQLite's own cost from the
disk's. Reads go through the dashboard's JSON endpoints in Flask's test
client (no socket), plus the reports' top-sources query.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER, LOWER_IS_BETTER
from src.database import Database, Event

INSERT_EVENTS = 5_000
EVENT_TYPES = ("PORT_SCAN", "SYN_FLOOD", "DNS_TUNNEL", "BRUTE_FORCE", "ICMP_FLOOD", "TLS_ANOMALY", "BEACONING",
               "DATA_EXFILTRATION", "TRAFFIC_ANOMALY", "ARP_SPOOF")
SEED_SPAN = timedelta(days=7)


def synthetic_events(seed: int, count: int, now: datetime) -> List[Event]:
    """count events spread over the 7 days before now, from 2,000 sources,
    with details of typical length; deterministic for a seed."""
    rng = random.Random(seed)  # nosec B311 - synthetic data, not security
    events = []
    for index in range(count):
        event_type = EVENT_TYPES[rng.randrange(len(EVENT_TYPES))]
        source = f"198.51.{rng.randrange(8)}.{rng.randrange(250)}"
        when = now - timedelta(seconds=rng.random() * SEED_SPAN.total_seconds())
        details = (f"{event_type.lower()} from {source}: {rng.randrange(10, 500)} packets in "
                   f"{rng.randrange(5, 60)}s (threshold: {rng.randrange(10, 100)}); event {index}")
        events.append(Event(event_type=event_type, source_ip=source, details=details, timestamp=when))
    return events


def insert_all(database: Database, events: List[Event]) -> int:
    log = database.log_event
    for event in events:
        event.id = None
        log(event)
    return len(events)


def fresh_database(path: str) -> Database:
    if path != ":memory:":
        for suffix in ("", "-journal", "-wal", "-shm"):
            Path(f"{path}{suffix}").unlink(missing_ok=True)
    return Database(path)


def populate(database: Database, events: List[Event]) -> None:
    """Fills the real table quickly (setup, not measured): the same columns
    log_event writes, in one transaction."""
    rows = [(e.timestamp.isoformat(), e.source_ip, e.event_type, e.details) for e in events]
    with database._lock:  # noqa: SLF001 - benchmark setup on the real connection
        database._conn.executemany(
            "INSERT INTO events (timestamp, source_ip, event_type, details) VALUES (?, ?, ?, ?)", rows)
        database._conn.commit()


@register("database", "insert", "event insert throughput with the real schema (Database.log_event)")
def insert(ctx: BenchContext) -> list:
    count = min(ctx.settings.packets, INSERT_EVENTS)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = synthetic_events(ctx.settings.seed, count, now)
    for label, path in (("file", str(ctx.scratch / "insert.db")), ("memory", ":memory:")):
        timing = ctx.runner.measure(partial(insert_all, events=events), setup=partial(fresh_database, path),
                                    teardown=lambda database: database.close())
        ctx.metric(f"database.insert.{label}.events_per_second", "events/s", HIGHER_IS_BETTER, timing.rates(count),
                   params={"events": count, "storage": label, "commit": "per event"},
                   description="Database.log_event, one INSERT and one commit per event")
    ctx.note("database.insert: log_event commits every event; NetSentry has no batched write path to compare")
    return []


def read_queries(app: Any, database: Database, now: datetime) -> Dict[str, Callable[[], Any]]:
    client = app.test_client()

    def get(url: str) -> Callable[[], Any]:
        def request() -> Any:
            response = client.get(url)
            if response.status_code != 200:
                raise RuntimeError(f"{url} returned {response.status_code}")
            return len(response.data)
        return request

    return {
        "events_list": get("/api/events?limit=100"),
        "stats": get("/api/stats"),
        "timeline_24h": get("/api/stats/timeline?range=24h"),
        "timeline_7d": get("/api/stats/timeline?range=7d"),
        "distribution_24h": get("/api/stats/distribution?range=24h"),
        "top_sources_7d": lambda: database.top_source_ips(now - SEED_SPAN, now, 10),
    }


QUERY_CALLS = 20


def run_query(state: Any, query: Callable[[], Any], calls: int) -> Any:
    result = None
    for _ in range(calls):
        result = query()
    return result


@register("database", "queries", "dashboard read queries at 10k, 100k (and 1M with --full) stored events")
def queries(ctx: BenchContext) -> list:
    from src.config import LiveStreamConfig
    from src.web import create_app

    now = datetime.now(timezone.utc)
    for size in ctx.settings.database_sizes:
        path = ctx.scratch / f"queries-{size}.db"
        database = fresh_database(str(path))
        try:
            populate(database, synthetic_events(ctx.settings.seed, size, now))
            app = create_app(database, disable_auth=True, live_stream_config=LiveStreamConfig(enabled=False))
            for name, query in read_queries(app, database, now).items():
                calls = QUERY_CALLS if size <= 100_000 else max(QUERY_CALLS // 4, 1)
                timing = ctx.runner.measure(partial(run_query, query=query, calls=calls))
                ctx.metric(f"database.query.{name}.{size}.ms", "ms", LOWER_IS_BETTER,
                           timing.per_unit(calls, scale_ns=1_000_000),
                           params={"stored_events": size, "query": name, "calls_per_repetition": calls},
                           description="one dashboard request (or report query), Flask test client, no socket")
        finally:
            database.close()
    return []


