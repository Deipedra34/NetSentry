"""The database benchmarks run end to end on tiny tables."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path

from benchmarks.context import run_suite
from benchmarks.settings import make_settings
from benchmarks.suites import database


def test_insert_benchmark(tmp_path: Path) -> None:
    settings = make_settings("quick", insert_events=50, repetitions=1, warmup=0, only=("database.insert",),
                             output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    for storage in ("file", "memory"):
        metric = result.metric(f"database.insert.{storage}.events_per_second")
        assert metric is not None and metric.params["events"] == 50


def test_synthetic_events_are_deterministic_and_inside_the_window() -> None:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    first = database.synthetic_events(1, 100, now)
    assert [vars(e) for e in first] == [vars(e) for e in database.synthetic_events(1, 100, now)]
    assert all(now - database.SEED_SPAN <= e.timestamp <= now for e in first)


def test_insert_all_writes_every_event(tmp_path: Path) -> None:
    db = database.fresh_database(str(tmp_path / "x.db"))
    events = database.synthetic_events(2, 30, datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert database.insert_all(db, events) == 30
    assert db.count_events() == 30
    db.close()
    db = database.fresh_database(str(tmp_path / "x.db"))
    assert db.count_events() == 0
    db.close()


def test_query_benchmark_on_a_small_table(tmp_path: Path) -> None:
    settings = make_settings("quick", packets=50, repetitions=1, warmup=0, only=("database.queries",),
                             output_dir=tmp_path, database_sizes=(300,))
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    for name in ("events_list", "stats", "timeline_24h", "timeline_7d", "distribution_24h", "top_sources_7d"):
        metric = result.metric(f"database.query.{name}.300.ms")
        assert metric is not None and metric.params["stored_events"] == 300


def test_populated_table_answers_the_dashboard(tmp_path: Path) -> None:
    from src.config import LiveStreamConfig
    from src.web import create_app

    now = datetime.now(timezone.utc)
    db = database.fresh_database(str(tmp_path / "q.db"))
    database.populate(db, database.synthetic_events(3, 500, now))
    assert db.count_events() == 500
    app = create_app(db, disable_auth=True, live_stream_config=LiveStreamConfig(enabled=False))
    queries = database.read_queries(app, db, now)
    assert queries["events_list"]() > 1000  # bytes of JSON
    assert len(queries["top_sources_7d"]()) == 10
    db.close()
