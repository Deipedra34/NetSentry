"""SIEM and live stream benchmarks on tiny counts: memory and loopback
delivery, the overflow drop count, and fan-out to every client."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from benchmarks.context import BenchContext, run_suite
from benchmarks.results import Result
from benchmarks.settings import make_settings
from benchmarks.suites import outputs
from benchmarks.suites.common import bench_config, siem_forwarder, with_memory_siem
from benchmarks.suites.database import fresh_database, populate, synthetic_events
from tests.test_bench_suite_pipeline import no_outside_world  # noqa: F401


def context(tmp_path: Path) -> BenchContext:
    return BenchContext(make_settings("quick", output_dir=tmp_path), Result({}, {}), tmp_path, io.StringIO())


def test_memory_delivery_counts_every_event(tmp_path: Path) -> None:
    transports: list = []
    forwarder = siem_forwarder(with_memory_siem(bench_config(context(tmp_path)), formats=("cef",)), transports)
    assert outputs.forward_all(forwarder, synthetic_events(1, 30, outputs.NOW)) == 30
    assert transports[0].messages == 30


def test_loopback_listener_reads_every_line(tmp_path: Path) -> None:
    listener = outputs.LineCounter()
    try:
        run = outputs.tcp_forwarder(context(tmp_path), listener)
        assert outputs.forward_over_tcp(run, synthetic_events(2, 25, outputs.NOW)) == 25
        assert listener.lines == 25
        outputs.close_tcp(run)
    finally:
        listener.close()


def test_overflow_keeps_the_queue_size(tmp_path: Path) -> None:
    config = with_memory_siem(bench_config(context(tmp_path)))
    config.siem.queue_size = 10
    forwarder = siem_forwarder(config, [])
    assert outputs.overflow(forwarder, synthetic_events(3, 35, outputs.NOW)) == 25
    assert forwarder.destinations[0].sender is not None and forwarder.destinations[0].sender.queued == 10


@pytest.mark.parametrize("clients", [1, 3])
def test_fanout_reaches_every_client(tmp_path: Path, clients: int) -> None:
    database = fresh_database(str(tmp_path / "f.db"))
    populate(database, synthetic_events(4, 40, outputs.NOW))
    fanout = outputs.open_fanout(database, clients)
    assert outputs.deliver_once(fanout) == 40 * clients
    outputs.close_fanout(fanout)
    database.close()


def test_outputs_benchmarks_end_to_end(tmp_path: Path, no_outside_world: None,  # noqa: F811
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in (("SIEM_EVENTS", 20), ("OVERFLOW_QUEUE", 5), ("OVERFLOW_BURST", 12), ("FANOUT_EVENTS", 15),
                        ("FANOUT_CLIENTS", (1, 2))):
        monkeypatch.setattr(outputs, name, value)
    settings = make_settings("quick", repetitions=1, warmup=0, only=("outputs",), output_dir=tmp_path)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    assert all(check.passed for check in result.checks) and len(result.checks) == 3
    assert result.metric("outputs.siem.tcp_loopback.json.events_per_second") is not None
    assert result.metric("outputs.stream.fanout_2.cpu_us_per_delivered") is not None
