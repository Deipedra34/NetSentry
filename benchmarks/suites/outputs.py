"""Where events go after detection: SIEM forwarding and the live stream.

- SIEM throughput: events normalized, queued, rendered and delivered,
  per format, to an in-memory transport; and as JSON lines over TCP to a
  listener on 127.0.0.1 that this benchmark runs itself (the clock stops
  once the listener has read every line).
- Queue overflow: a burst bigger than siem.queue_size with no sender
  running keeps exactly queue_size records and counts the rest as dropped.
- Live stream fan-out: one poll delivering a batch of stored events to
  1, 10 and 50 open clients, as CPU time per delivered event.

No collector outside this process is ever contacted.
"""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from typing import Any, List

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import HIGHER_IS_BETTER, LOWER_IS_BETTER
from benchmarks.suites.common import MemoryTransport, bench_config, drain, siem_forwarder, with_memory_siem
from benchmarks.suites.database import fresh_database, populate, synthetic_events
from src.config import LiveStreamConfig
from src.detectors import Event
from src.siem.dispatcher import SiemForwarder
from src.siem.transports import TcpTransport, Transport

SIEM_FORMATS = ("json", "cef", "rfc5424")
SIEM_EVENTS = 2_000
OVERFLOW_QUEUE = 1_000
OVERFLOW_BURST = 5_000
FANOUT_CLIENTS = (1, 10, 50)
# one poll's worth: under the largest allowed batch and per-client rate,
# so every event is delivered one by one
FANOUT_EVENTS = 900
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def forward_all(forwarder: SiemForwarder, events: List[Event]) -> int:
    forward = forwarder.forward
    for event in events:
        forward(event)
    return drain(forwarder)


class LineCounter:
    """A TCP listener on 127.0.0.1 that counts newline-framed messages."""

    def __init__(self) -> None:
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.bind(("127.0.0.1", 0))
        self._server.listen(4)
        self.port = self._server.getsockname()[1]
        self.lines = 0
        self._wanted = 0
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, name="bench-siem-listener", daemon=True)
        self._thread.start()

    def expect(self, lines: int) -> None:
        with self._lock:
            self.lines, self._wanted = 0, lines
            self._done.clear()

    def wait(self, timeout: float = 30.0) -> bool:
        return self._done.wait(timeout)

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            with conn:
                while True:
                    try:
                        data = conn.recv(1 << 16)
                    except OSError:
                        break
                    if not data:
                        break
                    with self._lock:
                        self.lines += data.count(b"\n")
                        if self._wanted and self.lines >= self._wanted:
                            self._done.set()

    def close(self) -> None:
        self._server.close()
        self._thread.join(timeout=5)


@dataclass
class TcpRun:
    forwarder: SiemForwarder
    listener: LineCounter
    transports: List[Transport] = field(default_factory=list)


def tcp_forwarder(ctx: BenchContext, listener: LineCounter) -> TcpRun:
    config = with_memory_siem(bench_config(ctx))
    transports: List[Transport] = []

    def factory(destination: Any) -> Transport:
        transport = TcpTransport("127.0.0.1", listener.port, framing="newline")
        transports.append(transport)
        return transport

    return TcpRun(SiemForwarder(config, transport_factory=factory, start=False), listener, transports)


def forward_over_tcp(run: TcpRun, events: List[Event]) -> int:
    run.listener.expect(len(events))
    delivered = forward_all(run.forwarder, events)
    if not run.listener.wait():
        raise RuntimeError(f"the loopback listener got {run.listener.lines} of {len(events)} lines")
    return delivered


def close_tcp(run: TcpRun) -> None:
    for transport in run.transports:
        transport.close()


def overflow(forwarder: SiemForwarder, events: List[Event]) -> int:
    """Submits the whole burst with no sender running; returns the drops."""
    for event in events:
        forwarder.forward(event)
    return sum(d.sender.dropped for d in forwarder.destinations if d.sender is not None)


@register("outputs", "siem", "SIEM throughput to memory and to a loopback TCP listener; queue overflow")
def siem(ctx: BenchContext) -> list:
    events = synthetic_events(ctx.settings.seed, SIEM_EVENTS, NOW)
    for fmt in SIEM_FORMATS:
        config = with_memory_siem(bench_config(ctx), formats=(fmt,))
        transports: List[MemoryTransport] = []
        timing = ctx.runner.measure(partial(forward_all, events=events),
                                    setup=partial(siem_forwarder, config, transports))
        ctx.metric(f"outputs.siem.memory.{fmt}.events_per_second", "events/s", HIGHER_IS_BETTER,
                   timing.rates(len(events)), params={"events": len(events), "delivered": timing.results[0]},
                   description="normalize, queue, render and deliver to an in-memory transport")

    listener = LineCounter()
    try:
        timing = ctx.runner.measure(partial(forward_over_tcp, events=events),
                                    setup=partial(tcp_forwarder, ctx, listener), teardown=close_tcp)
    finally:
        listener.close()
    ctx.metric("outputs.siem.tcp_loopback.json.events_per_second", "events/s", HIGHER_IS_BETTER,
               timing.rates(len(events)), params={"events": len(events)},
               description="JSON lines over TCP to a listener on 127.0.0.1, until it has read them all")

    burst = synthetic_events(ctx.settings.seed + 1, OVERFLOW_BURST, NOW)
    config = with_memory_siem(bench_config(ctx))
    config.siem.queue_size = OVERFLOW_QUEUE
    timing = ctx.runner.measure(partial(overflow, events=burst), setup=partial(siem_forwarder, config, []))
    dropped = timing.results[0]
    expected = OVERFLOW_BURST - OVERFLOW_QUEUE
    ctx.metric("outputs.siem.overflow.us_per_event", "us/event", LOWER_IS_BETTER, timing.per_unit(len(burst)),
               params={"burst": len(burst), "queue_size": OVERFLOW_QUEUE, "dropped": dropped},
               description="forward() while the queue is full and the oldest record is dropped")
    ctx.check("outputs.siem.overflow", dropped == expected,
              f"a burst of {OVERFLOW_BURST:,} into a queue of {OVERFLOW_QUEUE:,} dropped {dropped:,} "
              f"(expected {expected:,}); memory stays at the queue size")
    return []


@dataclass
class Fanout:
    stream: Any
    subscribers: List[Any]


def fanout_settings() -> LiveStreamConfig:
    return LiveStreamConfig(enabled=True, batch_size=1000, max_events_per_second=1000, client_queue_size=10_000,
                            replay_on_connect=0, max_clients=50, max_clients_per_ip=50, max_clients_per_user=50)


def open_fanout(database: Any, clients: int) -> Fanout:
    from src.live_stream.hub import LiveStream

    stream = LiveStream(database, fanout_settings(), clock=lambda: NOW.timestamp(), threaded=False)
    subscribers = [stream.open()[0] for _ in range(clients)]
    # start from the beginning of the table: the stored events are the new ones
    stream.poller.cursor = 0
    for subscriber in subscribers:
        subscriber.cursor = 0
    return Fanout(stream, subscribers)


def deliver_once(fanout: Fanout) -> int:
    fanout.stream.poller.tick()
    return sum(1 for subscriber in fanout.subscribers for item in subscriber.take(0) if item.event_id is not None)


def close_fanout(fanout: Fanout) -> None:
    fanout.stream.shutdown(join_timeout=0)


@register("outputs", "stream", "live stream fan-out of one poll to 1, 10 and 50 clients")
def stream_fanout(ctx: BenchContext) -> list:
    database = fresh_database(str(ctx.scratch / "fanout.db"))
    try:
        populate(database, synthetic_events(ctx.settings.seed, FANOUT_EVENTS, NOW))
        for clients in FANOUT_CLIENTS:
            timing = ctx.runner.measure(deliver_once, setup=partial(open_fanout, database, clients),
                                        teardown=close_fanout)
            delivered = timing.results[0]
            ctx.metric(f"outputs.stream.fanout_{clients}.cpu_us_per_delivered", "us/event", LOWER_IS_BETTER,
                       timing.per_unit(max(delivered, 1), cpu=True),
                       params={"clients": clients, "events": FANOUT_EVENTS, "delivered": delivered},
                       description="one poll: read the batch, serialize each event once, queue it per client")
            ctx.check(f"outputs.stream.fanout_{clients}", delivered == clients * FANOUT_EVENTS,
                      f"{delivered:,} of {clients * FANOUT_EVENTS:,} events reached {clients} client(s)")
    finally:
        database.close()
    return []
