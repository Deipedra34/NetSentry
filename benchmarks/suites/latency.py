"""Latency from a packet to where an analyst sees its event.

For every packet that produces an event, the clock starts before
DetectionEngine.handle_packet() and stops when the event is visible:

- api: GET /api/events?limit=1 (the dashboard's list) returns it, through
  the Flask test client (no socket);
- stream: the live stream's shared poller reads it and an open client's
  queue holds it (LiveStream with threaded=False, ticked by hand).

Both are processing latency: the dashboard's refresh interval and the
stream's poll interval (live_stream.poll_interval_ms, 1,000 ms by default)
are waiting time added on top, at most one interval, and are not measured.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from typing import Any, Callable, Dict, List

from benchmarks.context import BenchContext
from benchmarks.registry import register
from benchmarks.results import LOWER_IS_BETTER
from benchmarks.suites.pipeline import Pipeline, build_pipeline, close_pipeline, pipeline_config
from src.config import LiveStreamConfig
from src.packet_info import PacketInfo


def stream_settings() -> LiveStreamConfig:
    # the highest per-client rate the config allows, so attack bursts are
    # delivered one by one instead of summarized
    return LiveStreamConfig(enabled=True, max_events_per_second=1000, replay_on_connect=0)


@dataclass
class Viewer:
    """A pipeline with a dashboard and one open stream client on its database."""

    pipeline: Pipeline
    client: Any
    stream: Any
    subscriber: Any
    sim_time: List[float]


def open_viewer(pipeline: Pipeline) -> Viewer:
    from src.live_stream.hub import LiveStream
    from src.web import create_app

    sim_time = [0.0]
    app = create_app(pipeline.database, disable_auth=True, live_stream_config=LiveStreamConfig(enabled=False))
    stream = LiveStream(pipeline.database, stream_settings(), clock=lambda: sim_time[0], threaded=False)
    subscriber, _ = stream.open()
    return Viewer(pipeline, app.test_client(), stream, subscriber, sim_time)


def close_viewer(viewer: Viewer) -> None:
    viewer.stream.shutdown(join_timeout=0)
    close_pipeline(viewer.pipeline)


def latest_api_id(client: Any) -> int:
    response = client.get("/api/events?limit=1")
    if response.status_code != 200:
        raise RuntimeError(f"/api/events returned {response.status_code}")
    rows = response.get_json()
    return int(rows[0]["id"]) if rows else 0


def latest_stream_id(viewer: Viewer) -> int:
    viewer.stream.poller.tick()
    ids = [item.event_id for item in viewer.subscriber.take(0) if item.event_id is not None]
    return max(ids, default=0)


def measure_latencies(viewer: Viewer, packets: List[PacketInfo], clock: Callable[[], int]) -> Dict[str, List[int]]:
    """Nanoseconds per event-producing packet, to the API and to the stream."""
    engine = viewer.pipeline.engine
    database = viewer.pipeline.database
    api: List[int] = []
    stream: List[int] = []
    for packet in packets:
        before = engine.event_count
        start = clock()
        engine.handle_packet(packet)
        if engine.event_count == before:
            continue
        stored = clock()
        # the read that checks the answers is left out of both paths
        newest = database.get_events(limit=1)[0].id or 0
        asked = clock()
        if latest_api_id(viewer.client) != newest:
            raise RuntimeError("the newest event is not in /api/events")
        seen_api = clock()
        viewer.sim_time[0] = packet.timestamp
        if latest_stream_id(viewer) != newest:
            raise RuntimeError("the newest event did not reach the live stream")
        seen_stream = clock()
        api.append(stored - start + seen_api - asked)
        stream.append(stored - start + seen_stream - seen_api)
    return {"api": api, "stream": stream}


@register("latency", "event", "packet to event: visible in /api/events and on the live stream")
def event_latency(ctx: BenchContext) -> list:
    profile = ctx.settings.profile
    packets = ctx.traffic(profile)
    config = pipeline_config(ctx)
    counter = iter(range(1_000_000))
    clock = ctx.runner.clock

    def setup() -> Viewer:
        return open_viewer(build_pipeline(config, ctx.scratch / f"latency-{next(counter)}.db"))

    timing = ctx.runner.measure(partial(measure_latencies, packets=packets, clock=clock),
                                setup=setup, teardown=close_viewer)
    for path, title in (("api", "/api/events"), ("stream", "the live stream")):
        samples = [ns / 1_000 for run in timing.results for ns in run[path]]
        if not samples:
            ctx.note(f"latency: {profile} produced no events; raise --event-share")
            return []
        ctx.metric(f"latency.{path}.{profile}.us", "us", LOWER_IS_BETTER, samples,
                   params={"events": len(samples), "packets": len(packets)},
                   description=f"packet into the engine until its event is visible in {title} "
                               "(one sample per event, all repetitions)")
    ctx.note("latency: processing time only; the dashboard refresh and the stream's poll interval "
             f"({LiveStreamConfig().poll_interval_ms} ms by default) add up to one interval of waiting")
    return []
