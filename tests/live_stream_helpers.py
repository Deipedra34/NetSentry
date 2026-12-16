"""Helpers for the /api/stream tests: a dashboard app whose live stream
runs on a fake clock without its poller thread, and readers for a
streaming test response. Nothing sleeps: waiting just moves the clock."""

from __future__ import annotations

import threading
from typing import Any, Iterator, List, Tuple

from flask import Flask
from flask.testing import FlaskClient

from src.live_stream.hub import LiveStream
from tests.auth_helpers import FakeClock
from tests.sse_helpers import SseEvent, parse_sse


def manual_stream(app: Flask, clock: FakeClock) -> LiveStream:
    """The app's LiveStream, switched to manual ticks and a fake wait."""
    hub: LiveStream = app.config["NETSENTRY_LIVE_STREAM"]
    hub.poller.threaded = False

    def wait(condition: threading.Condition, timeout: float) -> None:
        clock.advance(timeout)

    hub.waiter = wait
    return hub


def open_stream(client: FlaskClient, path: str = "/api/stream", **kwargs: Any) -> Tuple[Any, Iterator[bytes]]:
    """GETs the stream without buffering: (response, its chunk iterator)."""
    response = client.get(path, buffered=False, **kwargs)
    return response, iter(response.response)


def read_text(chunks: Iterator[bytes], count: int) -> str:
    return "".join(next(chunks).decode("utf-8") for _ in range(count))


def read_events(chunks: Iterator[bytes], count: int) -> List[SseEvent]:
    return parse_sse(read_text(chunks, count)).events


def read_until_end(chunks: Iterator[bytes], limit: int = 100) -> str:
    """Everything up to the end of the stream (at most limit chunks)."""
    parts: List[str] = []
    for _ in range(limit):
        try:
            parts.append(next(chunks).decode("utf-8"))
        except StopIteration:
            return "".join(parts)
    raise AssertionError(f"the stream didn't end within {limit} chunks")
