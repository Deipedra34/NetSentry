"""Tests for /api/stream's connection limits and Origin check (src/web.py):
429 with Retry-After, counters always released, X-Forwarded-For ignored,
cross-origin requests refused."""

from __future__ import annotations

from pathlib import Path
from typing import Any, List

import pytest
from flask import Flask

from src.config import LiveStreamConfig
from src.database import Database
from src.live_stream.hub import LiveStream
from src.web import create_app
from tests.auth_helpers import FakeClock, add_user, login, make_app
from tests.live_stream_helpers import manual_stream, open_stream, read_text


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


def _app(db: Database, clock: FakeClock, **settings: Any) -> Flask:
    app = create_app(db, clock=clock, live_stream_config=LiveStreamConfig(**settings))
    manual_stream(app, clock)
    return app


def _hub(app: Flask) -> LiveStream:
    return app.config["NETSENTRY_LIVE_STREAM"]


def _from(ip: str) -> Any:
    return {"environ_base": {"REMOTE_ADDR": ip}}


def test_global_limit_is_429_with_retry_after(in_memory_db: Database, clock: FakeClock) -> None:
    app = _app(in_memory_db, clock, max_clients=2, max_clients_per_ip=10)
    client = app.test_client()
    open_responses = [open_stream(client, **_from(f"10.0.0.{i}"))[0] for i in (1, 2)]
    refused = client.get("/api/stream", **_from("10.0.0.3"))
    assert refused.status_code == 429
    assert refused.headers["Retry-After"] == "30"
    assert refused.get_json()["limit"] == "max_clients"
    for response in open_responses:
        response.close()
    assert _hub(app).limits.total == 0
    retry, _ = open_stream(client, **_from("10.0.0.3"))
    assert retry.status_code == 200
    retry.close()


def test_per_ip_limit(in_memory_db: Database, clock: FakeClock) -> None:
    app = _app(in_memory_db, clock, max_clients_per_ip=2)
    client = app.test_client()
    first = [open_stream(client, **_from("10.0.0.1"))[0] for _ in range(2)]
    refused = client.get("/api/stream", **_from("10.0.0.1"))
    assert refused.status_code == 429
    assert refused.get_json()["limit"] == "max_clients_per_ip"
    other, _ = open_stream(client, **_from("10.0.0.2"))
    assert other.status_code == 200
    for response in first + [other]:
        response.close()


def test_x_forwarded_for_is_ignored(in_memory_db: Database, clock: FakeClock) -> None:
    app = _app(in_memory_db, clock, max_clients_per_ip=1)
    client = app.test_client()
    first, _ = open_stream(client, headers={"X-Forwarded-For": "198.51.100.1"}, **_from("10.0.0.1"))
    # a different forwarded address doesn't make it a different client
    spoofed = client.get(
        "/api/stream", headers={"X-Forwarded-For": "198.51.100.2", "X-Real-IP": "198.51.100.3"}, **_from("10.0.0.1")
    )
    assert spoofed.status_code == 429
    hub = _hub(app)
    assert hub.limits.for_ip("10.0.0.1") == 1
    assert hub.limits.for_ip("198.51.100.1") == 0
    assert [s.client_ip for s in hub.registry.snapshot()] == ["10.0.0.1"]
    first.close()


def test_per_user_limit(in_memory_db: Database, tmp_path: Path, clock: FakeClock) -> None:
    add_user(in_memory_db, "alice", "admin")
    add_user(in_memory_db, "victor", "viewer")
    app = make_app(in_memory_db, tmp_path, clock=clock)
    hub = manual_stream(app, clock)
    hub.limits.max_per_user = 2
    alice = app.test_client()
    login(alice, "alice")
    alice_streams = [open_stream(alice)[0] for _ in range(2)]
    refused = alice.get("/api/stream")
    assert refused.status_code == 429
    assert refused.get_json()["limit"] == "max_clients_per_user"
    assert "Retry-After" in refused.headers
    victor = app.test_client()
    login(victor, "victor")
    victor_stream, _ = open_stream(victor)
    assert victor_stream.status_code == 200
    for response in alice_streams + [victor_stream]:
        response.close()
    assert hub.limits.snapshot() == {"open": 0, "users": 0, "addresses": 0}


def test_counters_are_released_on_disconnect(in_memory_db: Database, clock: FakeClock) -> None:
    app = _app(in_memory_db, clock)
    hub = _hub(app)
    response, chunks = open_stream(app.test_client())
    read_text(chunks, 2)
    assert hub.limits.total == 1 and len(hub.registry) == 1
    response.close()
    assert hub.limits.total == 0 and len(hub.registry) == 0
    assert not hub.poller.running


def test_counters_are_released_when_the_generator_never_ran(in_memory_db: Database, clock: FakeClock) -> None:
    app = _app(in_memory_db, clock)
    hub = _hub(app)
    response, _ = open_stream(app.test_client())
    assert hub.limits.total == 1
    response.close()
    assert hub.limits.total == 0 and len(hub.registry) == 0


def test_counters_are_released_on_an_exception_while_streaming(in_memory_db: Database, clock: FakeClock) -> None:
    app = _app(in_memory_db, clock)
    hub = _hub(app)

    def broken(condition: Any, timeout: float) -> None:
        raise ConnectionResetError("client vanished")

    hub.waiter = broken
    response, chunks = open_stream(app.test_client())
    read_text(chunks, 1)
    with pytest.raises(ConnectionResetError):
        next(chunks)
    response.close()
    assert hub.limits.total == 0 and len(hub.registry) == 0


def test_counters_are_released_when_opening_fails(
    in_memory_db: Database, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(in_memory_db, clock)
    app.config["PROPAGATE_EXCEPTIONS"] = True
    hub = _hub(app)

    def explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(hub, "open", explode)
    with pytest.raises(RuntimeError):
        app.test_client().get("/api/stream")
    assert hub.limits.total == 0


def test_shutdown_ends_open_streams_and_releases_counters(in_memory_db: Database, clock: FakeClock) -> None:
    app = _app(in_memory_db, clock)
    hub = _hub(app)
    responses: List[Any] = []
    for i in range(3):
        response, chunks = open_stream(app.test_client(), **_from(f"10.0.0.{i}"))
        read_text(chunks, 1)
        responses.append((response, chunks))
    hub.shutdown()
    for response, chunks in responses:
        with pytest.raises(StopIteration):
            next(chunks)
        response.close()
    assert hub.limits.total == 0 and len(hub.registry) == 0
    assert not hub.poller.running
    assert app.test_client().get("/api/stream").status_code == 503


# --- Origin ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "origin",
    ["https://evil.example", "http://localhost:5001", "null", "file://", "javascript:alert(1)", "http://"],
)
def test_cross_origin_requests_are_refused(in_memory_db: Database, clock: FakeClock, origin: str) -> None:
    app = _app(in_memory_db, clock)
    response = app.test_client().get("/api/stream", headers={"Origin": origin, "Host": "localhost:5000"})
    assert response.status_code == 403
    assert "Cross-origin" in response.get_json()["error"]
    assert _hub(app).limits.total == 0


@pytest.mark.parametrize("origin", ["http://localhost:5000", "https://LOCALHOST:5000"])
def test_same_origin_requests_are_allowed(in_memory_db: Database, clock: FakeClock, origin: str) -> None:
    app = _app(in_memory_db, clock)
    response, _ = open_stream(app.test_client(), headers={"Origin": origin, "Host": "localhost:5000"})
    assert response.status_code == 200
    response.close()


def test_no_origin_header_is_allowed(in_memory_db: Database, clock: FakeClock) -> None:
    response, _ = open_stream(_app(in_memory_db, clock).test_client())
    assert response.status_code == 200
    response.close()


def test_origin_check_applies_with_accounts_too(in_memory_db: Database, tmp_path: Path, clock: FakeClock) -> None:
    add_user(in_memory_db, "alice", "admin")
    app = make_app(in_memory_db, tmp_path, clock=clock)
    manual_stream(app, clock)
    client = app.test_client()
    login(client, "alice")
    response = client.get("/api/stream", headers={"Origin": "https://evil.example"})
    assert response.status_code == 403
