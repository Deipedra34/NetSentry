"""Tests for the live stream connection limits (src/live_stream/limits.py)."""

from __future__ import annotations

import threading
from typing import List, Union

from src.live_stream.limits import (
    LIMIT_PER_IP,
    LIMIT_PER_USER,
    LIMIT_TOTAL,
    ConnectionLimiter,
    Lease,
    Refusal,
)


def _lease(result: Union[Lease, Refusal]) -> Lease:
    assert isinstance(result, Lease), result
    return result


def test_global_limit() -> None:
    limiter = ConnectionLimiter(max_total=2, max_per_user=10, max_per_ip=10)
    _lease(limiter.acquire("1", "10.0.0.1"))
    _lease(limiter.acquire("2", "10.0.0.2"))
    refused = limiter.acquire("3", "10.0.0.3")
    assert isinstance(refused, Refusal)
    assert refused.limit == LIMIT_TOTAL
    assert refused.retry_after == 30


def test_per_user_limit() -> None:
    limiter = ConnectionLimiter(max_total=10, max_per_user=2, max_per_ip=10)
    _lease(limiter.acquire("alice", "10.0.0.1"))
    _lease(limiter.acquire("alice", "10.0.0.2"))
    refused = limiter.acquire("alice", "10.0.0.3")
    assert isinstance(refused, Refusal) and refused.limit == LIMIT_PER_USER
    # another user is unaffected
    _lease(limiter.acquire("bob", "10.0.0.3"))


def test_per_ip_limit() -> None:
    limiter = ConnectionLimiter(max_total=10, max_per_user=10, max_per_ip=2)
    _lease(limiter.acquire("alice", "10.0.0.1"))
    _lease(limiter.acquire("bob", "10.0.0.1"))
    refused = limiter.acquire("carol", "10.0.0.1")
    assert isinstance(refused, Refusal) and refused.limit == LIMIT_PER_IP
    _lease(limiter.acquire("carol", "10.0.0.2"))


def test_no_user_key_skips_the_per_user_limit_only() -> None:
    limiter = ConnectionLimiter(max_total=10, max_per_user=1, max_per_ip=3)
    for _ in range(3):
        _lease(limiter.acquire(None, "127.0.0.1"))
    refused = limiter.acquire(None, "127.0.0.1")
    assert isinstance(refused, Refusal) and refused.limit == LIMIT_PER_IP


def test_release_frees_every_counter_exactly_once() -> None:
    limiter = ConnectionLimiter(max_total=1, max_per_user=1, max_per_ip=1)
    lease = _lease(limiter.acquire("alice", "10.0.0.1"))
    assert limiter.total == 1 and limiter.for_user("alice") == 1 and limiter.for_ip("10.0.0.1") == 1
    lease.release()
    lease.release()
    assert lease.released
    assert limiter.total == 0 and limiter.for_user("alice") == 0 and limiter.for_ip("10.0.0.1") == 0
    # a double release never makes room for an extra stream
    _lease(limiter.acquire("alice", "10.0.0.1"))
    assert isinstance(limiter.acquire("bob", "10.0.0.2"), Refusal)


def test_a_missing_address_is_counted_as_unknown() -> None:
    limiter = ConnectionLimiter(max_total=5, max_per_user=5, max_per_ip=1)
    _lease(limiter.acquire(None, None))
    assert limiter.for_ip(None) == 1
    assert isinstance(limiter.acquire(None, ""), Refusal)


def test_snapshot_has_counts_but_no_names_or_addresses() -> None:
    limiter = ConnectionLimiter(max_total=5, max_per_user=5, max_per_ip=5)
    limiter.acquire("alice", "10.0.0.1")
    limiter.acquire("bob", "10.0.0.1")
    snapshot = limiter.snapshot()
    assert snapshot == {"open": 2, "users": 2, "addresses": 1}
    assert "alice" not in repr(snapshot) and "10.0.0.1" not in repr(snapshot)


def test_minimum_limits_are_one() -> None:
    limiter = ConnectionLimiter(max_total=0, max_per_user=-1, max_per_ip=0, retry_after_seconds=0)
    assert (limiter.max_total, limiter.max_per_user, limiter.max_per_ip) == (1, 1, 1)
    assert limiter.retry_after_seconds == 1


def test_counters_are_thread_safe() -> None:
    limiter = ConnectionLimiter(max_total=50, max_per_user=1000, max_per_ip=1000)
    granted: List[Lease] = []
    lock = threading.Lock()

    def grab() -> None:
        for _ in range(20):
            result = limiter.acquire("alice", "10.0.0.1")
            if isinstance(result, Lease):
                with lock:
                    granted.append(result)

    threads = [threading.Thread(target=grab) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(granted) == 50
    assert limiter.total == 50
    releasers = [threading.Thread(target=lease.release) for lease in granted + granted]
    for thread in releasers:
        thread.start()
    for thread in releasers:
        thread.join()
    assert limiter.total == 0
    assert limiter.snapshot() == {"open": 0, "users": 0, "addresses": 0}
