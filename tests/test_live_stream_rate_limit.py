"""Tests for the live stream's per-client burst limiter
(src/live_stream/rate_limit.py). Times are plain numbers: no sleeping."""

from __future__ import annotations

from typing import List, Optional, Tuple

from src.live_stream.rate_limit import (
    REASON_BACKLOG,
    REASON_RATE_LIMIT,
    BurstLimiter,
    Summary,
)


def _feed(
    limiter: BurstLimiter, events: List[Tuple[str, int]], now: float
) -> Tuple[List[int], List[Summary]]:
    """Offers events at time now; (ids sent, summaries handed out)."""
    sent: List[int] = []
    summaries: List[Summary] = []
    for event_type, event_id in events:
        summary, admitted = limiter.admit(event_type, event_id, now)
        if summary is not None:
            summaries.append(summary)
        if admitted:
            sent.append(event_id)
    return sent, summaries


def test_events_within_the_budget_all_go_out() -> None:
    limiter = BurstLimiter(max_per_second=5)
    sent, summaries = _feed(limiter, [("PORT_SCAN", i) for i in range(1, 6)], now=100.0)
    assert sent == [1, 2, 3, 4, 5]
    assert summaries == []
    assert limiter.flush(101.5) is None


def test_a_burst_is_coalesced_into_one_summary_with_correct_counts() -> None:
    limiter = BurstLimiter(max_per_second=20)
    events = [("PORT_SCAN", i) for i in range(1, 621)] + [("SYN_FLOOD", i) for i in range(621, 861)]
    sent, summaries = _feed(limiter, events, now=50.0)
    assert sent == list(range(1, 21))
    assert summaries == []
    # still inside the window: nothing to flush yet
    assert limiter.flush(50.9) is None
    summary = limiter.flush(51.0)
    assert summary == Summary(840, {"PORT_SCAN": 600, "SYN_FLOOD": 240}, 860, REASON_RATE_LIMIT)
    assert summary.suppressed == sum(summary.by_type.values())
    # handed out once only
    assert limiter.flush(51.0) is None


def test_the_summary_comes_before_the_next_windows_events() -> None:
    limiter = BurstLimiter(max_per_second=2)
    _feed(limiter, [("PORT_SCAN", 1), ("PORT_SCAN", 2), ("PORT_SCAN", 3), ("ARP_SPOOF", 4)], now=10.0)
    summary, admitted = limiter.admit("PORT_SCAN", 5, now=11.2)
    assert summary == Summary(2, {"PORT_SCAN": 1, "ARP_SPOOF": 1}, 4, REASON_RATE_LIMIT)
    assert admitted
    # summary ids never go backwards: 4 was sent before 5
    assert summary.last_id is not None and summary.last_id < 5


def test_once_the_budget_is_spent_the_rest_of_the_window_is_counted() -> None:
    limiter = BurstLimiter(max_per_second=1)
    sent, _ = _feed(limiter, [("PORT_SCAN", 1), ("PORT_SCAN", 2)], now=0.0)
    assert sent == [1]
    # later in the same window, still counted even though time passed
    summary, admitted = limiter.admit("PORT_SCAN", 3, now=0.99)
    assert summary is None and not admitted
    final = limiter.flush(1.0)
    assert final is not None and final.suppressed == 2 and final.last_id == 3


def test_each_window_gets_a_fresh_budget() -> None:
    limiter = BurstLimiter(max_per_second=3)
    total_sent: List[int] = []
    summaries: List[Optional[Summary]] = []
    next_id = 1
    for second in range(5):
        batch = [("SYN_FLOOD", next_id + i) for i in range(10)]
        next_id += 10
        sent, rolled = _feed(limiter, batch, now=float(second))
        total_sent += sent
        summaries += rolled
    summaries.append(limiter.flush(5.0))
    assert len(total_sent) == 15
    assert [s.suppressed for s in summaries if s] == [7, 7, 7, 7, 7]
    assert len(total_sent) + sum(s.suppressed for s in summaries if s) == 50


def test_backlog_counts_join_the_current_window() -> None:
    limiter = BurstLimiter(max_per_second=20)
    _feed(limiter, [("PORT_SCAN", i) for i in range(1, 6)], now=0.0)
    assert limiter.suppress({"PORT_SCAN": 900, "SYN_FLOOD": 100, "ARP_SPOOF": 0}, 1005, now=0.1) is None
    summary = limiter.flush(1.5)
    assert summary == Summary(1000, {"PORT_SCAN": 900, "SYN_FLOOD": 100}, 1005, REASON_BACKLOG)


def test_backlog_after_a_finished_window_returns_that_windows_summary() -> None:
    limiter = BurstLimiter(max_per_second=1)
    _feed(limiter, [("PORT_SCAN", 1), ("PORT_SCAN", 2)], now=0.0)
    finished = limiter.suppress({"SYN_FLOOD": 50}, 60, now=2.0)
    assert finished == Summary(1, {"PORT_SCAN": 1}, 2, REASON_RATE_LIMIT)
    later = limiter.flush(3.0)
    assert later == Summary(50, {"SYN_FLOOD": 50}, 60, REASON_BACKLOG)


def test_a_clock_that_jumps_backwards_starts_a_new_window() -> None:
    limiter = BurstLimiter(max_per_second=1)
    _feed(limiter, [("PORT_SCAN", 1), ("PORT_SCAN", 2)], now=100.0)
    summary, admitted = limiter.admit("PORT_SCAN", 3, now=50.0)
    assert summary is not None and summary.suppressed == 1
    assert admitted


def test_budget_is_at_least_one() -> None:
    assert BurstLimiter(0).max_per_second == 1
    assert BurstLimiter(-4).max_per_second == 1


def test_flush_before_anything_was_offered() -> None:
    assert BurstLimiter(5).flush(0.0) is None
