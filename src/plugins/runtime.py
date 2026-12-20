"""Per-plugin runtime statistics, time budget and circuit breaker.

The host records every call into a plugin here (how long it took, whether
it raised) and every event it emitted or dropped. The numbers feed
/api/plugins, the dashboard panel and --list-plugins.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Deque, Dict, Optional


class PluginStats:
    """Counters for one plugin. Times are in seconds as measured with
    time.perf_counter; avg_ms is the average over every process_packet
    call so far."""

    def __init__(self) -> None:
        self.calls = 0
        self.total_seconds = 0.0
        self.errors = 0
        self.events_emitted = 0
        self.events_dropped = 0
        self.events_suppressed = 0

    @property
    def avg_ms(self) -> float:
        """Average milliseconds per process_packet call (0 before any)."""
        return self.total_seconds * 1000.0 / self.calls if self.calls else 0.0

    def record_call(self, seconds: float) -> None:
        """One process_packet call took this long."""
        self.calls += 1
        self.total_seconds += seconds

    def snapshot(self) -> Dict[str, Any]:
        """The counters as plain data."""
        return {
            "calls": self.calls,
            "errors": self.errors,
            "events_emitted": self.events_emitted,
            "events_dropped": self.events_dropped,
            "events_suppressed": self.events_suppressed,
            "avg_ms_per_packet": round(self.avg_ms, 4),
        }


# the time budget is judged over windows of at least this many calls, so a
# few slow calls (a cold cache, a big packet) never disable a plugin
BUDGET_WINDOW_CALLS = 1000


class TimeBudget:
    """Disables a plugin that is too slow on average. Calls are summed in
    windows of BUDGET_WINDOW_CALLS; when a window's average exceeds
    max_avg_ms the budget is exceeded for good (the plugin is disabled for
    the run). It catches slowness only: a call that never returns can't be
    interrupted in Python and stalls packet processing."""

    def __init__(self, max_avg_ms: float, window_calls: int = BUDGET_WINDOW_CALLS) -> None:
        self.max_avg_ms = max_avg_ms
        self.window_calls = window_calls
        self._calls = 0
        self._seconds = 0.0

    def record(self, seconds: float) -> Optional[str]:
        """Adds one call; returns the reason the plugin must be disabled
        when this call completes a window that is over budget, else None."""
        self._calls += 1
        self._seconds += seconds
        if self._calls < self.window_calls:
            return None
        average = self._seconds * 1000.0 / self._calls
        calls = self._calls
        self._calls, self._seconds = 0, 0.0
        if average > self.max_avg_ms:
            return (
                f"too slow: {average:.3f} ms per packet on average over {calls} calls "
                f"(max_avg_ms_per_packet is {self.max_avg_ms:g})"
            )
        return None


class CircuitBreaker:
    """Disables a plugin that keeps failing: more than max_errors
    exceptions (or invalid events) within window_seconds trips it, for the
    rest of the run. Times come from a monotonic clock. Memory is bounded:
    only the latest max_errors + 1 error times are kept."""

    def __init__(self, max_errors: int, window_seconds: float) -> None:
        self.max_errors = max_errors
        self.window_seconds = window_seconds
        self._times: Deque[float] = deque(maxlen=max_errors + 1)

    def record(self, now: float) -> Optional[str]:
        """Adds one error at time now; returns the reason the plugin must be
        disabled if this error trips the breaker, else None."""
        self._times.append(now)
        while self._times and now - self._times[0] > self.window_seconds:
            self._times.popleft()
        if len(self._times) > self.max_errors:
            return (
                f"circuit breaker: more than {self.max_errors} errors within "
                f"{self.window_seconds:g} seconds"
            )
        return None
