"""Per-plugin runtime statistics, time budget and circuit breaker.

The host records every call into a plugin here (how long it took, whether
it raised) and every event it emitted or dropped. The numbers feed
/api/plugins, the dashboard panel and --list-plugins.
"""

from __future__ import annotations

from typing import Any, Dict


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
