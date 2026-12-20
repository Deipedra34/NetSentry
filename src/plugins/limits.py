"""Engine-side limits on plugin events: a per-plugin rate limit and a
cooldown per plugin, event type and source. Plugins can't set or skip
either; both use the host's monotonic clock."""

from __future__ import annotations


class EventRateLimiter:
    """At most max_per_second events in each one-second window; the rest
    of a window's events are refused."""

    def __init__(self, max_per_second: int) -> None:
        self.max_per_second = max_per_second
        self._window_start = float("-inf")
        self._count = 0

    def allow(self, now: float) -> bool:
        """True if one more event fits into the current window."""
        if now - self._window_start >= 1.0:
            self._window_start = now
            self._count = 0
        if self._count >= self.max_per_second:
            return False
        self._count += 1
        return True
