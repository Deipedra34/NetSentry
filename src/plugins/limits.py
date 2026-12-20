"""Engine-side limits on plugin events: a per-plugin rate limit and a
cooldown per plugin, event type and source. Plugins can't set or skip
either; both use the host's monotonic clock."""

from __future__ import annotations

from typing import Dict, Tuple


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


class CooldownTable:
    """One event per key within `seconds`; keys are (plugin, event type,
    source key). Bounded like the built-in detectors' state: at most
    max_keys keys, the least recently seen dropped first. seconds 0 turns
    the cooldown off."""

    MAX_KEYS = 10_000

    def __init__(self, seconds: float, max_keys: int = MAX_KEYS) -> None:
        self.seconds = seconds
        self.max_keys = max_keys
        self._last: Dict[Tuple[str, str, str], float] = {}

    def __len__(self) -> int:
        return len(self._last)

    def allow(self, key: Tuple[str, str, str], now: float) -> bool:
        """True if key is not on cooldown (and starts it)."""
        if self.seconds <= 0:
            return True
        last = self._last.pop(key, None)
        if last is not None and now - last < self.seconds:
            self._last[key] = last  # still cooling down; now most recently seen
            return False
        if len(self._last) >= self.max_keys:
            del self._last[next(iter(self._last))]
        self._last[key] = now
        return True
