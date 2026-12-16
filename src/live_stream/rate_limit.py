"""Burst protection for one live stream client: at most max_per_second
events are sent individually per one-second window; the rest are counted
by type and sent as one summary ("+N more") when the window ends. The
database still has every event -- this only decides what one browser is
sent one by one.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

WINDOW_SECONDS = 1.0
REASON_RATE_LIMIT = "rate_limit"
REASON_BACKLOG = "backlog"


@dataclass
class Summary:
    """Events counted instead of sent: how many, per type, the highest id
    among them (the summary frame's SSE id, so a reconnect doesn't replay
    them) and why (REASON_RATE_LIMIT or REASON_BACKLOG)."""

    suppressed: int
    by_type: Dict[str, int]
    last_id: Optional[int]
    reason: str


@dataclass
class _Window:
    start: float
    sent: int = 0
    counts: Counter = field(default_factory=Counter)
    last_id: Optional[int] = None
    backlog: bool = False

    @property
    def suppressed(self) -> int:
        return sum(self.counts.values())

    def summary(self) -> Optional[Summary]:
        if not self.suppressed:
            return None
        reason = REASON_BACKLOG if self.backlog else REASON_RATE_LIMIT
        return Summary(self.suppressed, dict(self.counts), self.last_id, reason)


class BurstLimiter:
    """The per-client delivery budget. Not thread-safe on its own: the
    poller calls it with the fan-out lock held. Times are the caller's
    clock (seconds), so tests need no real waiting.

    Ordering guarantee: a window's summary is handed out before anything of
    the next window, and every id it covers is higher than the ids sent in
    its own window (once the budget is spent, everything later in that
    window is counted), so frame ids never go backwards.
    """

    def __init__(self, max_per_second: int) -> None:
        self.max_per_second = max(1, int(max_per_second))
        self._window: Optional[_Window] = None

    def _roll(self, now: float) -> Tuple[_Window, Optional[Summary]]:
        """The window now falls in, starting a new one if the current one
        is over (or the clock went backwards), and the finished window's
        summary, if any."""
        window = self._window
        if window is not None and 0 <= now - window.start < WINDOW_SECONDS:
            return window, None
        self._window = _Window(start=now)
        return self._window, window.summary() if window is not None else None

    def admit(self, event_type: str, event_id: Optional[int], now: float) -> Tuple[Optional[Summary], bool]:
        """(summary to send first, or None; whether to send this event).
        An event over the budget is counted for the window's summary."""
        window, finished = self._roll(now)
        if window.sent < self.max_per_second and not window.counts:
            window.sent += 1
            return finished, True
        window.counts[event_type] += 1
        window.last_id = event_id if event_id is not None else window.last_id
        return finished, False

    def suppress(self, by_type: Dict[str, int], last_id: int, now: float) -> Optional[Summary]:
        """Counts events that were never read one by one (the poller's
        backlog after a flood) into the current window. Returns a finished
        window's summary to send first, if the window rolled over."""
        window, finished = self._roll(now)
        for event_type, count in by_type.items():
            if count > 0:
                window.counts[event_type] += count
        window.last_id = last_id
        window.backlog = True
        return finished

    def flush(self, now: float) -> Optional[Summary]:
        """The current window's summary once the window is over (called on
        every poller tick), None while it's still running or nothing was
        suppressed."""
        window = self._window
        if window is None or 0 <= now - window.start < WINDOW_SECONDS:
            return None
        self._window = None
        return window.summary()
