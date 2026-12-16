"""Login session checks for open live streams.

A stream can stay open far longer than a session may live, and it never
sends the cookie again, so the stream itself must notice when its session
ends: the absolute lifetime ran out, the idle timeout passed (heartbeats
and the stream don't count as activity; other dashboard requests from the
same session do, through SessionActivity), or the account was disabled or
deleted. Logout is pushed to the stream directly (LiveStream.end_session in
src/live_stream/hub.py).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Dict, Hashable, List, Optional

from src.database import Database

REASON_EXPIRED = "expired"
REASON_IDLE = "idle"
REASON_DISABLED = "disabled"
REASON_DELETED = "deleted"
REASON_LOGGED_OUT = "logged_out"


class SessionActivity:
    """The last request time of each login session that has a stream open.
    Request hooks call touch() for every non-passive request; only
    sessions with an open stream are kept, so memory is bounded by the
    number of streams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # session key -> [last activity, open streams]
        self._sessions: Dict[Hashable, List[float]] = {}

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)

    def open(self, key: Hashable, last_seen: float) -> None:
        """A stream of session key opened; last_seen is the session's last
        activity before it (from its cookie)."""
        with self._lock:
            entry = self._sessions.setdefault(key, [last_seen, 0.0])
            entry[0] = max(entry[0], last_seen)
            entry[1] += 1

    def close(self, key: Hashable) -> None:
        """One stream of session key ended; forgets the session after its last."""
        with self._lock:
            entry = self._sessions.get(key)
            if entry is None:
                return
            entry[1] -= 1
            if entry[1] <= 0:
                del self._sessions[key]

    def touch(self, key: Optional[Hashable], now: float) -> None:
        """Records activity for key, if it has a stream open."""
        if key is None:
            return
        with self._lock:
            entry = self._sessions.get(key)
            if entry is not None:
                entry[0] = max(entry[0], now)

    def last_seen(self, key: Hashable) -> Optional[float]:
        with self._lock:
            entry = self._sessions.get(key)
            return entry[0] if entry is not None else None


@dataclass
class SessionGuard:
    """One stream's login session, re-checked every recheck_seconds.
    check() returns the reason the stream must close, or None."""

    database: Database
    activity: SessionActivity
    key: Hashable
    user_id: int
    started: float
    lifetime_seconds: float
    idle_seconds: float
    recheck_seconds: float
    next_check: float = field(default=0.0)

    def due(self, now: float) -> bool:
        return now >= self.next_check

    def check(self, now: float) -> Optional[str]:
        self.next_check = now + self.recheck_seconds
        if now - self.started >= self.lifetime_seconds:
            return REASON_EXPIRED
        last_seen = self.activity.last_seen(self.key)
        if last_seen is None:
            last_seen = self.started
        if now - last_seen >= self.idle_seconds:
            return REASON_IDLE
        user = self.database.get_user(self.user_id)
        if user is None:
            return REASON_DELETED
        if user.disabled:
            return REASON_DISABLED
        return None
