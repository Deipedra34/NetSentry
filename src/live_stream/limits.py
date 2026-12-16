"""Connection limits for the live stream: open streams in total, per
signed-in user and per client address, counted with one lock so every
check-and-increment is atomic. A granted slot is a Lease whose release()
is safe to call any number of times, from any of the ways a stream can
end."""

from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass
from typing import Dict, Optional, Union

LIMIT_TOTAL = "max_clients"
LIMIT_PER_USER = "max_clients_per_user"
LIMIT_PER_IP = "max_clients_per_ip"

# what a refused client is told to wait before trying again
DEFAULT_RETRY_AFTER_SECONDS = 30


@dataclass(frozen=True)
class Refusal:
    """Why a stream wasn't allowed: the limit's setting name, a message
    safe to show to the client, and the Retry-After value in seconds."""

    limit: str
    message: str
    retry_after: int


class Lease:
    """One open stream's slot. release() gives it back exactly once."""

    def __init__(self, limiter: ConnectionLimiter, user_key: Optional[str], client_ip: str) -> None:
        self._limiter = limiter
        self.user_key = user_key
        self.client_ip = client_ip
        self._lock = threading.Lock()
        self._released = False

    @property
    def released(self) -> bool:
        return self._released

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._limiter._release(self.user_key, self.client_ip)


class ConnectionLimiter:
    """Counts open streams and refuses new ones over max_total, over
    max_per_user for one user key (None -- no signed-in user, auth off --
    isn't limited per user) or over max_per_ip for one client address.
    The address is whatever the caller determined (request.remote_addr in
    the dashboard: proxy headers such as X-Forwarded-For are never read)."""

    def __init__(
        self,
        max_total: int,
        max_per_user: int,
        max_per_ip: int,
        retry_after_seconds: int = DEFAULT_RETRY_AFTER_SECONDS,
    ) -> None:
        self.max_total = max(1, int(max_total))
        self.max_per_user = max(1, int(max_per_user))
        self.max_per_ip = max(1, int(max_per_ip))
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        self._lock = threading.Lock()
        self._total = 0
        self._per_user: Counter = Counter()
        self._per_ip: Counter = Counter()

    @staticmethod
    def _ip_key(client_ip: Optional[str]) -> str:
        return client_ip or "unknown"

    def acquire(self, user_key: Optional[str], client_ip: Optional[str]) -> Union[Lease, Refusal]:
        """A Lease if there's room for one more stream, a Refusal if not."""
        ip = self._ip_key(client_ip)
        with self._lock:
            if self._total >= self.max_total:
                return self._refuse(LIMIT_TOTAL, "Too many live streams are open on this dashboard.")
            if user_key is not None and self._per_user[user_key] >= self.max_per_user:
                return self._refuse(
                    LIMIT_PER_USER, "Too many live streams are open for this account; close another tab first."
                )
            if self._per_ip[ip] >= self.max_per_ip:
                return self._refuse(LIMIT_PER_IP, "Too many live streams are open from this address.")
            self._total += 1
            if user_key is not None:
                self._per_user[user_key] += 1
            self._per_ip[ip] += 1
        return Lease(self, user_key, ip)

    def _refuse(self, limit: str, message: str) -> Refusal:
        return Refusal(limit, message, self.retry_after_seconds)

    def _release(self, user_key: Optional[str], client_ip: str) -> None:
        with self._lock:
            self._total = max(0, self._total - 1)
            if user_key is not None:
                self._per_user[user_key] -= 1
                if self._per_user[user_key] <= 0:
                    del self._per_user[user_key]
            self._per_ip[client_ip] -= 1
            if self._per_ip[client_ip] <= 0:
                del self._per_ip[client_ip]

    @property
    def total(self) -> int:
        with self._lock:
            return self._total

    def for_user(self, user_key: str) -> int:
        with self._lock:
            return self._per_user.get(user_key, 0)

    def for_ip(self, client_ip: Optional[str]) -> int:
        with self._lock:
            return self._per_ip.get(self._ip_key(client_ip), 0)

    def snapshot(self) -> Dict[str, int]:
        """Totals only -- no user names or addresses (for the status endpoint)."""
        with self._lock:
            return {"open": self._total, "users": len(self._per_user), "addresses": len(self._per_ip)}
