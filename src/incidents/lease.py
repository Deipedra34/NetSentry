"""The lease that keeps one correlator per database
(docs/incidents-design.md "One writer")."""

from __future__ import annotations

import os
import secrets
import socket
from datetime import datetime, timedelta

from src.database import Database

LEASE_NAME = "correlator"
LEASE_SECONDS = 120


class CorrelatorLease:
    """One holder's claim on the correlator lease row. All times come from
    the caller's clock."""

    def __init__(self, database: Database, seconds: int = LEASE_SECONDS) -> None:
        self.database = database
        self.duration = timedelta(seconds=seconds)
        # the random part tells apart two claims of one process (or of two
        # containers that both run as pid 1 under the same host name)
        self.holder = f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(4)}"

    def acquire(self, now: datetime) -> bool:
        """Takes the lease, or renews it if already held; False while
        another holder's lease hasn't expired."""
        with self.database.transaction() as conn:
            # one statement, so two processes can't both see it free
            cursor = conn.execute(
                "INSERT INTO incident_lease (name, holder, expires_at) VALUES (?, ?, ?) "
                "ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at "
                "WHERE incident_lease.holder = excluded.holder OR incident_lease.expires_at <= ?",
                (LEASE_NAME, self.holder, (now + self.duration).isoformat(), now.isoformat()),
            )
            return cursor.rowcount == 1

    def release(self) -> None:
        """Gives the lease up, if held."""
        with self.database.transaction() as conn:
            conn.execute("DELETE FROM incident_lease WHERE name = ? AND holder = ?", (LEASE_NAME, self.holder))
