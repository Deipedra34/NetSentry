"""The inventory's own lease (src/incidents/lease.py)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from src.database import Database
from src.incidents.lease import CorrelatorLease

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)


def test_the_two_leases_do_not_get_in_each_others_way() -> None:
    with Database(":memory:") as database:
        correlator = CorrelatorLease(database)
        first, second = (CorrelatorLease(database, name="assets", table="asset_lease") for _ in range(2))
        assert correlator.acquire(NOW) and first.acquire(NOW) and not second.acquire(NOW)
        correlator.release()
        assert not second.acquire(NOW)
        first.release()
        assert second.acquire(NOW)
        assert first.acquire(NOW + timedelta(seconds=121))  # expired
