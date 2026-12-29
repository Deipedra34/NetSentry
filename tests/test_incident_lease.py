"""One correlator per database (src/incidents/lease.py)."""

from __future__ import annotations

from pathlib import Path

from src.database import Database
from src.incidents.lease import LEASE_SECONDS, CorrelatorLease
from tests.incident_helpers import at


def test_only_one_holder_at_a_time(tmp_path: Path) -> None:
    # two connections, like two processes on one database file
    first = CorrelatorLease(Database(tmp_path / "n.db"))
    second = CorrelatorLease(Database(tmp_path / "n.db"))
    assert first.holder != second.holder
    assert first.acquire(at(0)) is True
    assert second.acquire(at(1)) is False
    assert first.acquire(at(100)) is True  # renewed
    assert second.acquire(at(LEASE_SECONDS + 50)) is False


def test_an_expired_lease_is_taken_over() -> None:
    database = Database(":memory:")
    first, second = CorrelatorLease(database), CorrelatorLease(database)
    assert first.acquire(at(0))
    assert second.acquire(at(LEASE_SECONDS)) is True
    # the first holder finds out when it tries to renew
    assert first.acquire(at(LEASE_SECONDS + 1)) is False


def test_release_frees_only_the_own_lease() -> None:
    database = Database(":memory:")
    first, second = CorrelatorLease(database), CorrelatorLease(database)
    assert first.acquire(at(0))
    second.release()
    assert second.acquire(at(1)) is False
    first.release()
    assert second.acquire(at(1)) is True
