"""Writing the inventory to the database and reading it back."""

from __future__ import annotations

import sqlite3
from typing import Any, Iterator, List

import pytest

from src.assets import store
from src.assets.models import Asset
from src.database import Database
from tests.assets_helpers import ALICE, BOB, START, Lab, packet


@pytest.fixture
def database() -> Iterator[Database]:
    with Database(":memory:") as opened:
        yield opened


def saved(database: Database) -> List[Asset]:
    with database.transaction() as conn:
        return store.load_assets(conn)


def test_nothing_is_written_before_a_flush(database: Database) -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.0.2.10"), packet(BOB, "192.0.2.11"))
    assert saved(database) == []
    assert lab.inventory.flush(database) == 2
    assert saved(database) == [lab.asset(ALICE), lab.asset(BOB)]
    assert lab.inventory.flush(database) == 0


def test_a_flush_writes_only_what_changed_in_one_transaction(database: Database) -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.0.2.10"), packet(BOB, "192.0.2.11"))
    lab.inventory.flush(database)
    statements: List[str] = []
    database._conn.set_trace_callback(statements.append)
    lab.see(*(packet(BOB, "192.0.2.11", at=n) for n in range(1, 500)))
    assert statements == []
    assert lab.inventory.flush(database) == 1
    database._conn.set_trace_callback(None)
    assert len([s for s in statements if s.startswith("COMMIT")]) == 1 and len(statements) < 6
    assert saved(database) == [lab.asset(ALICE), lab.asset(BOB)]


def test_dropped_addresses_are_deleted(database: Database) -> None:
    lab = Lab(max_ips_per_asset=2)
    for n in range(1, 8):
        lab.see(packet(ALICE, f"192.0.2.{n}", at=n))
        if n in (2, 7):
            lab.inventory.flush(database)
    assert set(saved(database)[0].addresses) == {"192.0.2.6", "192.0.2.7"}


def test_a_failed_flush_is_repeated(database: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.0.2.10"), packet(BOB, "192.0.2.11"))

    def broken(*_args: Any) -> None:
        raise sqlite3.OperationalError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(store, "save_addresses", broken)
        with pytest.raises(sqlite3.OperationalError):
            lab.inventory.flush(database)
    assert saved(database) == []
    assert lab.inventory.flush(database) == 2
    assert saved(database) == [lab.asset(ALICE), lab.asset(BOB)]


def test_a_restart_continues_with_the_stored_devices(database: Database) -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.0.2.10"), packet(ALICE, "192.0.2.12"), packet(BOB, interface="eth1"))
    lab.inventory.flush(database)
    again = Lab(oui={"001122": "Example Inc"}, known=saved(database), max_ips_per_asset=2)
    assert again.inventory.device_count == 2
    again.see(packet(ALICE, "192.0.2.13", at=100), packet(BOB, "192.0.2.13", at=101))
    again.inventory.flush(database)
    alice, bob_elsewhere, bob = saved(database)
    assert (alice.mac, alice.vendor) == (ALICE, "Example Inc") and len(alice.addresses) == 2
    assert alice.addresses["192.0.2.13"].conflict and bob.addresses["192.0.2.13"].conflict
    assert alice.first_seen == lab.asset(ALICE).first_seen and alice.last_seen > alice.first_seen
    assert bob_elsewhere.segment == "eth1" and again.inventory.device_count == 3


def test_silent_devices_become_stale_until_they_come_back(database: Database) -> None:
    lab = Lab()
    lab.see(packet(ALICE), packet(BOB, at=500))
    lab.inventory.flush(database)
    with database.transaction() as conn:
        assert store.mark_stale(conn, START + 100) == 1
        assert store.mark_stale(conn, START + 100) == 0
    assert [(asset.mac, asset.stale) for asset in saved(database)] == [(ALICE, True), (BOB, False)]
    for again in (lab, Lab(known=saved(database))):
        again.see(packet(ALICE, at=1000))
        again.inventory.flush(database)
        assert not any(asset.stale for asset in saved(database))
