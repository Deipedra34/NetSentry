"""Listing, filtering and counting devices (src/assets/store.py)."""

from __future__ import annotations

from typing import Any, Iterator, List

import pytest

from src.assets import store
from src.assets.models import Address, Asset
from src.assets.store import AssetFilter
from src.database import Database
from tests.assets_helpers import ALICE, BOB, PHONE, ROUTER, START


@pytest.fixture
def database() -> Iterator[Database]:
    with Database(":memory:") as opened:
        with opened.transaction() as conn:
            for asset, ip in (
                (Asset("eth0", ROUTER, START, START + 1000, vendor="Example Inc", state="approved", is_gateway=True,
                       is_dns_server=True), "192.0.2.1"),
                (Asset("eth0", ALICE, START + 10, START + 500, vendor="100%_Real", hostname="laptop"), "192.0.2.10"),
                (Asset("eth0.20", BOB, START + 20, START + 900, state="ignored"), "2001:db8:1::b"),
                (Asset("eth01", PHONE, START + 30, START + 100, randomized=True), "192.0.2.12"),
            ):
                store.save_asset(conn, asset)
                assert asset.id is not None
                store.save_addresses(conn, asset.id, [Address(ip, "arp", START, asset.last_seen)])
            conn.execute("UPDATE assets SET label = 'Kitchen TV' WHERE mac = ?", (BOB,))
        yield opened


def find(database: Database, limit: Any = 50, offset: int = 0, sort: str = "last_seen", **filters: Any) -> List[str]:
    with database.transaction() as conn:
        found, _ = store.list_assets(conn, AssetFilter(**filters), START + 800, limit, offset, sort)
    return [asset.mac for asset in found]


@pytest.mark.parametrize("filters, macs", [
    ({}, [ROUTER, BOB, ALICE, PHONE]),
    ({"state": "unknown"}, [ALICE, PHONE]),
    ({"online": True}, [ROUTER, BOB]),
    ({"online": False}, [ALICE, PHONE]),
    ({"role": "gateway"}, [ROUTER]),
    ({"role": "dhcp_server"}, []),
    ({"vendor": "example"}, [ROUTER]),
    ({"vendor": "%"}, [ALICE]),
    ({"vendor": "0%_r"}, [ALICE]),
    ({"interface": "eth0"}, [ROUTER, BOB, ALICE]),
    ({"interface": "eth0.20"}, [BOB]),
    ({"search": "192.0.2.1"}, [ROUTER, ALICE, PHONE]),
    ({"search": "2001:db8"}, [BOB]),
    ({"search": "LAPTOP"}, [ALICE]),
    ({"search": "kitchen"}, [BOB]),
    ({"search": ALICE.upper().replace(":", "-")}, [ALICE]),
    ({"search": "' OR 1=1 --"}, []),
    ({"since": START + 500, "until": START + 900}, [BOB, ALICE]),
    ({"first_since": START + 10, "first_until": START + 20}, [BOB, ALICE]),
    ({"state": "approved", "search": "laptop"}, []),
])
def test_filters(database: Database, filters: Any, macs: List[str]) -> None:
    assert find(database, **filters) == macs


def test_sorting_and_pages(database: Database) -> None:
    assert find(database, sort="first_seen") == [PHONE, BOB, ALICE, ROUTER]
    assert find(database, sort="mac") == [ROUTER, ALICE, BOB, PHONE]
    assert find(database, sort="vendor") == [ALICE, ROUTER, BOB, PHONE]
    assert find(database, sort="label")[0] == BOB and find(database, sort="state")[:2] == [ALICE, PHONE]
    assert find(database, limit=2, offset=1) == [BOB, ALICE]
    assert len(find(database, limit=None)) == 4
    with database.transaction() as conn:
        page, total = store.list_assets(conn, AssetFilter(), START, limit=1)
    assert total == 4 and list(page[0].addresses) == ["192.0.2.1"]


def test_summary(database: Database) -> None:
    with database.transaction() as conn:
        assert store.summary(conn, START + 800) == {"total": 4, "online": 2, "unknown": 2}
        conn.execute("DELETE FROM assets")
        assert store.summary(conn, START) == {"total": 0, "online": 0, "unknown": 0}
