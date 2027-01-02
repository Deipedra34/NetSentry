"""Reading and writing inventory rows (src/assets/store.py)."""

from __future__ import annotations

from typing import Iterator

import pytest

from src.assets import store
from src.assets.models import Asset
from src.database import Database

MAC = "00:11:22:33:44:55"


@pytest.fixture
def database() -> Iterator[Database]:
    with Database(":memory:") as opened:
        yield opened


def full_asset() -> Asset:
    return Asset(
        segment="eth0", mac=MAC, first_seen=1000.25, last_seen=2000.5, vendor="Example", state="approved",
        approved_by="learning", is_gateway=True, is_dns_server=True, os_hint="Linux", os_confidence="low",
        os_signature="64:mss", hostname="box", vendor_class="class", announced=True,
    )


def test_a_device_round_trips(database: Database) -> None:
    asset = full_asset()
    with database.transaction() as conn:
        store.save_asset(conn, asset)
        assert asset.id is not None
        assert store.load_assets(conn) == [asset]
        assert store.get_asset(conn, asset.id) == asset
        assert store.get_asset(conn, asset.id + 1) is None
    assert asset.roles == ["gateway", "dns_server"]


def test_an_update_leaves_what_people_changed_alone(database: Database) -> None:
    asset = full_asset()
    with database.transaction() as conn:
        store.save_asset(conn, asset)
        conn.execute("UPDATE assets SET state = 'ignored', approved_by = 'alice', label = 'TV', note = 'n'")
        asset.last_seen, asset.vendor = 3000.0, "Other"
        store.save_asset(conn, asset)
        saved = store.load_assets(conn)[0]
    assert (saved.state, saved.approved_by, saved.label, saved.note) == ("ignored", "alice", "TV", "n")
    assert (saved.last_seen, saved.vendor) == (3000.0, "Other")


def test_to_dict_uses_utc_times() -> None:
    data = full_asset().to_dict()
    assert data["first_seen"] == "1970-01-01T00:16:40.250000+00:00"
    assert data["roles"] == ["gateway", "dns_server"] and data["mac"] == MAC
