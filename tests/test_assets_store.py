"""Reading and writing inventory rows (src/assets/store.py)."""

from __future__ import annotations

from typing import Iterator

import pytest

from src.assets import store
from src.assets.models import Address, Asset, Service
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


@pytest.mark.parametrize("others", [0, 600])  # few devices, and more than one query can name
def test_addresses_are_written_updated_and_removed(database: Database, others: int) -> None:
    asset = full_asset()
    first = Address("192.0.2.5", "traffic", 1000.0, 1000.0)
    second = Address("2001:db8::5", "ndp", 1000.0, 1500.0, conflict=True)
    asset.addresses = {first.ip: first, second.ip: second}
    with database.transaction() as conn:
        store.save_asset(conn, asset)
        assert asset.id is not None
        for number in range(others):
            store.save_asset(conn, Asset("eth1", f"{number}", 1.0, 1.0))
        store.save_addresses(conn, asset.id, asset.addresses.values())
        assert store.load_assets(conn)[0] == asset
        first.source, first.last_seen = "arp", 1800.0
        del asset.addresses[second.ip]
        store.save_addresses(conn, asset.id, [first], [second.ip])
        assert store.load_assets(conn)[0] == asset
    assert [address.ip for address in asset.recent_addresses()] == [first.ip]


def test_recent_addresses_come_first() -> None:
    asset = full_asset()
    asset.addresses = {ip: Address(ip, "arp", 1.0, seen) for ip, seen in (("a", 1.0), ("b", 3.0), ("c", 2.0))}
    assert [address.ip for address in asset.recent_addresses()] == ["b", "c", "a"]


def test_services_are_written_and_updated(database: Database) -> None:
    asset = full_asset()
    service = Service("tcp", 443, 1000.0, 1000.0, 1)
    asset.services = {("tcp", 443): service, ("tcp", 22): Service("tcp", 22, 1100.0, 1100.0, 4)}
    with database.transaction() as conn:
        store.save_asset(conn, asset)
        assert asset.id is not None
        store.save_services(conn, asset.id, asset.services.values())
        service.count, service.last_seen = 9, 1900.0
        store.save_services(conn, asset.id, [service])
        assert store.load_assets(conn) == [asset]
    assert service.to_dict()["count"] == 9 and service.to_dict()["port"] == 443


def test_the_start_of_a_segment_is_kept(database: Database) -> None:
    with database.transaction() as conn:
        assert store.start_segment(conn, "eth0", 1000.5) == 1000.5
        assert store.start_segment(conn, "eth0", 9000.0) == 1000.5
        assert store.start_segment(conn, "eth1", 9000.0) == 9000.0
