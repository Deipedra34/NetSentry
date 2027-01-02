"""Inventory rows in the database (the asset tables of src/database.py).
The functions take a connection, so that a flush is one transaction."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.assets.models import Address, Asset, Service, epoch, iso

# what the inventory observes; the writer touches nothing else of a row
# that exists, so it can't undo what a person just changed
_OBSERVED = (
    "randomized", "vendor", "first_seen", "last_seen", "is_gateway", "is_dhcp_server", "is_dns_server",
    "os_hint", "os_confidence", "os_signature", "hostname", "vendor_class", "stale", "announced",
)
# set when the row is created, then owned by people
_INITIAL = ("segment", "mac", "state", "approved_by")


def _observed(asset: Asset) -> Tuple[Any, ...]:
    return (
        asset.randomized, asset.vendor, iso(asset.first_seen), iso(asset.last_seen), asset.is_gateway,
        asset.is_dhcp_server, asset.is_dns_server, asset.os_hint, asset.os_confidence, asset.os_signature,
        asset.hostname, asset.vendor_class, asset.stale, asset.announced,
    )


def asset_from_row(row: sqlite3.Row) -> Asset:
    return Asset(
        segment=row["segment"], mac=row["mac"], first_seen=epoch(row["first_seen"]),
        last_seen=epoch(row["last_seen"]), randomized=bool(row["randomized"]), vendor=row["vendor"],
        state=row["state"], approved_by=row["approved_by"], label=row["label"], note=row["note"],
        is_gateway=bool(row["is_gateway"]), is_dhcp_server=bool(row["is_dhcp_server"]),
        is_dns_server=bool(row["is_dns_server"]), os_hint=row["os_hint"], os_confidence=row["os_confidence"],
        os_signature=row["os_signature"], hostname=row["hostname"], vendor_class=row["vendor_class"],
        stale=bool(row["stale"]), announced=bool(row["announced"]), id=row["id"],
    )


def save_asset(conn: sqlite3.Connection, asset: Asset) -> None:
    """Writes a new device and sets its id, or updates what was observed
    about one that has a row."""
    if asset.id is not None:
        assignments = ", ".join(f"{column} = ?" for column in _OBSERVED)
        conn.execute(f"UPDATE assets SET {assignments} WHERE id = ?", (*_observed(asset), asset.id))
        return
    columns = _INITIAL + _OBSERVED
    cursor = conn.execute(
        f"INSERT INTO assets ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
        (asset.segment, asset.mac, asset.state, asset.approved_by, *_observed(asset)),
    )
    asset.id = cursor.lastrowid


def get_asset(conn: sqlite3.Connection, asset_id: int) -> Optional[Asset]:
    row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
    return asset_from_row(row) if row else None


def save_addresses(
    conn: sqlite3.Connection, asset_id: int, addresses: Iterable[Address], removed: Iterable[str] = ()
) -> None:
    """Writes the given addresses of a device and deletes the removed ones."""
    conn.executemany(
        "DELETE FROM asset_addresses WHERE asset_id = ? AND ip = ?", [(asset_id, ip) for ip in removed]
    )
    conn.executemany(
        "INSERT INTO asset_addresses (asset_id, ip, source, first_seen, last_seen, conflict) VALUES (?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (asset_id, ip) DO UPDATE SET source = excluded.source, last_seen = excluded.last_seen, "
        "conflict = excluded.conflict",
        [(asset_id, a.ip, a.source, iso(a.first_seen), iso(a.last_seen), a.conflict) for a in addresses],
    )


def _address(row: sqlite3.Row) -> Address:
    return Address(row["ip"], row["source"], epoch(row["first_seen"]), epoch(row["last_seen"]), bool(row["conflict"]))


def save_services(conn: sqlite3.Connection, asset_id: int, services: Iterable[Service]) -> None:
    conn.executemany(
        "INSERT INTO asset_services (asset_id, protocol, port, first_seen, last_seen, count) VALUES (?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (asset_id, protocol, port) DO UPDATE SET last_seen = excluded.last_seen, count = excluded.count",
        [(asset_id, s.protocol, s.port, iso(s.first_seen), iso(s.last_seen), s.count) for s in services],
    )


def _service(row: sqlite3.Row) -> Service:
    return Service(row["protocol"], row["port"], epoch(row["first_seen"]), epoch(row["last_seen"]), row["count"])


def fill_details(conn: sqlite3.Connection, assets: List[Asset]) -> List[Asset]:
    """Adds their addresses and services to devices read from the database."""
    by_id: Dict[Any, Asset] = {asset.id: asset for asset in assets}
    # one query for the page of a list, one for everything at start
    where, ids = ("", []) if len(assets) > 500 else (f" WHERE asset_id IN ({', '.join('?' for _ in by_id)})", [*by_id])
    for row in conn.execute(f"SELECT * FROM asset_addresses{where}", ids):
        if row["asset_id"] in by_id:
            by_id[row["asset_id"]].addresses[row["ip"]] = _address(row)
    for row in conn.execute(f"SELECT * FROM asset_services{where}", ids):
        if row["asset_id"] in by_id:
            by_id[row["asset_id"]].services[(row["protocol"], row["port"])] = _service(row)
    return assets


def load_assets(conn: sqlite3.Connection) -> List[Asset]:
    """Every device with its addresses and services, oldest first."""
    return fill_details(conn, [asset_from_row(row) for row in conn.execute("SELECT * FROM assets ORDER BY id")])


def start_segment(conn: sqlite3.Connection, segment: str, now: float) -> float:
    """When the segment was first observed; now, if this is the first time.
    Kept in the database, so that a restart doesn't begin learning again."""
    conn.execute("INSERT OR IGNORE INTO asset_segments (segment, first_seen) VALUES (?, ?)", (segment, iso(now)))
    row = conn.execute("SELECT first_seen FROM asset_segments WHERE segment = ?", (segment,)).fetchone()
    return epoch(row[0])


def mark_stale(conn: sqlite3.Connection, before: float) -> int:
    """Marks the devices last seen before then; returns how many are new
    to it. Nothing is ever deleted, and the writer clears the mark when a
    device comes back."""
    return conn.execute(
        "UPDATE assets SET stale = 1 WHERE stale = 0 AND last_seen < ?", (iso(before),)
    ).rowcount


def current_state(conn: sqlite3.Connection, segment: str, mac: str) -> Optional[str]:
    """The state in the database, which a person may just have changed."""
    row = conn.execute("SELECT state FROM assets WHERE segment = ? AND mac = ?", (segment, mac)).fetchone()
    return str(row[0]) if row else None
