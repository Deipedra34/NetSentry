"""Inventory rows in the database (the asset tables of src/database.py).
The functions take a connection, so that a flush is one transaction."""

from __future__ import annotations

import sqlite3
from typing import Any, List, Optional, Tuple

from src.assets.models import Asset, epoch, iso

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


def load_assets(conn: sqlite3.Connection) -> List[Asset]:
    """Every device, oldest first."""
    return [asset_from_row(row) for row in conn.execute("SELECT * FROM assets ORDER BY id")]
