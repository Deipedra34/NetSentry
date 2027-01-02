"""Inventory rows in the database (the asset tables of src/database.py).
The functions take a connection, so that a flush is one transaction."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.assets.models import ROLES, Address, Asset, Service, epoch, iso
from src.database import AuditEntry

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


@dataclass
class AssetFilter:
    """Filters for list_assets(); None means any. Times are epoch seconds;
    since and until compare the last observation."""

    state: Optional[str] = None
    online: Optional[bool] = None
    role: Optional[str] = None
    vendor: Optional[str] = None
    interface: Optional[str] = None
    search: Optional[str] = None
    since: Optional[float] = None
    until: Optional[float] = None
    first_since: Optional[float] = None
    first_until: Optional[float] = None


# ?sort= value -> ORDER BY clause; never built from request text
SORTS: Dict[str, str] = {
    "last_seen": "last_seen DESC, id DESC",
    "first_seen": "first_seen DESC, id DESC",
    "mac": "mac, segment",
    "vendor": "vendor IS NULL, vendor COLLATE NOCASE, mac, id",
    "label": "label = '', label COLLATE NOCASE, mac, id",
    "state": "CASE state WHEN 'unknown' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, last_seen DESC, id DESC",
}


def _contains(text: str) -> str:
    """A LIKE pattern for values that contain text, taken literally."""
    for special in ("\\", "%", "_"):
        text = text.replace(special, f"\\{special}")
    return f"%{text}%"


def _where(filters: AssetFilter, online_since: float) -> Tuple[str, List[Any]]:
    clauses: List[str] = []
    params: List[Any] = []

    def add(clause: str, *values: Any) -> None:
        clauses.append(clause)
        params.extend(values)

    if filters.state is not None:
        add("state = ?", filters.state)
    if filters.online is not None:
        add("last_seen >= ?" if filters.online else "last_seen < ?", iso(online_since))
    if filters.role in ROLES:
        add(f"is_{filters.role} = 1")
    if filters.vendor is not None:
        add("vendor LIKE ? ESCAPE '\\'", _contains(filters.vendor))
    if filters.interface is not None:
        # with its VLANs: "eth0" finds "eth0.20" too
        add("(segment = ? OR substr(segment, 1, ?) = ?)", filters.interface, len(filters.interface) + 1,
            f"{filters.interface}.")
    for column, operator, moment in (
        ("last_seen", ">=", filters.since), ("last_seen", "<=", filters.until),
        ("first_seen", ">=", filters.first_since), ("first_seen", "<=", filters.first_until),
    ):
        if moment is not None:
            add(f"{column} {operator} ?", iso(moment))
    if filters.search:
        pattern = _contains(filters.search)
        columns = ("vendor", "label", "hostname")
        add(
            "(mac LIKE ? ESCAPE '\\' OR " + " OR ".join(f"{column} LIKE ? ESCAPE '\\'" for column in columns)
            + " OR id IN (SELECT asset_id FROM asset_addresses WHERE ip LIKE ? ESCAPE '\\'))",
            pattern.replace("-", ":"), *(pattern for _ in columns), pattern,
        )
    return (f" WHERE {' AND '.join(clauses)}" if clauses else ""), params


def list_assets(
    conn: sqlite3.Connection, filters: AssetFilter, online_since: float, limit: Optional[int] = 50, offset: int = 0,
    sort: str = "last_seen",
) -> Tuple[List[Asset], int]:
    """A page of the devices that match, with addresses and services, and
    how many match in all. limit None means every one of them."""
    where, params = _where(filters, online_since)
    total = conn.execute(f"SELECT COUNT(*) FROM assets{where}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM assets{where} ORDER BY {SORTS[sort]} LIMIT ? OFFSET ?",
        (*params, -1 if limit is None else limit, offset),
    )
    return fill_details(conn, [asset_from_row(row) for row in rows]), int(total)


def summary(conn: sqlite3.Connection, online_since: float) -> Dict[str, int]:
    """How many devices there are in all, online, and waiting for review."""
    row = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(last_seen >= ?), 0), COALESCE(SUM(state = 'unknown'), 0) FROM assets",
        (iso(online_since),),
    ).fetchone()
    return {"total": row[0], "online": row[1], "unknown": row[2]}


def add_audit(conn: sqlite3.Connection, entry: AuditEntry) -> None:
    conn.execute(
        "INSERT INTO asset_audit (timestamp, actor, action, target, details, result) VALUES (?, ?, ?, ?, ?, ?)",
        (entry.timestamp.isoformat(), entry.actor, entry.action, entry.target, entry.details, entry.result),
    )


def audit_for(conn: sqlite3.Connection, target: str, limit: int = 100) -> List[AuditEntry]:
    """The audit entries about a device, newest first."""
    rows = conn.execute("SELECT * FROM asset_audit WHERE target = ? ORDER BY id DESC LIMIT ?", (target, limit))
    return [
        AuditEntry(row["actor"], row["action"], row["target"], row["result"], row["details"],
                   datetime.fromisoformat(row["timestamp"]), row["id"])
        for row in rows
    ]


def find_devices(conn: sqlite3.Connection, by: str, values: List[str]) -> List[Tuple[str, Asset]]:
    """(value, device) for every device with one of the "ip" or "mac"
    addresses, the one that used it last at the end."""
    marks = ", ".join("?" for _ in values)
    query = (
        f"SELECT a.*, a.mac AS value FROM assets a WHERE a.mac IN ({marks}) ORDER BY a.last_seen, a.id"
        if by == "mac" else
        "SELECT a.*, b.ip AS value FROM asset_addresses b JOIN assets a ON a.id = b.asset_id "
        f"WHERE b.ip IN ({marks}) ORDER BY b.last_seen, a.id"
    )
    return [(row["value"], asset_from_row(row)) for row in conn.execute(query, values)]
