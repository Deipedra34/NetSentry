"""The inventory as CSV, for the dashboard's download and --export-devices."""

from __future__ import annotations

import csv
from typing import IO, Any, Iterable, List

from src.assets.models import Asset, iso

COLUMNS = (
    "segment", "mac", "randomized", "vendor", "state", "approved_by", "label", "note", "ip_addresses", "hostname",
    "roles", "services", "os_hint", "os_confidence", "first_seen", "last_seen", "stale",
)
# a spreadsheet takes a cell that starts with one of these for a formula
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: Any) -> str:
    """value as text a spreadsheet won't execute: names and notes come from
    other people, and host names from any device on the network."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(_FORMULA_STARTS) else text


def _row(asset: Asset) -> List[Any]:
    return [
        asset.segment, asset.mac, asset.randomized, asset.vendor, asset.state, asset.approved_by, asset.label,
        asset.note, " ".join(address.ip for address in asset.recent_addresses()), asset.hostname,
        " ".join(asset.roles), " ".join(f"{protocol}/{port}" for protocol, port in sorted(asset.services)),
        asset.os_hint, asset.os_confidence, iso(asset.first_seen), iso(asset.last_seen), asset.stale,
    ]


def write_csv(assets: Iterable[Asset], output: IO[str]) -> None:
    writer = csv.writer(output)
    writer.writerow(COLUMNS)
    for asset in assets:
        writer.writerow([safe_cell(value) for value in _row(asset)])
