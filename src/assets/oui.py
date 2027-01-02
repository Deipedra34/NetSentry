"""Vendors of MAC addresses, from the IEEE registry CSV files the user
provides (assets.oui_paths). NetSentry ships no vendor data."""

from __future__ import annotations

import csv
import logging
from pathlib import Path
from typing import Dict, Iterable, Optional

from src.assets.mac import is_randomized
from src.block_management import printable

logger = logging.getLogger("netsentry.assets")

# the registries of MAC prefixes -> hex digits of their assignments:
# 24-bit (large), 28-bit (medium) and 36-bit (small) blocks
REGISTRIES: Dict[str, int] = {"MA-L": 6, "MA-M": 7, "MA-S": 9}
_HEADER = ["Registry", "Assignment", "Organization Name"]
MAX_VENDOR_LENGTH = 80
# far above the real files (about 4 MB and 40,000 rows)
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 500_000


class OuiError(ValueError):
    """A file that isn't an IEEE registry CSV."""


def parse_registry(lines: Iterable[str]) -> Dict[str, str]:
    """Assignment (lower-case hex) -> organization, from the lines of an
    IEEE registry CSV. Rows of other registries and malformed rows are
    skipped; a file without the IEEE header raises OuiError."""
    entries: Dict[str, str] = {}
    reader = csv.reader(lines)
    try:
        header = next(reader, [])
        if [name.strip().lstrip("\ufeff") for name in header[:3]] != _HEADER:
            raise OuiError("not an IEEE registry file (unexpected header)")
        for row in reader:
            if len(row) < 3:
                continue
            prefix = row[1].strip().lower()
            if len(prefix) != REGISTRIES.get(row[0].strip()) or not all(c in "0123456789abcdef" for c in prefix):
                continue
            vendor = printable(row[2], MAX_VENDOR_LENGTH)
            if vendor:
                entries[prefix] = vendor
            if len(entries) > MAX_ENTRIES:
                raise OuiError(f"more than {MAX_ENTRIES} entries")
    except csv.Error as exc:
        raise OuiError(f"not a CSV file: {exc}") from exc
    return entries


def read_registry(path: Path) -> Dict[str, str]:
    """parse_registry() on a file. Raises OSError or OuiError."""
    if path.stat().st_size > MAX_FILE_BYTES:
        raise OuiError(f"larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        return parse_registry(handle)


class OuiTable:
    """Vendor by MAC prefix; the longest matching prefix wins, because the
    registry sells parts of some large blocks to other organizations."""

    def __init__(self, entries: Optional[Dict[str, str]] = None) -> None:
        self._vendors: Dict[str, str] = dict(entries or {})

    def __len__(self) -> int:
        return len(self._vendors)

    def add(self, entries: Dict[str, str]) -> None:
        self._vendors.update(entries)

    def lookup(self, mac: str) -> Optional[str]:
        """The vendor of a normalized MAC, None when unknown. A randomized
        MAC has none: its prefix was made up."""
        if not self._vendors or is_randomized(mac):
            return None
        digits = mac.replace(":", "")
        for length in sorted(REGISTRIES.values(), reverse=True):
            vendor = self._vendors.get(digits[:length])
            if vendor is not None:
                return vendor
        return None


def load_oui(paths: Iterable[str]) -> OuiTable:
    """The vendors of every readable file in paths. A missing or broken
    file is left out, with one line in the log; with no data at all every
    vendor is unknown, and a hint says how to get some."""
    table = OuiTable()
    for name in paths:
        path = Path(name)
        if not path.is_file():
            continue
        try:
            table.add(read_registry(path))
        except (OSError, OuiError) as exc:
            logger.warning("Ignoring the vendor file %s: %s", path, exc)
    if not len(table):
        logger.info("No MAC vendor data found, so device vendors are unknown. Run --update-oui to download the "
                    "IEEE registry (README.md 'Device Discovery')")
    return table
