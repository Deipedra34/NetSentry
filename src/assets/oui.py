"""Vendors of MAC addresses, from the IEEE registry CSV files the user
provides (assets.oui_paths). NetSentry ships no vendor data."""

from __future__ import annotations

import csv
import logging
from pathlib import Path
from typing import Dict, Iterable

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
