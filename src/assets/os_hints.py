"""Guesses a device's operating system from the SYN packets it sends
(os_signatures.yaml). A hint to look at, never an input to anything."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional, Tuple

import yaml

from src.block_management import printable

logger = logging.getLogger("netsentry.assets")

SIGNATURE_FILE = Path(__file__).with_name("os_signatures.yaml")
LOW = "low"
MEDIUM = "medium"
_TTLS = (64, 128, 255)
_OPTIONS = frozenset({"mss", "nop", "ws", "sok", "ts"})


@dataclass(frozen=True)
class OsSignature:
    name: str
    ttl: int
    options: Tuple[str, ...]
    windows: Tuple[int, ...] = ()


@dataclass(frozen=True)
class OsHint:
    """raw is what was observed, name and confidence what it suggests
    (None when no signature matches)."""

    raw: str
    name: Optional[str] = None
    confidence: Optional[str] = None


def _signature(entry: Any) -> OsSignature:
    """One checked entry of the file; ValueError says what is wrong."""
    if not isinstance(entry, dict):
        raise ValueError("not a mapping")
    name = printable(entry.get("name") or "", 40)
    options = tuple(part.strip() for part in str(entry.get("options") or "").split(","))
    windows = entry.get("windows") or []
    if not name or entry.get("ttl") not in _TTLS or not set(options) <= _OPTIONS:
        raise ValueError("needs a name, a ttl of 64, 128 or 255, and known options")
    if not isinstance(windows, list) or not all(type(w) is int and 0 <= w <= 65535 for w in windows):
        raise ValueError("windows must be a list of numbers up to 65535")
    return OsSignature(name, entry["ttl"], options, tuple(windows))


def load_signatures(path: Path = SIGNATURE_FILE) -> List[OsSignature]:
    """The usable signatures of a file. A broken entry is left out with a
    warning, and an unreadable file only means there are no hints."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        entries = data["signatures"]
        if not isinstance(entries, list):
            raise ValueError("signatures must be a list")
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        logger.warning("No OS hints: %s can't be read (%s)", path, type(exc).__name__)
        return []
    signatures: List[OsSignature] = []
    for number, entry in enumerate(entries, start=1):
        try:
            signatures.append(_signature(entry))
        except ValueError as exc:
            logger.warning("Ignoring OS signature %d in %s: %s", number, path, exc)
    return signatures


def initial_ttl(ttl: int) -> int:
    """The value a TTL most likely started from."""
    return next(start for start in _TTLS if ttl <= start)


def os_hint(signatures: List[OsSignature], ttl: int, window: int, options: Tuple[str, ...]) -> OsHint:
    """What a SYN suggests about its sender."""
    while options and options[-1] == "eol":
        options = options[:-1]
    start = initial_ttl(ttl)
    raw = f"ttl={start} window={window} options={','.join(options)}"
    for signature in signatures:
        if signature.ttl == start and signature.options == options:
            return OsHint(raw, signature.name, MEDIUM if window in signature.windows else LOW)
    return OsHint(raw)
