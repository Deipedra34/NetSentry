"""MAC address helpers."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Optional

_SEPARATORS = re.compile(r"[:\-.]")
_TWELVE_HEX = re.compile(r"[0-9a-f]{12}")
_PAIRS = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}|[0-9a-f]{2}(-[0-9a-f]{2}){5}|[0-9a-f]{4}(\.[0-9a-f]{4}){2}"
                    r"|[0-9a-f]{12}")


# the same few MACs come back with every packet; bounded, so a flood of
# spoofed ones only costs cache misses
@lru_cache(maxsize=4096)
def normalize_mac(value: str) -> Optional[str]:
    """value as "aa:bb:cc:dd:ee:ff", from any common notation (colons,
    dashes, Cisco dots, plain hex); None if it isn't a MAC address."""
    text = value.strip().lower()
    if not _PAIRS.fullmatch(text):
        return None
    digits = _SEPARATORS.sub("", text)
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def _first_octet(mac: str) -> int:
    return int(mac[:2], 16)


def is_multicast(mac: str) -> bool:
    """True for a group address (broadcast included); mac is normalized."""
    return bool(_first_octet(mac) & 0x01)


def is_randomized(mac: str) -> bool:
    """True when the locally administered bit is set: not assigned by a
    vendor, as with the private addresses phones make up, and also most
    virtual machines and containers."""
    return bool(_first_octet(mac) & 0x02)


@lru_cache(maxsize=4096)
def device_mac(value: Optional[str]) -> Optional[str]:
    """value normalized if it can be a device's own address: a valid MAC
    that is neither a group address nor all zeros. None otherwise."""
    mac = normalize_mac(value) if isinstance(value, str) else None
    if mac is None or is_multicast(mac) or mac == "00:00:00:00:00:00":
        return None
    return mac
