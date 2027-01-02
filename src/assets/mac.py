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
