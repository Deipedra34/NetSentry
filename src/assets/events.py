"""The inventory's two events. Incidents find the device and the segment
in the details text again (src/incidents/actors.py), so its start is fixed;
everything that came from the network follows after it."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from src.assets.models import Asset
from src.database import Event

NEW_DEVICE = "NEW_DEVICE"
MAC_FLOODING = "MAC_FLOODING"
# the source of an event without an address, as the DHCP detector does
NO_ADDRESS = "0.0.0.0"  # nosec B104 - a placeholder in an event, nothing is bound


def vendor_text(asset: Asset) -> str:
    if asset.randomized:
        return "randomized address"
    return f"vendor {asset.vendor}" if asset.vendor else "unknown vendor"


def new_device_event(asset: Asset, now: float, severity: str, include_hostname: bool) -> Event:
    """A device nobody approved, with its latest address when known."""
    addresses = [address.ip for address in asset.recent_addresses()]
    # a link-local address says the least about a device
    addresses.sort(key=lambda ip: ip.startswith("fe80:"))
    ip: Optional[str] = addresses[0] if addresses else None
    details = f"New device: MAC {asset.mac} on {asset.segment}, {vendor_text(asset)}, " + (
        f"IP {ip}" if ip else "no IP address seen yet"
    )
    if include_hostname and asset.hostname:
        details += f', calls itself "{asset.hostname}"'
    return Event(
        NEW_DEVICE, ip or NO_ADDRESS, details, timestamp=datetime.fromtimestamp(now, timezone.utc), severity=severity,
        mac=asset.mac, vendor=asset.vendor,
    )


def mac_flooding_event(segment: str, count: int, window_seconds: int, limit: int, now: float) -> Event:
    return Event(
        MAC_FLOODING, NO_ADDRESS,
        f"MAC flooding on {segment}: {count} new MAC addresses within {window_seconds} s (limit {limit})",
        timestamp=datetime.fromtimestamp(now, timezone.utc),
    )
