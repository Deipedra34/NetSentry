"""What the inventory knows about one device. Times are epoch seconds, as
packets carry them; to_dict() gives ISO 8601 UTC."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

UNKNOWN = "unknown"
APPROVED = "approved"
IGNORED = "ignored"
STATES = (UNKNOWN, APPROVED, IGNORED)
# approved_by of the devices seen while learning
LEARNING = "learning"
ROLES = ("gateway", "dhcp_server", "dns_server")


def iso(seconds: float) -> str:
    """Epoch seconds as the text the database stores."""
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def epoch(text: str) -> float:
    """iso() backwards."""
    return datetime.fromisoformat(text).timestamp()


@dataclass
class Address:
    """An IP address bound to a device; source is how (docs/assets-design.md
    "Bindings"). conflict: another device on the segment has it too."""

    ip: str
    source: str
    first_seen: float
    last_seen: float
    conflict: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"ip": self.ip, "source": self.source, "first_seen": iso(self.first_seen),
                "last_seen": iso(self.last_seen), "conflict": self.conflict}


@dataclass
class Service:
    """A port a device answered on, counted in connections."""

    protocol: str
    port: int
    first_seen: float
    last_seen: float
    count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {"protocol": self.protocol, "port": self.port, "first_seen": iso(self.first_seen),
                "last_seen": iso(self.last_seen), "count": self.count}


@dataclass
class Asset:
    """One device: a MAC address on a segment. state, approved_by, label
    and note belong to people; the rest is observed."""

    segment: str
    mac: str
    first_seen: float
    last_seen: float
    randomized: bool = False
    vendor: Optional[str] = None
    state: str = UNKNOWN
    approved_by: Optional[str] = None
    label: str = ""
    note: str = ""
    is_gateway: bool = False
    is_dhcp_server: bool = False
    is_dns_server: bool = False
    os_hint: Optional[str] = None
    os_confidence: Optional[str] = None
    os_signature: Optional[str] = None
    hostname: Optional[str] = None
    vendor_class: Optional[str] = None
    stale: bool = False
    announced: bool = False
    id: Optional[int] = None
    addresses: Dict[str, Address] = field(default_factory=dict)
    services: Dict[Tuple[str, int], Service] = field(default_factory=dict)

    @property
    def roles(self) -> List[str]:
        return [role for role in ROLES if getattr(self, f"is_{role}")]

    def recent_addresses(self) -> List[Address]:
        """Most recently seen first."""
        return sorted(self.addresses.values(), key=lambda address: (-address.last_seen, address.ip))

    def to_dict(self) -> Dict[str, Any]:
        """For the API: everything but the lists of a detail page."""
        return {
            "id": self.id, "segment": self.segment, "mac": self.mac, "randomized": self.randomized,
            "vendor": self.vendor, "first_seen": iso(self.first_seen), "last_seen": iso(self.last_seen),
            "state": self.state, "approved_by": self.approved_by, "label": self.label, "note": self.note,
            "roles": self.roles, "os_hint": self.os_hint, "os_confidence": self.os_confidence,
            "os_signature": self.os_signature, "hostname": self.hostname, "vendor_class": self.vendor_class,
            "stale": self.stale,
        }
