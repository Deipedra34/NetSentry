"""What the inventory knows about the device behind an event or incident,
looked up when a page is read. It is only ever shown: nothing here is
stored with an event or has a part in an incident's score."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.assets import store
from src.assets.models import Asset
from src.database import Database
from src.incidents.actors import actor_key

# sqlite allows at least 999 values in one query
_CHUNK = 500


def _shown(asset: Asset) -> Dict[str, Any]:
    return {
        "id": asset.id, "mac": asset.mac, "label": asset.label, "vendor": asset.vendor,
        "randomized": asset.randomized, "state": asset.state,
    }


def _lookup(database: Database, by: str, values: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """value -> device for the IP or MAC addresses that are known. If
    several devices have one, the device that used it last."""
    wanted = sorted(set(values))
    found: Dict[str, Dict[str, Any]] = {}
    with database.transaction() as conn:
        for start in range(0, len(wanted), _CHUNK):
            for value, asset in store.find_devices(conn, by, wanted[start:start + _CHUNK]):
                found[value] = _shown(asset)
    return found


def devices_for_events(database: Database, events: List[Tuple[str, str, str]]) -> List[Optional[Dict[str, Any]]]:
    """The device behind each (event type, source IP, details): by the MAC
    address the event is about if it names one, else by its source IP."""
    keys = [actor_key(*event) for event in events]
    macs = _lookup(database, "mac", (key[4:] for key in keys if key.startswith("mac:")))
    ips = _lookup(database, "ip", (ip for _, ip, _ in events))
    return [
        macs.get(key[4:]) if key.startswith("mac:") else ips.get(event[1])
        for key, event in zip(keys, events, strict=True)
    ]


def device_for_actor(database: Database, key: str) -> Optional[Dict[str, Any]]:
    """The device an incident's actor key stands for, if it is one."""
    kind, _, value = key.partition(":")
    return _lookup(database, kind, [value]).get(value) if kind in ("mac", "ip") else None
