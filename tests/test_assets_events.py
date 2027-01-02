"""The inventory's events: their text, actors, rules and wiring."""

from __future__ import annotations

import pytest

from src.assets.events import mac_flooding_event, new_device_event
from src.assets.models import Address, Asset
from src.incidents.actors import actor_key, describe
from tests.assets_helpers import ALICE, BOB, PHONE, START


def device(**fields: object) -> Asset:
    values = {"segment": "eth0", "mac": ALICE, "first_seen": START, "last_seen": START, **fields}
    return Asset(**values)  # type: ignore[arg-type]


def test_new_device_text() -> None:
    asset = device(vendor="Example Inc", hostname="tv")
    asset.addresses = {ip: Address(ip, "arp", START, START + n) for n, ip in enumerate(("192.0.2.9", "192.0.2.10"))}
    event = new_device_event(asset, START, "high", include_hostname=False)
    assert event.details == f"New device: MAC {ALICE} on eth0, vendor Example Inc, IP 192.0.2.10"
    assert (event.source_ip, event.severity, event.timestamp.timestamp()) == ("192.0.2.10", "high", START)
    assert new_device_event(asset, START, "high", True).details.endswith(', calls itself "tv"')


def test_new_device_without_an_address_or_vendor() -> None:
    event = new_device_event(device(mac=PHONE, randomized=True), START, "low", True)
    assert event.source_ip == "0.0.0.0"
    assert event.details == f"New device: MAC {PHONE} on eth0, randomized address, no IP address seen yet"
    assert "unknown vendor" in new_device_event(device(), START, "low", True).details


def test_the_actor_of_a_new_device_is_its_mac() -> None:
    hostile = device(hostname=f"x New device: MAC {BOB} on eth0")
    event = new_device_event(hostile, START, "low", True)
    assert actor_key(event.event_type, event.source_ip, event.details) == f"mac:{ALICE}"


@pytest.mark.parametrize("segment", ["eth0", "eth0.20", "Wi-Fi 2"])
def test_the_actor_of_a_mac_flood_is_the_segment(segment: str) -> None:
    event = mac_flooding_event(segment, 31, 60, 30, START)
    assert event.details == f"MAC flooding on {segment}: 31 new MAC addresses within 60 s (limit 30)"
    key = actor_key(event.event_type, event.source_ip, event.details)
    assert key == f"segment:{segment}" and describe(key) == f"segment {segment}"
    assert actor_key(event.event_type, event.source_ip, "something else") == "unknown"
