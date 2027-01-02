"""A new device in the SIEM formats."""

from __future__ import annotations

import json

from src.assets.events import new_device_event
from src.assets.models import Address, Asset
from src.siem.cef import format_cef
from src.siem.formatting import FormatSettings
from src.siem.json_format import format_json
from src.siem.normalize import normalize_event
from src.siem.rfc5424 import format_rfc5424
from tests.assets_helpers import ALICE, BOB, START, packet

HOSTILE = 'Evil"] |Co=\\ <b>'


def asset(vendor: str = "Example Inc") -> Asset:
    found = Asset("eth0", ALICE, START, START, vendor=vendor, hostname='x"\n]<script>')
    found.addresses["192.0.2.10"] = Address("192.0.2.10", "arp", START, START)
    return found


def test_mac_and_vendor_are_fields() -> None:
    event = new_device_event(asset(), START, "high", False)
    # raised by another device's packet, by its own, and without one
    for trigger in (packet(BOB, "192.0.2.11"), packet(ALICE, "192.0.2.10"), None):
        record = normalize_event(event, packet=trigger)
        assert (record["source_mac"], record["source_vendor"]) == (ALICE, "Example Inc")
        assert (record["source_ip"], record["severity"]) == ("192.0.2.10", "high")


def test_every_format_carries_them() -> None:
    record = normalize_event(new_device_event(asset(), START, "medium", False))
    settings = FormatSettings()
    cef = format_cef(record, settings).decode()
    assert f"smac={ALICE}" in cef and "flexString2=Example Inc" in cef
    assert 'source_vendor="Example Inc"' in format_rfc5424(record, settings).decode()
    assert json.loads(format_json(record, settings))["source_vendor"] == "Example Inc"


def test_hostile_text_stays_inside_its_field() -> None:
    record = normalize_event(new_device_event(asset(HOSTILE), START, "medium", True))
    settings = FormatSettings()
    for line in (format_cef(record, settings), format_rfc5424(record, settings), format_json(record, settings)):
        assert b"\n" not in line.rstrip(b"\n")
    assert 'source_vendor="Evil\\"\\] |Co=\\\\ <b>"' in format_rfc5424(record, settings).decode()
    assert "flexString2=Evil\"] |Co\\=\\\\ <b>" in format_cef(record, settings).decode()
