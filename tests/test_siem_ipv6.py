"""IPv6 addresses in every SIEM format: CEF, RFC 5424, JSON and ECS.
Synthetic events only."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict

from src.database import Event
from src.siem.cef import format_cef
from src.siem.formatting import FormatSettings
from src.siem.json_format import format_json
from src.siem.normalize import normalize_event
from src.siem.rfc5424 import format_rfc5424
from tests.conftest import make_packet

WHEN = datetime(2026, 11, 26, 9, 15, 2, 123000, tzinfo=timezone.utc)
SOURCE = "2606:4700::1"
DESTINATION = "2a00:1450::2"


def _record(source_ip: str = SOURCE) -> Dict[str, Any]:
    event = Event(event_type="PORT_SCAN", source_ip=source_ip, details="20 ports", timestamp=WHEN, id=3)
    packet = make_packet(1.0, src_ip=source_ip, dst_ip=DESTINATION, src_port=40000, dst_port=22)
    return normalize_event(event, packet=packet, sensor="sensor-1")


def test_normalize_writes_the_canonical_form() -> None:
    record = _record("2606:4700:0000::0001")
    assert record["source_ip"] == SOURCE


def test_normalize_unmaps_ipv4_mapped_addresses() -> None:
    assert _record("::ffff:45.33.12.9")["source_ip"] == "45.33.12.9"


def test_cef_puts_both_ipv6_endpoints_in_the_ipv6_fields() -> None:
    text = format_cef(_record(), FormatSettings(hostname="sensor-1")).decode()
    assert f"c6a2={SOURCE}" in text
    assert f"c6a3={DESTINATION}" in text
    assert " src=" not in text and " dst=" not in text


def test_rfc5424_carries_the_full_addresses() -> None:
    text = format_rfc5424(_record(), FormatSettings(hostname="sensor-1")).decode()
    assert f'source_ip="{SOURCE}"' in text
    assert f'destination_ip="{DESTINATION}"' in text


def test_json_carries_the_full_addresses() -> None:
    document = json.loads(format_json(_record(), FormatSettings()))
    assert document["source_ip"] == SOURCE
    assert document["destination_ip"] == DESTINATION


def test_ecs_puts_ipv6_in_source_and_destination_ip() -> None:
    document = json.loads(format_json(_record(), FormatSettings(ecs_fields=True)))
    assert document["source"]["ip"] == SOURCE
    assert document["destination"]["ip"] == DESTINATION
