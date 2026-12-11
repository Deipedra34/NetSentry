"""IPv6 in the database: canonical storage, filters in any spelling, and
IPv4 and IPv6 rows side by side."""

from __future__ import annotations

from datetime import datetime, timezone

from src.database import BlockedIP, Database, Event

WHEN = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _log(db: Database, source_ip: str, event_type: str = "PORT_SCAN") -> Event:
    return db.log_event(Event(event_type=event_type, source_ip=source_ip, details="d", timestamp=WHEN))


def test_ipv6_sources_are_stored_canonically(in_memory_db: Database) -> None:
    _log(in_memory_db, "2606:4700:0000:0000:0000:0000:0000:0001")
    _log(in_memory_db, "2606:4700::1%eth0")
    _log(in_memory_db, "2606:4700::1")
    assert {event.source_ip for event in in_memory_db.get_events()} == {"2606:4700::1"}


def test_ipv4_sources_are_stored_unchanged(in_memory_db: Database) -> None:
    _log(in_memory_db, "45.33.12.9")
    _log(in_memory_db, "not-an-ip")
    assert [event.source_ip for event in in_memory_db.get_events()] == ["not-an-ip", "45.33.12.9"]


def test_filter_matches_any_spelling(in_memory_db: Database) -> None:
    _log(in_memory_db, "2606:4700::1")
    _log(in_memory_db, "2606:4700::2")
    found = in_memory_db.get_events(source_ip="2606:4700:0:0:0:0:0:1")
    assert [event.source_ip for event in found] == ["2606:4700::1"]
    assert in_memory_db.get_events(source_ip="2606:4700::1".upper())


def test_mixed_families_side_by_side(in_memory_db: Database) -> None:
    _log(in_memory_db, "45.33.12.9", "SYN_FLOOD")
    _log(in_memory_db, "2606:4700::1", "SYN_FLOOD")
    _log(in_memory_db, "fe80::666", "ROGUE_RA")
    assert [event.source_ip for event in in_memory_db.get_events(event_type="SYN_FLOOD")] == [
        "2606:4700::1",
        "45.33.12.9",
    ]
    assert [event.source_ip for event in in_memory_db.get_events(source_ip="45.33.12.9")] == ["45.33.12.9"]
    assert len(in_memory_db.get_events()) == 3


def test_active_block_lookup_in_any_spelling(in_memory_db: Database) -> None:
    in_memory_db.add_blocked_ip(
        BlockedIP(source_ip="2606:4700::1", event_type="SYN_FLOOD", rule_identifier="NetSentry_Block_2606:4700::1")
    )
    in_memory_db.add_blocked_ip(BlockedIP(
        source_ip="2606:4700:10:20::/64", event_type="SYN_FLOOD", rule_identifier="NetSentry_Block_2606:4700:10:20::/64"
    ))
    assert in_memory_db.get_active_block("2606:4700:0::0001") is not None
    assert in_memory_db.get_active_block("2606:4700:10:20::/64") is not None
    assert in_memory_db.get_active_block("45.33.12.9") is None
