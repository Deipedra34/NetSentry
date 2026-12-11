"""IPv6 entries in the whitelist and the detectors' address lists, mixed
with IPv4 ones: matching compares only like with like."""

from __future__ import annotations

from src.config import Config
from src.database import Database
from src.detectors import BeaconingDetector, DHCPDetector, ExfiltrationDetector, PortScanDetector
from src.engine import DetectionEngine
from tests.conftest import make_packet

MIXED = ["10.0.0.0/8", "2606:4700:aa::/48", "2a00:1450:4001::200e", "fe80::1%eth0", "not-an-address"]


def _scan(engine: DetectionEngine, src_ip: str) -> None:
    for port in range(20):
        packet = make_packet(timestamp=100.0 + port * 0.1, src_ip=src_ip, dst_ip="2606:4700::1", dst_port=port)
        engine.handle_packet(packet)


def test_engine_whitelist_skips_ipv6_sources_in_a_range(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [PortScanDetector(port_threshold=15)], whitelist=MIXED)
    _scan(engine, "2606:4700:aa:5::77")
    assert engine.event_count == 0


def test_engine_whitelist_exact_ipv6_in_any_notation(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [PortScanDetector(port_threshold=15)], whitelist=MIXED)
    _scan(engine, "2A00:1450:4001:0000:0000:0000:0000:200E")
    assert engine.event_count == 0


def test_engine_whitelist_link_local_with_zone(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [PortScanDetector(port_threshold=15)], whitelist=MIXED)
    _scan(engine, "fe80::1")
    assert engine.event_count == 0


def test_engine_whitelist_ipv6_source_outside_still_processed(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [PortScanDetector(port_threshold=15)], whitelist=MIXED)
    _scan(engine, "2606:4700:bb::1")
    assert engine.event_count == 1


def test_ipv4_entries_never_match_ipv6_sources(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [PortScanDetector(port_threshold=15)], whitelist=["0.0.0.0/0"])
    _scan(engine, "2606:4700:bb::1")
    assert engine.event_count == 1


def test_ipv6_entries_never_match_ipv4_sources(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [PortScanDetector(port_threshold=15)], whitelist=["::/0"])
    _scan(engine, "45.33.1.1")
    assert engine.event_count == 1


def test_ipv4_mapped_sources_match_ipv4_entries(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [PortScanDetector(port_threshold=15)], whitelist=["45.33.1.0/24"])
    _scan(engine, "::ffff:45.33.1.1")
    assert engine.event_count == 0


def test_auto_blocker_and_threat_intel_honor_ipv6_whitelist(in_memory_db: Database) -> None:
    from src.auto_block import AutoBlocker
    from src.threat_intel import ThreatIntelLookup

    config = Config()
    blocker = AutoBlocker(config, in_memory_db, whitelist=MIXED)
    intel = ThreatIntelLookup(config, in_memory_db, whitelist=MIXED)
    assert blocker._is_whitelisted("2606:4700:aa::9")
    assert not blocker._is_whitelisted("2606:4700:bb::9")
    assert intel._is_whitelisted("2a00:1450:4001::200e")
    assert not intel._is_whitelisted("45.33.1.1")


def test_dhcp_whitelist_accepts_ipv6_entries() -> None:
    detector = DHCPDetector(whitelist=MIXED)
    assert detector._is_trusted("10.1.1.1")
    assert not detector._is_trusted("192.168.1.1")


def test_beaconing_ignore_destinations_accepts_ipv6() -> None:
    detector = BeaconingDetector(ignore_destinations=["2606:4700::/32", "203.0.113.0/24"])
    ignored = make_packet(timestamp=1.0, src_ip="fd00::5", dst_ip="2606:4700::1111", dst_port=443)
    tracked = make_packet(timestamp=1.0, src_ip="fd00::5", dst_ip="2a00:1450:4001::200e", dst_port=443)
    assert not detector._is_candidate(ignored)
    assert detector._is_candidate(tracked)


def test_exfiltration_ignore_destinations_accepts_ipv6() -> None:
    detector = ExfiltrationDetector(max_outbound_mb=0.001, ignore_destinations=["2606:4700::/32"])
    ignored = make_packet(timestamp=1.0, src_ip="fd00::5", dst_ip="2606:4700::1111", length=5000)
    assert detector.process_packet(ignored) == []
    flagged = make_packet(timestamp=2.0, src_ip="fd00::5", dst_ip="2a00:1450:4001::200e", length=5000)
    events = detector.process_packet(flagged)
    assert len(events) == 1
    assert events[0].destination_ip == "2a00:1450:4001::200e"


def test_invalid_whitelist_entries_are_skipped_not_fatal(in_memory_db: Database) -> None:
    engine = DetectionEngine(in_memory_db, [], whitelist=["bogus", "2606:4700::/32"])
    engine.handle_packet(make_packet(timestamp=1.0, src_ip="2606:4700::1"))
    assert engine.packet_count == 1
