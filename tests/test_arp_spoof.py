"""Unit tests for :class:`src.detectors.ArpSpoofDetector`."""

from __future__ import annotations

from src.detectors import ArpSpoofDetector
from tests.conftest import make_packet


def test_no_alert_for_single_mac_binding() -> None:
    detector = ArpSpoofDetector(cooldown=60.0)
    events = []
    for t in range(5):
        events += detector.process_packet(
            make_packet(
                timestamp=float(t),
                src_ip="192.168.1.10",
                src_mac="aa:aa:aa:aa:aa:aa",
                is_arp=True,
                arp_op=2,
            )
        )
    assert events == []


def test_alert_when_ip_maps_to_two_macs() -> None:
    detector = ArpSpoofDetector(cooldown=60.0)
    events = []
    events += detector.process_packet(
        make_packet(
            timestamp=1.0, src_ip="192.168.1.10", src_mac="aa:aa:aa:aa:aa:aa",
            is_arp=True, arp_op=2,
        )
    )
    events += detector.process_packet(
        make_packet(
            timestamp=2.0, src_ip="192.168.1.10", src_mac="ff:ff:ff:ff:ff:ff",
            is_arp=True, arp_op=2,
        )
    )
    assert len(events) == 1
    event = events[0]
    assert event.event_type == "ARP_SPOOF"
    assert event.source_ip == "192.168.1.10"
    assert "aa:aa:aa:aa:aa:aa" in event.details
    assert "ff:ff:ff:ff:ff:ff" in event.details


def test_non_arp_packets_are_ignored() -> None:
    detector = ArpSpoofDetector(cooldown=60.0)
    events = []
    events += detector.process_packet(
        make_packet(timestamp=1.0, src_ip="192.168.1.10", protocol="TCP", is_arp=False)
    )
    events += detector.process_packet(
        make_packet(
            timestamp=2.0, src_ip="192.168.1.10", src_mac="ff:ff:ff:ff:ff:ff",
            protocol="TCP", is_arp=False,
        )
    )
    assert events == []


def test_arp_probes_from_unassigned_address_ignored() -> None:
    detector = ArpSpoofDetector(cooldown=60.0)
    events = []
    for mac in ("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"):
        events += detector.process_packet(
            make_packet(timestamp=1.0, src_ip="0.0.0.0", src_mac=mac, is_arp=True, arp_op=1)
        )
    assert events == []


def test_cooldown_suppresses_repeat_alerts_for_same_binding() -> None:
    detector = ArpSpoofDetector(cooldown=60.0)
    events = []
    events += detector.process_packet(
        make_packet(timestamp=1.0, src_ip="192.168.1.10", src_mac="aa:aa:aa:aa:aa:aa", is_arp=True)
    )
    events += detector.process_packet(
        make_packet(timestamp=2.0, src_ip="192.168.1.10", src_mac="bb:bb:bb:bb:bb:bb", is_arp=True)
    )
    assert len(events) == 1
    # Same conflicting MAC seen again shortly after: still within cooldown.
    events += detector.process_packet(
        make_packet(timestamp=5.0, src_ip="192.168.1.10", src_mac="bb:bb:bb:bb:bb:bb", is_arp=True)
    )
    assert len(events) == 1


def arp(ip: str, mac: str, t: float):  # type: ignore[no-untyped-def]
    return make_packet(timestamp=t, src_ip=ip, src_mac=mac, is_arp=True, arp_op=2)


def test_bindings_stay_bounded_under_a_spoofed_flood() -> None:
    detector = ArpSpoofDetector(cooldown=60.0)
    detector.MAX_TRACKED_SOURCES = 50
    for i in range(500):
        ip = f"10.{i // 250}.{i % 250}.1"
        detector.process_packet(arp(ip, "aa:aa:aa:aa:aa:01", float(i)))
        detector.process_packet(arp(ip, "aa:aa:aa:aa:aa:02", float(i)))
    assert len(detector._bindings) == 50
    assert len(detector._last_alert) == 50


def test_an_active_binding_survives_the_flood() -> None:
    detector = ArpSpoofDetector(cooldown=60.0)
    detector.MAX_TRACKED_SOURCES = 10
    for i in range(100):
        detector.process_packet(arp("192.168.1.1", "aa:aa:aa:aa:aa:aa", float(i)))
        detector.process_packet(arp(f"10.0.0.{i}", "bb:bb:bb:bb:bb:bb", float(i)))
    events = detector.process_packet(arp("192.168.1.1", "cc:cc:cc:cc:cc:cc", 200.0))
    assert len(events) == 1 and "192.168.1.1" in events[0].details


def test_below_the_cap_alerts_match_the_unbounded_reference() -> None:
    """Same events as the old unbounded table while fewer ips are seen."""
    packets = [arp(f"10.0.0.{i % 30}", f"aa:aa:aa:aa:aa:{i % 7 % 3:02x}", float(i)) for i in range(400)]
    bounded = ArpSpoofDetector(cooldown=5.0)
    got = [(e.source_ip, e.details) for p in packets for e in bounded.process_packet(p)]

    bindings: dict = {}
    last: dict = {}
    want = []
    for p in packets:
        macs = bindings.setdefault(p.src_ip, {})
        new = p.src_mac not in macs
        macs[p.src_mac] = p.timestamp
        if len(macs) < 2 or (not new and p.timestamp - last.get(p.src_ip, float("-inf")) < 5.0):
            continue
        last[p.src_ip] = p.timestamp
        want.append((p.src_ip, f"IP {p.src_ip} is associated with {len(macs)} MAC addresses: {sorted(macs)}"))
    assert got == want and got
