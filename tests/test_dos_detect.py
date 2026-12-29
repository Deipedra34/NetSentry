"""Unit tests for :class:`src.detectors.DosDetector`."""

from __future__ import annotations

from src.detectors import DosDetector
from tests.conftest import make_packet


def test_no_alert_below_syn_threshold() -> None:
    detector = DosDetector(syn_threshold=100, time_window=5.0, cooldown=30.0)
    events = []
    for i in range(50):
        events += detector.process_packet(
            make_packet(timestamp=100.0 + i * 0.01, tcp_flags="S")
        )
    assert events == []


def test_alert_on_syn_flood() -> None:
    detector = DosDetector(syn_threshold=100, time_window=5.0, cooldown=30.0)
    events = []
    for i in range(150):
        events += detector.process_packet(
            make_packet(timestamp=100.0 + i * 0.01, tcp_flags="S")
        )
    assert len(events) == 1
    event = events[0]
    assert event.event_type == "SYN_FLOOD"
    assert event.source_ip == "10.0.0.1"
    assert "SYN" in event.details
    assert event.details.endswith("(target 10.0.0.2)")


def test_only_syn_flags_counted_not_established_connections() -> None:
    detector = DosDetector(syn_threshold=10, time_window=5.0, cooldown=30.0)
    events = []
    # SYN-ACK and ACK packets should not count toward the SYN flood threshold.
    for i in range(50):
        events += detector.process_packet(
            make_packet(timestamp=1.0 + i * 0.01, tcp_flags="SA")
        )
        events += detector.process_packet(
            make_packet(timestamp=1.0 + i * 0.01, tcp_flags="A")
        )
    assert events == []


def test_sliding_window_expires_old_syns() -> None:
    detector = DosDetector(syn_threshold=10, time_window=2.0, cooldown=30.0)
    events = []
    for i in range(9):
        events += detector.process_packet(make_packet(timestamp=0.0 + i * 0.1, tcp_flags="S"))
    assert events == []
    # Big gap: earlier SYNs fall out of the window before the threshold is hit.
    for i in range(9):
        events += detector.process_packet(make_packet(timestamp=10.0 + i * 0.1, tcp_flags="S"))
    assert events == []


def test_cooldown_suppresses_repeat_alerts() -> None:
    detector = DosDetector(syn_threshold=5, time_window=5.0, cooldown=30.0)
    events = []
    for i in range(6):
        events += detector.process_packet(make_packet(timestamp=1.0 + i * 0.1, tcp_flags="S"))
    assert len(events) == 1
    for i in range(6):
        events += detector.process_packet(make_packet(timestamp=3.0 + i * 0.1, tcp_flags="S"))
    assert len(events) == 1


# --- IPv6 ---------------------------------------------------------------


def test_ipv6_syn_flood_alerts() -> None:
    detector = DosDetector(syn_threshold=50, time_window=5.0, cooldown=30.0)
    events = []
    for i in range(60):
        events += detector.process_packet(make_packet(timestamp=100.0 + i * 0.01, src_ip="2606:4700:7::1"))
    assert len(events) == 1
    assert events[0].source_ip == "2606:4700:7::1"
    assert "2606:4700:7::/64" in events[0].details


def test_ipv6_below_threshold_does_not_alert() -> None:
    detector = DosDetector(syn_threshold=50)
    events = []
    for i in range(20):
        events += detector.process_packet(make_packet(timestamp=100.0 + i * 0.01, src_ip="2606:4700:7::1"))
    assert events == []


def test_spoofed_sources_in_one_64_are_one_flood() -> None:
    detector = DosDetector(syn_threshold=50, time_window=5.0)
    events = []
    for i in range(60):
        events += detector.process_packet(
            make_packet(timestamp=100.0 + i * 0.01, src_ip=f"2606:4700:7::{i + 1:x}", tcp_flags="S")
        )
    assert len(events) == 1
    assert "most active" in events[0].details


def test_sources_in_different_64s_are_separate() -> None:
    detector = DosDetector(syn_threshold=50, time_window=5.0)
    events = []
    for i in range(60):
        events += detector.process_packet(
            make_packet(timestamp=100.0 + i * 0.01, src_ip=f"2606:4700:7:{i:x}::1", tcp_flags="S")
        )
    assert events == []


def test_ipv6_flood_cooldown() -> None:
    detector = DosDetector(syn_threshold=10, time_window=5.0, cooldown=30.0)
    events = []
    for i in range(40):
        events += detector.process_packet(make_packet(timestamp=100.0 + i * 0.1, src_ip="2606:4700:7::1"))
    assert len(events) == 1


def test_syn_flood_tracked_sources_are_capped(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(DosDetector, "MAX_TRACKED_SOURCES", 20)
    detector = DosDetector(syn_threshold=1000)
    for i in range(300):
        detector.process_packet(make_packet(timestamp=float(i), src_ip=f"2606:4700:{i:x}::1"))
    assert len(detector._syn_times) <= 20
