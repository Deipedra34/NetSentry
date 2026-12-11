"""Unit tests for :class:`src.detectors.PortScanDetector`."""

from __future__ import annotations

from src.detectors import PortScanDetector
from tests.conftest import make_packet


def test_no_alert_below_threshold() -> None:
    detector = PortScanDetector(port_threshold=15, time_window=10.0, cooldown=30.0)
    events = []
    for port in range(10):
        events += detector.process_packet(
            make_packet(timestamp=1000.0 + port * 0.1, dst_port=1000 + port)
        )
    assert events == []


def test_alert_when_threshold_reached() -> None:
    detector = PortScanDetector(port_threshold=15, time_window=10.0, cooldown=30.0)
    events = []
    for port in range(20):
        events += detector.process_packet(
            make_packet(timestamp=1000.0 + port * 0.1, dst_port=1000 + port)
        )
    assert len(events) == 1
    event = events[0]
    assert event.event_type == "PORT_SCAN"
    assert event.source_ip == "10.0.0.1"
    assert "distinct ports" in event.details


def test_cooldown_suppresses_repeat_alerts() -> None:
    detector = PortScanDetector(port_threshold=5, time_window=10.0, cooldown=30.0)
    events = []
    for port in range(5):
        events += detector.process_packet(make_packet(timestamp=100.0 + port, dst_port=port))
    assert len(events) == 1

    # More ports arrive well within the cooldown window: no second alert yet.
    for port in range(5, 10):
        events += detector.process_packet(make_packet(timestamp=110.0 + port, dst_port=port))
    assert len(events) == 1

    # Once the cooldown has elapsed, a fresh burst raises another alert.
    for port in range(10, 15):
        events += detector.process_packet(make_packet(timestamp=200.0 + port, dst_port=port))
    assert len(events) == 2


def test_sliding_window_expires_old_ports() -> None:
    detector = PortScanDetector(port_threshold=5, time_window=5.0, cooldown=30.0)
    events = []
    # Two ports at t=0, then a long gap, then 3 more ports -- the first two
    # should have fallen out of the window and no alert should fire.
    events += detector.process_packet(make_packet(timestamp=0.0, dst_port=1))
    events += detector.process_packet(make_packet(timestamp=0.5, dst_port=2))
    for i, port in enumerate([3, 4, 5]):
        events += detector.process_packet(make_packet(timestamp=20.0 + i, dst_port=port))
    assert events == []


def test_ignores_non_tcp_udp_traffic() -> None:
    detector = PortScanDetector(port_threshold=2, time_window=10.0, cooldown=30.0)
    events = []
    for port in range(5):
        events += detector.process_packet(
            make_packet(timestamp=1.0 + port, protocol="ARP", dst_port=port, is_arp=True)
        )
    assert events == []


def test_different_source_ips_tracked_independently() -> None:
    detector = PortScanDetector(port_threshold=3, time_window=10.0, cooldown=30.0)
    events = []
    for port in range(2):
        events += detector.process_packet(
            make_packet(timestamp=1.0 + port, src_ip="10.0.0.1", dst_port=port)
        )
    for port in range(2):
        events += detector.process_packet(
            make_packet(timestamp=1.0 + port, src_ip="10.0.0.2", dst_port=port)
        )
    assert events == []


# --- IPv6 ---------------------------------------------------------------


def test_ipv6_scan_alerts_like_ipv4() -> None:
    detector = PortScanDetector(port_threshold=15, time_window=10.0, cooldown=30.0)
    events = []
    for port in range(20):
        events += detector.process_packet(
            make_packet(timestamp=1000.0 + port * 0.1, src_ip="2606:4700:1:2::9", dst_ip="2a00:1450::1", dst_port=port)
        )
    assert len(events) == 1
    assert events[0].source_ip == "2606:4700:1:2::9"
    assert "source prefix 2606:4700:1:2::/64" in events[0].details


def test_ipv6_normal_traffic_does_not_alert() -> None:
    detector = PortScanDetector(port_threshold=15)
    events = []
    for i in range(50):
        events += detector.process_packet(make_packet(timestamp=1000.0 + i, src_ip="2606:4700::9", dst_port=443))
    assert events == []


def test_addresses_rotating_through_one_64_count_as_one_source() -> None:
    detector = PortScanDetector(port_threshold=15, time_window=10.0)
    events = []
    for port in range(20):
        # a fresh address for every probe, all in 2606:4700:1:2::/64
        events += detector.process_packet(
            make_packet(timestamp=1000.0 + port * 0.1, src_ip=f"2606:4700:1:2::{port + 1:x}", dst_port=port)
        )
    assert len(events) == 1
    assert "2606:4700:1:2::/64" in events[0].details
    assert "15 addresses seen" in events[0].details


def test_addresses_from_different_64s_are_counted_separately() -> None:
    detector = PortScanDetector(port_threshold=15, time_window=10.0)
    events = []
    for port in range(20):
        events += detector.process_packet(
            make_packet(timestamp=1000.0 + port * 0.1, src_ip=f"2606:4700:1:{port:x}::1", dst_port=port)
        )
    assert events == []


def test_prefix_length_128_counts_each_address() -> None:
    detector = PortScanDetector(port_threshold=15, time_window=10.0, aggregate_prefix_length=128)
    events = []
    for port in range(20):
        events += detector.process_packet(
            make_packet(timestamp=1000.0 + port * 0.1, src_ip=f"2606:4700:1:2::{port + 1:x}", dst_port=port)
        )
    assert events == []


def test_ipv6_cooldown_is_per_prefix() -> None:
    detector = PortScanDetector(port_threshold=5, time_window=10.0, cooldown=30.0)
    events = []
    for port in range(5):
        events += detector.process_packet(make_packet(timestamp=100.0 + port, src_ip="2606:4700:1:2::1", dst_port=port))
    # another address of the same /64 is still on the prefix's cooldown
    for port in range(5, 10):
        events += detector.process_packet(make_packet(timestamp=106.0 + port, src_ip="2606:4700:1:2::2", dst_port=port))
    assert len(events) == 1


def test_tracked_sources_are_capped(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(PortScanDetector, "MAX_TRACKED_SOURCES", 50)
    detector = PortScanDetector(port_threshold=1000)
    for i in range(500):
        detector.process_packet(make_packet(timestamp=float(i), src_ip=f"2606:4700:{i:x}::1", dst_port=80))
    assert len(detector._ports_by_ip) <= 50
