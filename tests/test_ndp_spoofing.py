"""NDPSpoofingDetector on synthetic Neighbor Discovery packets."""

from __future__ import annotations

from typing import Optional

from src.ipv6_detectors import MAX_TRACKED, NDPSpoofingDetector
from src.packet_info import PacketInfo

HOST = "fe80::10"
MAC_A = "aa:aa:aa:aa:aa:01"
MAC_B = "bb:bb:bb:bb:bb:02"


def na(
    timestamp: float,
    target: str = HOST,
    mac: str = MAC_A,
    override: bool = True,
    solicited: bool = True,
    src_ip: Optional[str] = None,
) -> PacketInfo:
    return PacketInfo(
        timestamp=timestamp, src_ip=src_ip or target, dst_ip="ff02::1", protocol="ICMPv6", icmp_type=136,
        icmp_code=0, ip_version=6, src_mac=mac, ndp_target=target, ndp_lladdr=mac, ndp_override=override,
        ndp_solicited=solicited,
    )


def ns(timestamp: float, src_ip: str = HOST, mac: Optional[str] = MAC_A) -> PacketInfo:
    return PacketInfo(
        timestamp=timestamp, src_ip=src_ip, dst_ip="ff02::1:ff00:20", protocol="ICMPv6", icmp_type=135,
        icmp_code=0, ip_version=6, src_mac=mac or MAC_A, ndp_target="fe80::20", ndp_lladdr=mac,
    )


def test_stable_binding_is_quiet() -> None:
    detector = NDPSpoofingDetector()
    assert all(detector.process_packet(na(t)) == [] for t in range(10))


def test_unsolicited_override_rebinding_is_flagged() -> None:
    detector = NDPSpoofingDetector()
    detector.process_packet(na(1.0))
    events = detector.process_packet(na(2.0, mac=MAC_B, solicited=False))
    assert [event.event_type for event in events] == ["NDP_SPOOF"]
    assert events[0].source_ip == HOST
    assert MAC_A in events[0].details and MAC_B in events[0].details


def test_solicited_change_within_tolerance_is_quiet() -> None:
    detector = NDPSpoofingDetector(max_mac_changes=1)
    detector.process_packet(na(1.0))
    assert detector.process_packet(na(2.0, mac=MAC_B)) == []


def test_too_many_mac_changes_are_flagged() -> None:
    detector = NDPSpoofingDetector(max_mac_changes=1, cooldown=0)
    detector.process_packet(na(1.0))
    detector.process_packet(na(2.0, mac=MAC_B))
    events = detector.process_packet(na(3.0, mac=MAC_A))
    assert len(events) == 1 and "changed MAC 2 times" in events[0].details


def test_changes_outside_the_window_are_forgotten() -> None:
    detector = NDPSpoofingDetector(max_mac_changes=1, window_seconds=10)
    detector.process_packet(na(1.0))
    detector.process_packet(na(2.0, mac=MAC_B))
    assert detector.process_packet(na(100.0, mac=MAC_A)) == []


def test_solicitation_source_option_is_a_binding() -> None:
    detector = NDPSpoofingDetector()
    detector.process_packet(ns(1.0))
    events = detector.process_packet(na(2.0, mac=MAC_B, solicited=False))
    assert len(events) == 1


def test_dad_probes_are_ignored() -> None:
    detector = NDPSpoofingDetector(max_addresses_per_mac=1)
    assert detector.process_packet(ns(1.0, src_ip="::")) == []
    assert detector.process_packet(na(2.0, target="::")) == []


def test_solicitation_without_link_layer_option_is_ignored() -> None:
    detector = NDPSpoofingDetector(max_addresses_per_mac=0)
    assert detector.process_packet(ns(1.0, mac=None)) == []


def test_one_mac_claiming_many_addresses_is_flagged() -> None:
    detector = NDPSpoofingDetector(max_addresses_per_mac=3)
    events = []
    for i in range(5):
        events += detector.process_packet(na(float(i), target=f"fe80::{i + 1}"))
    assert len(events) == 1
    assert "claimed 4 IPv6 addresses" in events[0].details and MAC_A in events[0].details


def test_cooldown_is_per_address() -> None:
    detector = NDPSpoofingDetector(cooldown=60)
    detector.process_packet(na(1.0))
    assert detector.process_packet(na(2.0, mac=MAC_B, solicited=False))
    assert detector.process_packet(na(3.0, mac=MAC_A, solicited=False)) == []
    assert detector.process_packet(na(70.0, mac=MAC_B, solicited=False))
    assert detector.process_packet(na(4.0, target="fe80::99", mac=MAC_A)) == []


def test_addresses_are_compared_in_canonical_form() -> None:
    detector = NDPSpoofingDetector()
    detector.process_packet(na(1.0, target="FE80:0::10"))
    events = detector.process_packet(na(2.0, target="fe80::10", mac=MAC_B, solicited=False))
    assert events and events[0].source_ip == "fe80::10"


def test_whitelisted_addresses_are_skipped() -> None:
    detector = NDPSpoofingDetector(whitelist=["fe80::/64"])
    detector.process_packet(na(1.0))
    assert detector.process_packet(na(2.0, mac=MAC_B, solicited=False)) == []


def test_other_traffic_is_ignored() -> None:
    detector = NDPSpoofingDetector()
    packet = PacketInfo(timestamp=1.0, src_ip="2606:4700::1", protocol="ICMPv6", icmp_type=128)
    assert detector.process_packet(packet) == []
    assert detector.process_packet(PacketInfo(timestamp=1.0, src_ip="10.0.0.1", protocol="TCP")) == []


def test_memory_is_bounded() -> None:
    detector = NDPSpoofingDetector(max_addresses_per_mac=10**9)
    for i in range(MAX_TRACKED + 50):
        detector.process_packet(na(1.0, target=f"fe80::{i:x}", mac=f"02:00:00:00:{i // 256 % 256:02x}:{i % 256:02x}"))
    assert len(detector._bindings) == MAX_TRACKED
    assert len(detector._addresses_by_mac) == MAX_TRACKED
