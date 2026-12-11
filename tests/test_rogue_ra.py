"""RogueRADetector on synthetic Router Advertisements."""

from __future__ import annotations

from typing import Optional, Tuple

from src.ipv6_detectors import RogueRADetector
from src.packet_info import PacketInfo

ROUTER = "fe80::1"
ROUTER_MAC = "02:00:00:00:00:01"
ROGUE = "fe80::666"
ROGUE_MAC = "02:00:00:00:06:66"


def ra(
    timestamp: float,
    src_ip: str = ROUTER,
    mac: str = ROUTER_MAC,
    lifetime: int = 1800,
    prefixes: Optional[Tuple[str, ...]] = ("2606:4700:1::/64",),
) -> PacketInfo:
    return PacketInfo(
        timestamp=timestamp, src_ip=src_ip, dst_ip="ff02::1", protocol="ICMPv6", icmp_type=134, icmp_code=0,
        ip_version=6, src_mac=mac, ndp_lladdr=mac, ra_router_lifetime=lifetime, ra_prefixes=prefixes,
    )


def test_trusted_router_by_address_is_quiet() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER])
    assert detector.process_packet(ra(1.0)) == []


def test_trusted_router_by_mac_is_quiet() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER_MAC.upper().replace(":", "-")])
    assert detector.process_packet(ra(1.0, src_ip="fe80::2")) == []


def test_untrusted_router_is_flagged() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER])
    events = detector.process_packet(ra(1.0, ROGUE, ROGUE_MAC))
    assert [event.event_type for event in events] == ["ROGUE_RA"]
    assert events[0].source_ip == ROGUE
    assert ROGUE_MAC in events[0].details and "2606:4700:1::/64" in events[0].details
    assert "trusted: fe80::1" in events[0].details


def test_lifetime_zero_from_an_untrusted_router_is_called_out() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER])
    events = detector.process_packet(ra(1.0, ROGUE, ROGUE_MAC, lifetime=0, prefixes=None))
    assert "router lifetime 0" in events[0].details


def test_first_router_is_learned_then_others_are_flagged() -> None:
    detector = RogueRADetector(learning_seconds=60)
    assert detector.process_packet(ra(1.0)) == []
    assert detector.learned_router == ROUTER
    assert detector.process_packet(ra(2.0)) == []
    events = detector.process_packet(ra(3.0, ROGUE, ROGUE_MAC))
    assert len(events) == 1 and "fe80::1 (learned)" in events[0].details


def test_nothing_is_learned_after_the_learning_period() -> None:
    detector = RogueRADetector(learning_seconds=10)
    detector.process_packet(PacketInfo(timestamp=0.0, src_ip="10.0.0.1", protocol="TCP"))
    events = detector.process_packet(ra(50.0))
    assert detector.learned_router is None
    assert len(events) == 1 and "trusted: none" in events[0].details


def test_learning_disabled_flags_every_untrusted_router() -> None:
    detector = RogueRADetector(learn_trusted_router=False)
    assert len(detector.process_packet(ra(1.0))) == 1


def test_whitelisted_router_is_quiet() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER], whitelist=["fe80::666"])
    assert detector.process_packet(ra(1.0, ROGUE, ROGUE_MAC)) == []


def test_cooldown_is_per_router() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER], cooldown=60)
    assert detector.process_packet(ra(1.0, ROGUE, ROGUE_MAC))
    assert detector.process_packet(ra(2.0, ROGUE, ROGUE_MAC)) == []
    assert detector.process_packet(ra(3.0, "fe80::667", ROGUE_MAC))
    assert detector.process_packet(ra(62.0, ROGUE, ROGUE_MAC))


def test_flood_is_flagged_even_from_trusted_routers() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER], ra_flood_max=5, ra_flood_window_seconds=10)
    events = []
    for i in range(8):
        events += detector.process_packet(ra(1.0 + i * 0.1))
    assert [event.event_type for event in events] == ["RA_FLOOD"]
    assert "more than 5 advertisements" in events[0].details


def test_slow_advertisements_are_not_a_flood() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER], ra_flood_max=5, ra_flood_window_seconds=10)
    assert all(detector.process_packet(ra(float(i * 5))) == [] for i in range(20))


def test_flood_from_random_sources_lists_recent_routers() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER], ra_flood_max=3, cooldown=60)
    events = []
    for i in range(6):
        events += detector.process_packet(ra(1.0, f"fe80::{i + 100:x}", f"02:00:00:00:01:{i:02x}"))
    floods = [event for event in events if event.event_type == "RA_FLOOD"]
    assert len(floods) == 1 and "from 4 router address(es)" in floods[0].details


def test_other_icmpv6_is_ignored() -> None:
    detector = RogueRADetector(trusted_routers=[ROUTER], ra_flood_max=0)
    packet = PacketInfo(timestamp=1.0, src_ip=ROGUE, protocol="ICMPv6", icmp_type=135)
    assert detector.process_packet(packet) == []
