"""The IPv6 link-local detectors in the engine: built from the ipv6
config section, off with ipv6.enabled false, and their events stored."""

from __future__ import annotations

from src.config import Config
from src.database import Database
from src.engine import DETECTOR_NAMES, DetectionEngine, build_detectors
from src.ipv6_detectors import NDPSpoofingDetector, RogueDHCPv6Detector, RogueRADetector
from src.packet_info import PacketInfo

IPV6_DETECTORS = (NDPSpoofingDetector, RogueRADetector, RogueDHCPv6Detector)


def _types(config: Config, enabled: object = None) -> set:
    return {type(d) for d in build_detectors(config, enabled)}  # type: ignore[arg-type]


def test_names_are_registered() -> None:
    assert {"ndp_spoofing", "rogue_ra", "rogue_dhcpv6"} <= set(DETECTOR_NAMES)


def test_built_by_default() -> None:
    assert set(IPV6_DETECTORS) <= _types(Config())


def test_not_built_with_ipv6_disabled() -> None:
    config = Config()
    config.ipv6.enabled = False
    assert not set(IPV6_DETECTORS) & _types(config)
    assert not set(IPV6_DETECTORS) & _types(config, ["ndp_spoofing", "rogue_ra", "rogue_dhcpv6"])


def test_each_can_be_disabled() -> None:
    config = Config()
    config.ipv6.ndp_spoofing.enabled = False
    config.ipv6.rogue_ra.enabled = False
    assert _types(config) & set(IPV6_DETECTORS) == {RogueDHCPv6Detector}


def test_detectors_flag_selects_them() -> None:
    assert _types(Config(), ["rogue_ra"]) == {RogueRADetector}


def test_settings_are_passed_through() -> None:
    config = Config()
    config.ipv6.rogue_ra.trusted_routers = ["fe80::1"]
    config.ipv6.rogue_ra.ra_flood_max = 7
    config.ipv6.ndp_spoofing.max_addresses_per_mac = 3
    config.ipv6.rogue_dhcpv6.learn_trusted_server = False
    built = {type(d): d for d in build_detectors(config)}
    assert built[RogueRADetector].trusted_routers == frozenset({"fe80::1"})  # type: ignore[attr-defined]
    assert built[RogueRADetector].ra_flood_max == 7  # type: ignore[attr-defined]
    assert built[NDPSpoofingDetector].max_addresses_per_mac == 3  # type: ignore[attr-defined]
    assert built[RogueDHCPv6Detector].learn_trusted_server is False  # type: ignore[attr-defined]


def test_engine_stores_a_rogue_ra_event(in_memory_db: Database) -> None:
    config = Config()
    config.ipv6.rogue_ra.trusted_routers = ["fe80::1"]
    engine = DetectionEngine(in_memory_db, build_detectors(config, ["rogue_ra"]))
    engine.handle_packet(
        PacketInfo(
            timestamp=1000.0, src_ip="fe80::666", dst_ip="ff02::1", protocol="ICMPv6", icmp_type=134,
            ip_version=6, src_mac="02:00:00:00:06:66", ra_router_lifetime=0,
        )
    )
    assert [(e.event_type, e.source_ip) for e in in_memory_db.get_events()] == [("ROGUE_RA", "fe80::666")]
