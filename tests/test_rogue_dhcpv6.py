"""RogueDHCPv6Detector on synthetic DHCPv6 server messages."""

from __future__ import annotations

from typing import Optional

from src.ipv6_detectors import RogueDHCPv6Detector
from src.packet_info import PacketInfo

SERVER = "fe80::53"
DUID = "000100012a3b4c5d020000000053"
ROGUE = "fe80::666"
ROGUE_DUID = "00030001020000000666"


def reply(
    timestamp: float,
    src_ip: str = SERVER,
    duid: Optional[str] = DUID,
    message_type: str = "ADVERTISE",
) -> PacketInfo:
    return PacketInfo(
        timestamp=timestamp, src_ip=src_ip, dst_ip="fe80::100", protocol="UDP", src_port=547, dst_port=546,
        ip_version=6, src_mac="02:00:00:00:00:53", dhcpv6_message_type=message_type, dhcpv6_server_id=duid,
    )


def test_trusted_server_by_address_is_quiet() -> None:
    detector = RogueDHCPv6Detector(trusted_servers=[SERVER])
    assert detector.process_packet(reply(1.0)) == []


def test_trusted_server_by_duid_is_quiet() -> None:
    detector = RogueDHCPv6Detector(trusted_servers=["00:01:00:01:2a:3b:4c:5d:02:00:00:00:00:53"])
    assert detector.process_packet(reply(1.0, src_ip="fe80::54", message_type="REPLY")) == []


def test_untrusted_server_is_flagged() -> None:
    detector = RogueDHCPv6Detector(trusted_servers=[SERVER])
    events = detector.process_packet(reply(1.0, ROGUE, ROGUE_DUID))
    assert [event.event_type for event in events] == ["ROGUE_DHCPV6_SERVER"]
    assert events[0].source_ip == ROGUE
    assert ROGUE_DUID in events[0].details and "trusted: fe80::53" in events[0].details


def test_client_messages_are_ignored() -> None:
    detector = RogueDHCPv6Detector(trusted_servers=[SERVER])
    for message_type in ("SOLICIT", "REQUEST", "RENEW", "INFORMATION-REQUEST"):
        assert detector.process_packet(reply(1.0, ROGUE, message_type=message_type)) == []
    assert detector.process_packet(PacketInfo(timestamp=1.0, src_ip=ROGUE, protocol="UDP")) == []


def test_first_server_is_learned_by_duid() -> None:
    detector = RogueDHCPv6Detector(learning_seconds=60)
    assert detector.process_packet(reply(1.0)) == []
    assert detector.learned_server == DUID
    assert detector.process_packet(reply(2.0, src_ip="fe80::54")) == []
    events = detector.process_packet(reply(3.0, ROGUE, ROGUE_DUID))
    assert len(events) == 1 and f"{DUID} (learned)" in events[0].details


def test_server_without_duid_is_learned_by_address() -> None:
    detector = RogueDHCPv6Detector()
    detector.process_packet(reply(1.0, duid=None))
    assert detector.learned_server == SERVER
    assert detector.process_packet(reply(2.0, duid=None)) == []


def test_multiple_servers_without_trust() -> None:
    detector = RogueDHCPv6Detector(learn_trusted_server=False)
    assert detector.process_packet(reply(1.0)) == []
    events = detector.process_packet(reply(2.0, ROGUE, ROGUE_DUID))
    assert len(events) == 1 and "Multiple DHCPv6 servers" in events[0].details


def test_multiple_servers_window_expires() -> None:
    detector = RogueDHCPv6Detector(learn_trusted_server=False, server_window_seconds=10)
    detector.process_packet(reply(1.0))
    assert detector.process_packet(reply(50.0, ROGUE, ROGUE_DUID)) == []


def test_multiple_servers_check_can_be_disabled() -> None:
    detector = RogueDHCPv6Detector(learn_trusted_server=False, alert_on_multiple_servers=False)
    detector.process_packet(reply(1.0))
    assert detector.process_packet(reply(2.0, ROGUE, ROGUE_DUID)) == []


def test_cooldown_is_per_server() -> None:
    detector = RogueDHCPv6Detector(trusted_servers=[SERVER], cooldown=60)
    assert detector.process_packet(reply(1.0, ROGUE, ROGUE_DUID))
    assert detector.process_packet(reply(2.0, ROGUE, ROGUE_DUID)) == []
    assert detector.process_packet(reply(70.0, ROGUE, ROGUE_DUID))


def test_whitelisted_server_is_quiet() -> None:
    detector = RogueDHCPv6Detector(trusted_servers=[SERVER], whitelist=[ROGUE])
    assert detector.process_packet(reply(1.0, ROGUE, ROGUE_DUID)) == []
