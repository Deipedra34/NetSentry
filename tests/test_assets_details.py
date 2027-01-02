"""Roles, services, OS hints and names (src/assets/inventory.py)."""

from __future__ import annotations

from typing import Any

from src.assets import store
from src.database import Database
from src.packet_info import PacketInfo
from tests.assets_helpers import ALICE, BOB, ROUTER, START, Lab, packet


def test_dhcp_server_role() -> None:
    lab = Lab()
    lab.see(packet(ROUTER, "192.0.2.1", src_port=67, dhcp_message_type="OFFER"))
    lab.see(packet(ALICE, "0.0.0.0", src_port=68, dhcp_message_type="REQUEST"))
    lab.see(packet(BOB, "192.0.2.3", src_port=68, dhcp_message_type="ACK"))
    assert lab.asset(ROUTER).roles == ["dhcp_server"]
    assert lab.asset(ALICE).roles == [] and lab.asset(BOB).roles == []


def test_dns_server_role() -> None:
    lab = Lab()
    lab.see(packet(ROUTER, "192.0.2.1", src_port=53, dns_is_response=True))
    lab.see(packet(ALICE, "192.0.2.10", src_port=53, dns_is_response=False))
    lab.see(packet(BOB, "192.0.2.11", src_port=5353, dns_is_response=True))
    assert lab.asset(ROUTER).roles == ["dns_server"]
    assert lab.asset(ALICE).roles == [] and lab.asset(BOB).roles == []


def test_answers_from_the_internet_do_not_make_the_router_a_dns_server() -> None:
    lab = Lab()
    lab.see(packet(ROUTER, "203.0.113.53", src_port=53, dns_is_response=True))
    assert lab.asset(ROUTER).roles == []


def test_roles_add_up_and_stay() -> None:
    lab = Lab()
    lab.see(
        packet(ROUTER, "192.0.2.1", src_port=53, dns_is_response=True),
        packet(ROUTER, "192.0.2.1", src_port=67, dhcp_message_type="ACK"),
        packet(ROUTER, "fe80::1", protocol="ICMPv6", icmp_type=134),
        packet(ROUTER, "203.0.113.9"),
    )
    assert lab.asset(ROUTER).roles == ["gateway", "dhcp_server", "dns_server"]


def syn_ack(mac: str, ip: str, port: int, **fields: Any) -> PacketInfo:
    return packet(mac, ip, protocol="TCP", tcp_flags="SA", src_port=port, **fields)


def test_accepted_connections_are_services() -> None:
    lab = Lab()
    lab.see(syn_ack(ALICE, "192.0.2.10", 22, at=1), syn_ack(ALICE, "192.0.2.10", 22, at=7))
    lab.see(syn_ack(ALICE, "2001:db8:1::10", 443, at=2))
    services = lab.asset(ALICE).services
    assert {key: service.count for key, service in services.items()} == {("tcp", 22): 2, ("tcp", 443): 1}
    assert services[("tcp", 22)].first_seen == START + 1 and services[("tcp", 22)].last_seen == START + 7


def test_other_packets_and_remote_servers_are_not_services() -> None:
    lab = Lab()
    for flags in ("S", "A", "PA", "RA"):
        lab.see(packet(ALICE, "192.0.2.10", protocol="TCP", tcp_flags=flags, src_port=80))
    lab.see(syn_ack(ROUTER, "203.0.113.80", 443))
    assert not lab.asset(ALICE).services and not lab.asset(ROUTER).services


def test_the_number_of_services_is_capped() -> None:
    lab = Lab(max_services_per_asset=5)
    lab.see(*(syn_ack(ALICE, "192.0.2.10", port) for port in range(1, 100)), syn_ack(ALICE, "192.0.2.10", 3))
    assert sorted(port for _, port in lab.asset(ALICE).services) == [1, 2, 3, 4, 5]
    assert lab.asset(ALICE).services[("tcp", 3)].count == 2


def test_services_are_flushed() -> None:
    lab = Lab()
    lab.see(syn_ack(ALICE, "192.0.2.10", 22))
    with Database(":memory:") as database:
        lab.inventory.flush(database)
        lab.see(syn_ack(ALICE, "192.0.2.10", 22, at=5))
        lab.inventory.flush(database)
        with database.transaction() as conn:
            assert store.load_assets(conn) == [lab.asset(ALICE)]


LINUX = {"ttl": 64, "tcp_options": ("mss", "sok", "ts", "nop", "ws")}


def syn(mac: str, ip: str, window: int, **fields: Any) -> PacketInfo:
    return packet(mac, ip, protocol="TCP", tcp_flags="S", tcp_window=window, **fields)


def test_os_hint_keeps_the_best_guess() -> None:
    lab = Lab()
    lab.see(syn(ALICE, "192.0.2.10", 1024, ttl=255, tcp_options=("mss",)))
    assert (lab.asset(ALICE).os_hint, lab.asset(ALICE).os_signature) == (None, "ttl=255 window=1024 options=mss")
    lab.see(syn(ALICE, "192.0.2.10", 500, **LINUX))
    assert (lab.asset(ALICE).os_hint, lab.asset(ALICE).os_confidence) == ("Linux or Android", "low")
    lab.see(syn(ALICE, "192.0.2.10", 64240, **LINUX))
    assert lab.asset(ALICE).os_confidence == "medium"
    lab.see(syn(ALICE, "192.0.2.10", 1024, ttl=64, tcp_options=()))
    assert (lab.asset(ALICE).os_hint, lab.asset(ALICE).os_confidence) == ("Linux or Android", "medium")


def test_no_os_hint_from_others_or_when_turned_off() -> None:
    lab = Lab()
    lab.see(syn(ROUTER, "203.0.113.5", 64240, **LINUX), syn(ALICE, "192.0.2.10", 64240))
    lab.see(syn_ack(BOB, "192.0.2.11", 22, tcp_window=64240, **LINUX))
    assert [lab.asset(mac).os_signature for mac in (ROUTER, ALICE, BOB)] == [None, None, None]
    off = Lab(os_hints=False)
    off.see(syn(ALICE, "192.0.2.10", 64240, **LINUX))
    assert off.asset(ALICE).os_signature is None


def dhcp(mac: str, hostname: str, **fields: Any) -> PacketInfo:
    values = {"dhcp_chaddr": mac, "dhcp_vendor_class": "MSFT 5.0", **fields}
    return packet(mac, "0.0.0.0", src_port=68, dhcp_message_type="REQUEST", dhcp_hostname=hostname, **values)


def test_names_are_only_collected_when_asked() -> None:
    off, on = Lab(), Lab(collect_hostnames=True)
    for lab in (off, on):
        lab.see(dhcp(ALICE, "alices-laptop"))
    assert (off.asset(ALICE).hostname, off.asset(ALICE).vendor_class) == (None, None)
    assert (on.asset(ALICE).hostname, on.asset(ALICE).vendor_class) == ("alices-laptop", "MSFT 5.0")


def test_hostile_names_are_cleaned() -> None:
    lab = Lab(collect_hostnames=True)
    lab.see(dhcp(ALICE, "a\x00b\x1b[31m\r\nX-Evil: 1\u202e [GeoIP: Nowhere]" + "z" * 200))
    name = lab.asset(ALICE).hostname
    assert name is not None and name.startswith("a b (31m X-Evil: 1 (GeoIP: Nowhere)z") and len(name) == 64
    lab.see(dhcp(ALICE, "\x00\x01"))
    assert lab.asset(ALICE).hostname == name


def test_a_device_can_not_name_another() -> None:
    lab = Lab(collect_hostnames=True)
    lab.see(packet(BOB), dhcp(ALICE, "evil", dhcp_chaddr=BOB))
    assert lab.asset(BOB).hostname is None and lab.asset(ALICE).hostname is None
