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
