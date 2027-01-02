"""Roles, services, OS hints and names (src/assets/inventory.py)."""

from __future__ import annotations

from tests.assets_helpers import ALICE, BOB, ROUTER, Lab, packet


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
