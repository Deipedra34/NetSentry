"""Actor keys and event destinations (src/incidents/actors.py)."""

from __future__ import annotations

import pytest

from src.incidents.actors import actor_key, describe, destination, host_of, source_key


@pytest.mark.parametrize(
    "source, key",
    [
        ("192.0.2.7", "ip:192.0.2.7"),
        ("2a00:1450:4001:1::5", "net:2a00:1450:4001:1::/64"),
        ("fe80::1", "ip:fe80::1"),
        ("2a00:1450:4001:1::/64", "net:2a00:1450:4001:1::/64"),
        ("not an address", "unknown"),
        ("<script>alert(1)</script>", "unknown"),
        ("10.0.0.0/33", "unknown"),
    ],
)
def test_source_keys(source: str, key: str) -> None:
    assert source_key(source) == key


def test_ipv6_prefix_length_is_used() -> None:
    assert source_key("2a00:1450:4001:1::5", 48) == "net:2a00:1450:4001::/48"
    assert source_key("2a00:1450:4001:1::5", 128) == "ip:2a00:1450:4001:1::5"


def test_dhcp_starvation_uses_the_sending_mac() -> None:
    details = ("DHCP starvation: 60 distinct client MACs from AA:BB:CC:00:11:22 in 60s (threshold: 50); "
               "recent client MACs: ['de:ad:be:ef:00:01']")
    assert actor_key("DHCP_STARVATION", "0.0.0.0", details) == "mac:aa:bb:cc:00:11:22"


def test_rogue_dhcp_uses_the_server_mac() -> None:
    details = ("Rogue DHCP server 10.0.0.9 offered (trusted: 10.0.0.1); "
               "client 02:00:00:00:00:01, server MAC 02:00:00:00:00:09")
    assert actor_key("ROGUE_DHCP_SERVER", "10.0.0.9", details) == "mac:02:00:00:00:00:09"


@pytest.mark.parametrize(
    "details",
    [
        "Unsolicited override Neighbor Advertisement rebinds fe80::1 from MAC 02:00:00:00:00:01 to 02:00:00:00:00:66",
        "fe80::1 changed MAC 4 times in 60s (threshold: 3); now 02:00:00:00:00:66, was 02:00:00:00:00:01",
        "MAC 02:00:00:00:00:66 claimed 40 IPv6 addresses in 60s (threshold: 32); recent: fe80::1",
    ],
)
def test_ndp_spoofing_uses_the_claiming_mac(details: str) -> None:
    assert actor_key("NDP_SPOOF", "fe80::1", details) == "mac:02:00:00:00:00:66"


def test_rogue_ra_and_dhcpv6_use_the_mac() -> None:
    ra = "Router Advertisement from untrusted router fe80::9 (MAC 02:00:00:00:00:09); trusted: none"
    assert actor_key("ROGUE_RA", "fe80::9", ra) == "mac:02:00:00:00:00:09"
    v6 = "Rogue DHCPv6 server fe80::9 (MAC 02:00:00:00:00:09) advertised (trusted: fe80::1)"
    assert actor_key("ROGUE_DHCPV6_SERVER", "fe80::9", v6) == "mac:02:00:00:00:00:09"


def test_link_layer_events_without_a_mac_fall_back_to_the_source() -> None:
    assert actor_key("ROGUE_RA", "fe80::9", "Router Advertisement (MAC unknown)") == "ip:fe80::9"
    assert actor_key("RA_FLOOD", "fe80::9", "Router Advertisement flood") == "ip:fe80::9"


def test_floods_are_keyed_by_their_target() -> None:
    details = "500 SYN packets within 5s (~100.0 SYN/s, threshold: 100) (target 198.51.100.1)"
    assert actor_key("SYN_FLOOD", "203.0.113.5", details) == "victim:198.51.100.1"
    icmp = "ICMP flood: 100 echo requests in 10s (~10.0/s, threshold: 100) (target 2001:db8::1)"
    assert actor_key("ICMP_FLOOD", "203.0.113.5", icmp) == "victim:2001:db8::1"


def test_floods_without_a_target_use_the_source_prefix() -> None:
    assert actor_key("SYN_FLOOD", "2a00:1450:4001:1::5", "500 SYN packets") == "net:2a00:1450:4001:1::/64"
    assert actor_key("SYN_FLOOD", "203.0.113.5", "x (target not-an-ip)") == "ip:203.0.113.5"


def test_plugin_text_never_selects_a_key() -> None:
    # only built-in types read their details; a plugin can't pick a victim
    assert actor_key("plugin_x_hit", "192.0.2.1", "(target 10.0.0.1) server MAC 02:00:00:00:00:01") == "ip:192.0.2.1"


@pytest.mark.parametrize(
    "event_type, details, expected",
    [
        ("BRUTE_FORCE", "SSH brute force: 30 attempts to 10.0.0.5:22 in 60s", "10.0.0.5"),
        ("BRUTE_FORCE", "SSH brute force: 30 attempts to [2001:db8::5]:22 in 60s", "2001:db8::5"),
        ("BEACONING", "Beaconing: 10.0.0.7 -> 203.0.113.9:443 every ~60s", "203.0.113.9"),
        ("SYN_FLOOD", "n SYN (target 10.0.0.1)", "10.0.0.1"),
        ("BRUTE_FORCE", "SSH brute force: 30 attempts across 5 targets", None),
        ("PORT_SCAN", "20 distinct ports contacted (target 10.0.0.1)", None),
        ("plugin_x_hit", "attempts to 10.0.0.1:22", None),
    ],
)
def test_destinations(event_type: str, details: str, expected: object) -> None:
    assert destination(event_type, details) == expected


def test_helpers() -> None:
    assert host_of("ip:10.0.0.1") == "10.0.0.1"
    assert host_of("net:2001:db8::/64") is None
    assert describe("ip:10.0.0.1") == "host 10.0.0.1"
    assert describe("victim:10.0.0.1") == "flood target 10.0.0.1"
    assert describe("unknown") == "unknown actor"
    assert describe("weird:") == "unknown actor"
