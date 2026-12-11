"""Tests for src/addresses.py: parsing, canonical form, zone IDs,
IPv4-mapped conversion and classification."""

from __future__ import annotations

import ipaddress

import pytest

from src import addresses
from src.addresses import (
    canonical,
    canonical_or_raw,
    classify,
    ip_version,
    is_private_address,
    is_public_address,
    parse_address,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("2001:DB8::1", "2001:db8::1"),
        ("  2606:4700::1111 ", "2606:4700::1111"),
        ("[2606:4700::1111]", "2606:4700::1111"),
        ("10.0.0.1", "10.0.0.1"),
        ("::", "::"),
        ("0:0:0:0:0:0:0:1", "::1"),
    ],
)
def test_canonical_form(value: str, expected: str) -> None:
    assert canonical(value) == expected


def test_compressed_and_expanded_forms_compare_equal() -> None:
    assert parse_address("2001:db8:0:0:1:0:0:1") == parse_address("2001:db8::1:0:0:1")
    assert canonical("2001:db8:0:0:1:0:0:1") == canonical("2001:DB8:0:0:1::1")


@pytest.mark.parametrize("value", ["fe80::1%eth0", "fe80::1%12", "[fe80::1%en0]"])
def test_zone_ids_are_stripped(value: str) -> None:
    address = parse_address(value)
    assert address == ipaddress.IPv6Address("fe80::1")
    assert canonical(value) == "fe80::1"
    assert "%" not in str(address)


@pytest.mark.parametrize(
    "value", ["::ffff:192.0.2.7", "::FFFF:c000:207", "0:0:0:0:0:ffff:192.0.2.7"]
)
def test_ipv4_mapped_addresses_become_ipv4(value: str) -> None:
    assert parse_address(value) == ipaddress.IPv4Address("192.0.2.7")
    assert canonical(value) == "192.0.2.7"
    assert ip_version(value) == 4


def test_ipaddress_objects_are_accepted() -> None:
    assert canonical(ipaddress.ip_address("2001:db8::1")) == "2001:db8::1"
    assert canonical(ipaddress.ip_address("::ffff:10.0.0.1")) == "10.0.0.1"


@pytest.mark.parametrize(
    "value",
    ["", "   ", "not-an-ip", "2001:db8::1::1", "10.0.0.256", "10.0.0.0/24", "fe80::1%", None, True, 42.5, "gggg::1"],
)
def test_invalid_input_never_raises(value: object) -> None:
    assert parse_address(value) is None
    assert canonical(value) is None
    assert ip_version(value) is None
    assert classify(value) == addresses.INVALID


def test_canonical_or_raw_keeps_non_addresses() -> None:
    assert canonical_or_raw(" 2001:DB8::1 ") == "2001:db8::1"
    assert canonical_or_raw(" 00:01:00:01:aa ") == "00:01:00:01:aa"
    assert canonical_or_raw(None) == ""


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2606:4700::1111", addresses.GLOBAL),
        ("8.8.8.8", addresses.GLOBAL),
        ("fe80::1", addresses.LINK_LOCAL),
        ("febf:ffff::1", addresses.LINK_LOCAL),
        ("169.254.1.1", addresses.LINK_LOCAL),
        ("fc00::1", addresses.UNIQUE_LOCAL),
        ("fd12:3456::1", addresses.UNIQUE_LOCAL),
        ("::1", addresses.LOOPBACK),
        ("127.0.0.1", addresses.LOOPBACK),
        ("ff02::1", addresses.MULTICAST),
        ("ff0e::1", addresses.MULTICAST),
        ("224.0.0.1", addresses.MULTICAST),
        ("::", addresses.UNSPECIFIED),
        ("0.0.0.0", addresses.UNSPECIFIED),
        ("2001:db8::1", addresses.DOCUMENTATION),
        ("3fff::1", addresses.DOCUMENTATION),
        ("192.0.2.1", addresses.DOCUMENTATION),
        ("::ffff:8.8.8.8", addresses.IPV4_MAPPED),
        ("10.1.2.3", addresses.PRIVATE),
        ("192.168.1.1", addresses.PRIVATE),
        ("100.64.0.1", addresses.RESERVED),
        ("2001::1", addresses.RESERVED),
    ],
)
def test_classification_of_every_range(value: str, expected: str) -> None:
    assert classify(value) == expected


@pytest.mark.parametrize(
    "value",
    ["fe80::1", "fc00::1", "fd00::5", "::1", "::", "ff02::1", "ff0e::1", "2001:db8::1", "::ffff:10.0.0.1"],
)
def test_ipv6_private_addresses(value: str) -> None:
    assert is_private_address(value) is True
    assert is_public_address(value) is False


@pytest.mark.parametrize("value", ["2606:4700::1111", "2a00:1450:4001::200e", "::ffff:8.8.8.8"])
def test_ipv6_public_addresses(value: str) -> None:
    assert is_private_address(value) is False
    assert is_public_address(value) is True


@pytest.mark.parametrize(
    "value",
    [
        "10.0.0.1", "172.16.5.5", "192.168.1.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "100.64.0.1",
        "224.0.0.1", "255.255.255.255", "192.0.2.1", "198.51.100.1", "8.8.8.8", "45.33.1.1",
    ],
)
def test_ipv4_results_match_the_checks_they_replace(value: str) -> None:
    address = ipaddress.ip_address(value)
    # src/auto_block.py's old _is_private_or_local
    assert is_private_address(value) == (address.is_loopback or address.is_private or address.is_link_local)
    # src/threat_intel.py's old _is_lookup_candidate (and not detectors._is_internal)
    assert is_public_address(value) == (address.is_global and not address.is_multicast)


def test_invalid_input_is_private_and_not_public() -> None:
    assert is_private_address("garbage") is True
    assert is_public_address("garbage") is False
