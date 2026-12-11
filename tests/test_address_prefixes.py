"""Tests for src/addresses.py: prefix aggregation, endpoint and file name
formatting, and network parsing and matching."""

from __future__ import annotations

import ipaddress

import pytest

from src.addresses import (
    aggregation_key,
    aggregation_prefix,
    filename_safe,
    format_endpoint,
    in_networks,
    parse_network,
    parse_networks,
)


def test_aggregation_prefix_defaults_to_64() -> None:
    assert aggregation_prefix("2606:4700:1:2:aaaa::9") == ipaddress.ip_network("2606:4700:1:2::/64")


@pytest.mark.parametrize(
    ("length", "expected"),
    [(48, "2606:4700:1::/48"), (56, "2606:4700:1::/56"), (64, "2606:4700:1:2::/64"), (128, "2606:4700:1:2::9/128")],
)
def test_aggregation_prefix_lengths(length: int, expected: str) -> None:
    assert aggregation_prefix("2606:4700:1:2::9", length) == ipaddress.ip_network(expected)


def test_aggregation_prefix_is_none_for_ipv4_and_garbage() -> None:
    assert aggregation_prefix("10.0.0.1") is None
    assert aggregation_prefix("::ffff:10.0.0.1") is None
    assert aggregation_prefix("nope") is None


def test_aggregation_key_groups_one_64() -> None:
    keys = {aggregation_key(f"2606:4700:1:2::{i:x}") for i in range(1, 500)}
    assert keys == {"2606:4700:1:2::/64"}


def test_aggregation_key_separates_different_64s() -> None:
    assert aggregation_key("2606:4700:1:2::1") != aggregation_key("2606:4700:1:3::1")


def test_aggregation_key_keeps_ipv4_unchanged() -> None:
    for ip in ("10.0.0.1", "45.33.1.1", "0.0.0.0", "not-an-ip"):
        assert aggregation_key(ip) == ip


def test_aggregation_key_unmaps_ipv4_mapped_sources() -> None:
    assert aggregation_key("::ffff:45.33.1.1") == "45.33.1.1"


def test_aggregation_key_keeps_non_public_ipv6_individual() -> None:
    assert aggregation_key("fe80::1%eth0") == "fe80::1"
    assert aggregation_key("fd00::5") == "fd00::5"


def test_aggregation_key_128_turns_aggregation_off() -> None:
    assert aggregation_key("2606:4700:1:2::9", 128) == "2606:4700:1:2::9"


def test_aggregation_key_canonicalizes() -> None:
    assert aggregation_key("2606:4700:0001:0002:0000:0000:0000:0009", 128) == "2606:4700:1:2::9"


@pytest.mark.parametrize(
    ("address", "port", "expected"),
    [
        ("10.0.0.5", 22, "10.0.0.5:22"),
        ("2001:db8::5", 22, "[2001:db8::5]:22"),
        ("2001:DB8:0::5", 443, "[2001:db8::5]:443"),
        ("::ffff:10.0.0.5", 22, "10.0.0.5:22"),
        ("2001:db8::5", None, "2001:db8::5"),
        ("10.0.0.5", None, "10.0.0.5"),
    ],
)
def test_format_endpoint(address: str, port: object, expected: str) -> None:
    assert format_endpoint(address, port) == expected  # type: ignore[arg-type]


def test_bracketed_endpoint_splits_back_unambiguously() -> None:
    text = format_endpoint("2001:db8::5", 8080)
    host, _, port = text.rpartition(":")
    assert ipaddress.ip_address(host.strip("[]")) == ipaddress.ip_address("2001:db8::5")
    assert port == "8080"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2001:db8::1", "2001-db8--1"),
        ("2001:db8:1::", "2001-db8-1--"),
        ("2001:DB8:0:0::1", "2001-db8--1"),
        ("fe80::1%eth0", "fe80--1"),
        ("10.0.0.1", "10.0.0.1"),
    ],
)
def test_filename_safe(value: str, expected: str) -> None:
    assert filename_safe(value) == expected
    assert ":" not in filename_safe(value)


def test_filename_safe_never_merges_different_addresses() -> None:
    samples = ["2001:db8::1", "2001:db8:1::", "2001:db8::1:0", "2001:db8:0:1::", "2001:db8::10"]
    assert len({filename_safe(sample) for sample in samples}) == len(samples)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("10.0.0.5", "10.0.0.5/32"),
        ("10.0.0.5/24", "10.0.0.0/24"),
        ("2001:db8::1", "2001:db8::1/128"),
        ("2001:db8::/32", "2001:db8::/32"),
        ("2001:DB8:0::5/64", "2001:db8::/64"),
        ("fe80::1%eth0", "fe80::1/128"),
        ("fe80::1%eth0/64", "fe80::/64"),
        ("::ffff:10.0.0.0/104", "10.0.0.0/8"),
        ("::ffff:10.0.0.7", "10.0.0.7/32"),
    ],
)
def test_parse_network(value: str, expected: str) -> None:
    assert parse_network(value) == ipaddress.ip_network(expected)


@pytest.mark.parametrize("value", ["", "x", "10.0.0.0/33", "2001:db8::/129", "fe80::1%eth0/abc", None, True])
def test_parse_network_rejects_garbage(value: object) -> None:
    assert parse_network(value) is None


def test_parse_networks_skips_invalid_entries(caplog: pytest.LogCaptureFixture) -> None:
    networks = parse_networks(["10.0.0.0/8", "bogus", "2001:db8::/32"], "whitelist")
    assert networks == [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("2001:db8::/32")]
    assert "bogus" in caplog.text and "whitelist" in caplog.text


def test_in_networks_compares_like_with_like() -> None:
    networks = parse_networks(["10.0.0.0/8", "2606:4700::/32", "::/0"])
    assert in_networks("10.1.2.3", networks)
    assert in_networks("2606:4700::1", networks)
    # "::/0" covers every IPv6 address, but never an IPv4 one
    assert not in_networks("45.33.1.1", parse_networks(["::/0"]))
    # and an IPv4 range never covers an IPv6 address
    assert not in_networks("2606:4700::1", parse_networks(["0.0.0.0/0"]))


def test_in_networks_matches_ipv4_mapped_sources_as_ipv4() -> None:
    assert in_networks("::ffff:10.0.0.5", parse_networks(["10.0.0.0/24"]))


def test_in_networks_handles_canonical_variants_and_zones() -> None:
    networks = parse_networks(["2001:DB8:0:0::1", "fe80::/64"])
    assert in_networks("2001:db8::1", networks)
    assert in_networks("fe80::1%eth0", networks)
    assert not in_networks("garbage", networks)
    assert not in_networks("2001:db8::1", [])
