"""Manual block validation for IPv6 targets: the /48 limit, zone IDs, and
the never-block rules for addresses and prefixes. Synthetic addresses
only; nothing is blocked."""

from __future__ import annotations

import ipaddress

import pytest

from src.block_management import BlockRefused, ProtectedAddresses, check_blockable, parse_target, target_text

OWN = ProtectedAddresses.from_strings(["2606:4700:aaaa::5"], ["2606:4700:bbbb::1"])


@pytest.mark.parametrize(
    "value, expected",
    [
        ("2606:4700::1", "2606:4700::1"),
        ("2606:4700:0000:0000::0001", "2606:4700::1"),
        ("2606:4700:10::/48", "2606:4700:10::/48"),
        ("2606:4700:10:20::/64", "2606:4700:10:20::/64"),
        ("2606:4700::1/128", "2606:4700::1"),
    ],
)
def test_ipv6_targets_are_normalized(value: str, expected: str) -> None:
    assert target_text(parse_target(value)) == expected


def test_47_is_too_wide() -> None:
    with pytest.raises(BlockRefused) as refused:
        parse_target("2606:4700::/47")
    assert refused.value.rule == "range_too_large"


@pytest.mark.parametrize("value", ["fe80::1%eth0", "fe80::1%25eth0", "2606:4700::1%1", "[2606:4700::1]"])
def test_zone_ids_and_brackets_are_refused(value: str) -> None:
    with pytest.raises(BlockRefused) as refused:
        parse_target(value)
    assert refused.value.rule == "invalid"


@pytest.mark.parametrize(
    "value, rule",
    [
        ("::1", "loopback"),
        ("::", "unspecified"),
        ("ff02::1", "multicast"),
        ("fe80::1", "link-local"),
        ("fd12:3456::1", None),
        ("2001:db8::1", None),
        ("2606:4700:aaaa::/48", "own_address"),
        ("2606:4700:bbbb::1", "gateway"),
        ("2606:4700:cccc::/48", "requester"),
        ("2606:4700:dddd::/48", "whitelist"),
    ],
)
def test_never_blocked_ipv6_targets(value: str, rule: str) -> None:
    with pytest.raises(BlockRefused) as refused:
        check_blockable(
            parse_target(value),
            whitelist=[parse_target("2606:4700:dddd:1::/64")],
            protected=OWN,
            requester_ip="2606:4700:cccc::42",
        )
    if rule is not None:
        assert refused.value.rule == rule


def test_ipv4_rules_never_refuse_an_ipv6_target() -> None:
    check_blockable(
        parse_target("2606:4700:eeee::/48"),
        whitelist=[ipaddress.ip_network("0.0.0.0/1")],
        protected=ProtectedAddresses.from_strings(["45.33.12.9"], ["45.33.12.1"]),
        requester_ip="45.33.12.10",
    )


def test_ipv4_mapped_requester_protects_its_ipv4_range() -> None:
    with pytest.raises(BlockRefused) as refused:
        check_blockable(parse_target("45.33.0.0/16"), requester_ip="::ffff:45.33.12.10")
    assert refused.value.rule == "requester"
