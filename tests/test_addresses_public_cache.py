"""is_public_address keeps its answers in a bounded cache: the answers
must be exactly the uncached ones, and the cache must never grow past its
size."""

from __future__ import annotations

import ipaddress
import random

from src import addresses
from src.addresses import PUBLIC_CACHE_SIZE, is_public_address, parse_address

SPECIAL = [
    "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.0.0.9", "192.0.2.1",
    "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.51.100.7", "203.0.113.9", "224.0.0.251", "239.255.255.250",
    "240.0.0.1", "255.255.255.255", "1.1.1.1", "8.8.8.8", "::", "::1", "fe80::1", "fc00::1", "fd12::1",
    "ff02::1", "ff0e::1", "2001:db8::1", "2001::1", "2002::1", "64:ff9b::1", "::ffff:8.8.8.8",
    "::ffff:10.0.0.1", "2606:4700::1111", "2a00:1450::1", "fe80::1%eth0", "not an address", "", "999.1.1.1",
]


def reference(value: object) -> bool:
    """The uncached definition."""
    address = parse_address(value)
    return address is not None and address.is_global and not address.is_multicast


def sample(count: int) -> list:
    rng = random.Random(7)  # nosec B311 - test data
    values: list = []
    for _ in range(count):
        if rng.random() < 0.5:
            values.append(str(ipaddress.IPv4Address(rng.getrandbits(32))))
        else:
            values.append(str(ipaddress.IPv6Address(rng.getrandbits(128) if rng.random() < 0.5
                                                    else (0x2000 << 112) | rng.getrandbits(100))))
    return values


def test_cached_answers_equal_the_uncached_definition() -> None:
    values = SPECIAL + sample(5_000)
    objects = [ipaddress.ip_address(v) for v in values if parse_address(v) is not None and "%" not in v]
    for value in values + objects + values:  # the second pass is answered from the cache
        assert is_public_address(value) is reference(value), value


def test_the_cache_stays_bounded() -> None:
    for value in sample(PUBLIC_CACHE_SIZE * 2):
        is_public_address(value)
    assert addresses._is_public.cache_info().currsize <= PUBLIC_CACHE_SIZE
