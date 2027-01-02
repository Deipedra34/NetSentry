"""Segments and local networks (src/assets/networks.py)."""

from __future__ import annotations

import pytest

from src.assets import networks
from src.assets.networks import LocalNetworks, segment_name


@pytest.mark.parametrize("ip, local", [
    ("192.168.1.20", True),
    ("192.168.2.20", False),  # private, but not on this segment
    ("10.0.0.5", False),
    ("203.0.113.9", False),
    ("192.168.1.0", False),
    ("192.168.1.255", False),
    ("2001:db8:1::42", True),
    ("2001:DB8:1:0::42", True),
    ("2001:db8:2::42", False),
    ("fe80::1", True),
    ("fe80::1%eth0", True),
    ("ff02::1", False),
    ("224.0.0.251", False),
    ("0.0.0.0", False),
    ("::", False),
    ("127.0.0.1", False),
    ("not an address", False),
    ("", False),
])
def test_contains(ip: str, local: bool) -> None:
    segment = LocalNetworks(["192.168.1.0/24", "2001:db8:1::/64"])
    assert segment.contains(ip) is local
    assert segment.contains(ip) is local  # the remembered answer


def test_point_to_point_networks_have_no_broadcast_address() -> None:
    assert LocalNetworks(["192.0.2.0/31"]).contains("192.0.2.0")
    assert LocalNetworks(["192.0.2.1/32"]).contains("192.0.2.1")


def test_without_networks_it_is_false() -> None:
    assert not LocalNetworks([])
    assert not LocalNetworks(["nonsense"])
    assert LocalNetworks(["192.0.2.0/24"])


def test_remembered_answers_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(networks, "_CACHE_SIZE", 10)
    segment = LocalNetworks(["192.0.2.0/24"])
    for last in range(1, 100):
        assert segment.contains(f"192.0.2.{last}")
        assert len(segment._answers) <= 10


def test_segment_names() -> None:
    assert segment_name("eth0") == "eth0"
    assert segment_name("eth0", 20) == "eth0.20"
