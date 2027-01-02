"""Segments and local networks (src/assets/networks.py)."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

import pytest

from src.assets import networks
from src.assets.networks import InterfaceNetworks, LocalNetworks, segment_name
from src.packet_info import InterfaceInfo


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


def interfaces(configured: List[str], known: Dict[Optional[str], InterfaceInfo]) -> InterfaceNetworks:
    return InterfaceNetworks(configured, lambda name: known.get(name, InterfaceInfo(name or "default")))


def test_an_interface_uses_its_own_networks() -> None:
    table = interfaces([], {"eth0": InterfaceInfo("eth0", ("192.0.2.0/24", "fe80::/64"))})
    name, local = table.get("eth0")
    assert name == "eth0" and local.contains("192.0.2.5") and not local.contains("10.0.0.5")


def test_configured_networks_win() -> None:
    table = interfaces(["10.0.0.0/8"], {"eth0": InterfaceInfo("eth0", ("192.0.2.0/24",))})
    _, local = table.get("eth0")
    assert local.contains("10.1.2.3") and not local.contains("192.0.2.5")
    assert table.get("eth1")[1].contains("10.1.2.3")


def test_default_interface_gets_its_real_name() -> None:
    assert interfaces([], {None: InterfaceInfo("en0", ("192.0.2.0/24",))}).get(None)[0] == "en0"


@pytest.mark.parametrize("networks_", [(), ("fe80::/64",)])
def test_unknown_networks_turn_the_interface_off_with_one_warning(
    networks_: Tuple[str, ...], caplog: pytest.LogCaptureFixture
) -> None:
    table = interfaces([], {"eth0": InterfaceInfo("eth0", networks_)})
    for _ in range(3):
        _, local = table.get("eth0")
        assert not local
    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1 and "assets.local_networks" in warnings[0].getMessage()
