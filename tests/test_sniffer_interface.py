"""interface_info() (src/sniffer.py), with made-up routing tables."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace
from typing import Any, List

import pytest

scapy_all = pytest.importorskip("scapy.all")

from src.sniffer import interface_info  # noqa: E402


def number(address: str) -> int:
    return int(ipaddress.IPv4Address(address))


class Interfaces(dict):  # type: ignore[type-arg]
    def dev_from_name(self, name: str) -> Any:
        return next(i for i in self.values() if i.name == name)


def use(monkeypatch: pytest.MonkeyPatch, routes: List[Any], routes6: List[Any], default: str = "eth0") -> None:
    device = SimpleNamespace(name=default, network_name=default)
    monkeypatch.setattr(scapy_all, "conf", SimpleNamespace(
        route=SimpleNamespace(routes=routes), route6=SimpleNamespace(routes=routes6),
        iface=device, ifaces=Interfaces({default: device}),
    ))


ROUTES = [
    (0, 0, "192.0.2.1", "eth0", "192.0.2.10", 1),
    (number("192.0.2.0"), number("255.255.255.0"), "0.0.0.0", "eth0", "192.0.2.10", 1),
    (number("192.0.2.10"), number("255.255.255.255"), "0.0.0.0", "eth0", "192.0.2.10", 1),
    # reached through a router, so not this segment
    (number("10.0.0.0"), number("255.0.0.0"), "192.0.2.1", "eth0", "192.0.2.10", 1),
    (number("198.51.100.0"), number("255.255.255.128"), "0.0.0.0", "eth1", "198.51.100.5", 1),
    (number("127.0.0.0"), number("255.0.0.0"), "0.0.0.0", "eth0", "127.0.0.1", 1),
]
ROUTES6 = [
    ("::", 0, "fe80::1", "eth0", ["2001:db8:1::10"], 1),
    ("2001:db8:1::", 64, "::", "eth0", ["2001:db8:1::10", "fe80::10%eth0"], 1),
    ("fe80::", 64, "::", "eth0", ["fe80::10%eth0"], 1),
    ("2001:db8:1::10", 128, "::1", "lo", ["2001:db8:1::10"], 1),
    ("2001:db8:2::", 64, "::", "eth0", ["2001:db8:1::10"], 1),
]


def test_networks_the_interface_is_attached_to(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, ROUTES, ROUTES6)
    info = interface_info("eth0")
    assert info.name == "eth0"
    assert info.networks == ("192.0.2.0/24", "2001:db8:1::/64", "fe80::/64")
    assert interface_info("eth1").networks == ("198.51.100.0/25",)


def test_default_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, ROUTES, [], default="eth1")
    info = interface_info(None)
    assert info.name == "eth1" and info.networks == ("198.51.100.0/25",)


def test_unknown_interface_has_no_networks(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, ROUTES, ROUTES6)
    assert interface_info("tun7").networks == ()


@pytest.mark.parametrize("routes", [[("garbage",)], [(1, 2, "", "eth0", "not an address", 1)]])
def test_unreadable_routing_data_is_not_an_error(monkeypatch: pytest.MonkeyPatch, routes: List[Any]) -> None:
    use(monkeypatch, routes, [])
    info = interface_info("eth0")
    assert info.name == "eth0" and info.networks == ()
