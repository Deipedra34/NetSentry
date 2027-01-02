"""Which IP addresses are bound to which device (src/assets/inventory.py)."""

from __future__ import annotations

import pytest

from tests.assets_helpers import ALICE, START, Lab, packet


@pytest.mark.parametrize("ip", ["192.0.2.10", "2001:db8:1::10", "fe80::10"])
def test_traffic_binds_a_local_address(ip: str) -> None:
    lab = Lab()
    lab.see(packet(ALICE, ip, at=1), packet(ALICE, ip, at=9), packet(ALICE, ip, at=4))
    assert lab.bindings(ALICE) == {ip: "traffic"}
    address = lab.asset(ALICE).addresses[ip]
    assert (address.first_seen, address.last_seen) == (START + 1, START + 9)


@pytest.mark.parametrize("ip", [
    "203.0.113.9", "10.0.0.5", "192.168.1.1", "192.0.2.255", "0.0.0.0", "2001:db8:2::1", "::", "ff02::1",
])
def test_remote_and_impossible_addresses_are_never_bound(ip: str) -> None:
    lab = Lab()
    lab.see(packet(ALICE, ip))
    assert lab.bindings(ALICE) == {}


def test_configured_local_networks_replace_the_interface_ones() -> None:
    lab = Lab(local_networks=["10.0.0.0/8"])
    lab.see(packet(ALICE, "10.1.2.3"), packet(ALICE, "192.0.2.10"))
    assert lab.bindings(ALICE) == {"10.1.2.3": "traffic"}


def test_a_device_can_use_several_addresses() -> None:
    lab = Lab()
    for n in range(3):
        lab.see(packet(ALICE, "192.0.2.10", at=n), packet(ALICE, "2001:db8:1::10", at=n))
    assert lab.bindings(ALICE) == {"192.0.2.10": "traffic", "2001:db8:1::10": "traffic"}
