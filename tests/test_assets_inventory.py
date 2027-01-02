"""The device table (src/assets/inventory.py)."""

from __future__ import annotations

from typing import Optional

import pytest

from src.assets import inventory
from src.config import MacFloodConfig
from tests.assets_helpers import ALICE, BOB, PHONE, Lab, mac_number, packet, times


def test_a_device_is_listed_with_first_and_last_seen() -> None:
    lab = Lab(oui={"001122": "Example Inc"})
    lab.see(packet(ALICE.upper(), at=0), packet(ALICE, at=5), packet(ALICE, at=3))
    asset = lab.asset(ALICE)
    assert times(asset) == (0.0, 5.0)
    assert asset.vendor == "Example Inc" and not asset.randomized
    assert lab.inventory.device_count == 1


def test_randomized_address_has_no_vendor() -> None:
    lab = Lab(oui={"021122": "Nobody"})
    lab.see(packet(PHONE))
    assert lab.asset(PHONE).randomized and lab.asset(PHONE).vendor is None


@pytest.mark.parametrize("mac", [None, "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb", "00:00:00:00:00:00", "nonsense"])
def test_addresses_no_device_can_have_are_ignored(mac: Optional[str]) -> None:
    lab = Lab()
    lab.see(packet(mac))
    assert lab.inventory.device_count == 0


def test_the_same_mac_on_two_segments_is_two_devices() -> None:
    lab = Lab()
    lab.see(packet(ALICE), packet(ALICE, vlan_id=20), packet(ALICE, interface="eth1"), packet(BOB, vlan_id=20))
    assert lab.inventory.device_count == 4
    assert lab.asset(ALICE, "eth0.20").segment == "eth0.20" and lab.knows(ALICE, "eth1")
    assert not lab.knows(BOB)


def test_an_interface_with_unknown_networks_lists_nothing() -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.168.1.5", interface="down0"))
    assert lab.inventory.device_count == 0 and not lab.started


def test_the_claimed_sender_of_an_arp_packet_is_not_a_device() -> None:
    lab = Lab()
    lab.see(packet(ALICE, "192.0.2.5", src_mac=BOB, is_arp=True, arp_op=2))
    assert lab.knows(ALICE) and not lab.knows(BOB)


def test_only_so_many_new_devices_per_window_and_segment() -> None:
    lab = Lab(mac_flood=MacFloodConfig(max_new_macs=5, window_seconds=60))
    lab.see(*(packet(mac_number(n), at=n) for n in range(20)))
    assert lab.inventory.device_count == 5
    lab.see(packet(ALICE, interface="eth1", at=20))  # another segment has its own allowance
    assert lab.knows(ALICE, "eth1")
    lab.see(packet(mac_number(0), at=30), packet(mac_number(19), at=30))
    assert lab.asset(mac_number(0)).last_seen > lab.asset(mac_number(1)).last_seen
    assert not lab.knows(mac_number(19))
    lab.see(packet(mac_number(19), at=61))  # refused, not banned
    assert lab.knows(mac_number(19))


def test_the_table_has_a_size_limit() -> None:
    lab = Lab(max_assets=10)
    lab.see(*(packet(mac_number(n), at=n * 100) for n in range(20)))
    assert lab.inventory.device_count == 10
    lab.see(packet(mac_number(3), at=5000))
    assert times(lab.asset(mac_number(3))) == (300.0, 5000.0)


def test_a_spoofed_flood_uses_bounded_memory(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(inventory, "MAX_REFUSED", 50)
    lab = Lab(mac_flood=MacFloodConfig(max_new_macs=5, window_seconds=60))
    for n in range(2000):
        lab.see(packet(mac_number(n), at=n / 100))
    segment = lab.inventory._segments[("eth0", None)]
    assert segment is not None
    assert lab.inventory.device_count == 5 and lab.inventory.refused_count == 1995
    assert len(segment.refused) == 50 and len(segment.new_macs) == 50 and len(segment.added) == 5
    assert len([r for r in caplog.records if r.levelname == "WARNING"]) == 1  # 20 seconds: one warning


def test_the_refusal_warning_comes_back_after_a_minute(caplog: pytest.LogCaptureFixture) -> None:
    lab = Lab(max_assets=10)
    lab.see(*(packet(mac_number(n), at=n * 10) for n in range(23)))
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 3 and all("inventory is full" in message for message in messages)


def test_a_refused_device_is_counted_once() -> None:
    lab = Lab(mac_flood=MacFloodConfig(max_new_macs=1, window_seconds=60))
    lab.see(packet(ALICE, at=0), *(packet(BOB, at=n) for n in range(1, 10)))
    segment = lab.inventory._segments[("eth0", None)]
    assert segment is not None
    assert lab.inventory.new_mac_count(segment, lab.asset(ALICE).first_seen + 10) == 2
    lab.see(packet(BOB, at=61))  # now there is room; it is not new any more
    assert lab.knows(BOB) and not segment.refused and lab.inventory.refused_count == 1
    assert lab.inventory.new_mac_count(segment, lab.asset(BOB).last_seen) == 0


def test_devices_seen_while_learning_are_approved() -> None:
    lab = Lab(learning_hours=24)
    lab.see(packet(ALICE), packet(BOB, at=24 * 3600 - 1), packet(PHONE, at=24 * 3600))
    assert [(lab.asset(mac).state, lab.asset(mac).approved_by) for mac in (ALICE, BOB, PHONE)] == [
        ("approved", "learning"), ("approved", "learning"), ("unknown", None),
    ]


def test_learning_is_per_segment_and_survives_a_restart() -> None:
    lab = Lab(learning_hours=24)
    lab.see(packet(ALICE), packet(BOB, interface="eth1", at=30 * 3600))
    assert lab.asset(BOB, "eth1").state == "approved"
    again = Lab(learning_hours=24, started=lab.started)
    again.see(packet(BOB, at=30 * 3600))
    assert again.asset(BOB).state == "unknown"


def test_learning_can_be_turned_off() -> None:
    lab = Lab(learning_hours=0)
    lab.see(packet(ALICE))
    assert lab.asset(ALICE).state == "unknown"
