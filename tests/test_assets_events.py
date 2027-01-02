"""The inventory's events: their text, actors, rules and wiring."""

from __future__ import annotations

from typing import Any, Iterator, List, Tuple

import pytest

from src.assets.events import mac_flooding_event, new_device_event
from src.assets.models import Address, Asset
from src.assets.service import AssetService
from src.config import AssetsConfig, Config, MacFloodConfig
from src.database import Database, Event
from src.incidents.actors import actor_key, describe
from src.packet_info import PacketInfo
from tests.assets_helpers import ALICE, BOB, PHONE, START, lookup, mac_number, packet


def device(**fields: object) -> Asset:
    values = {"segment": "eth0", "mac": ALICE, "first_seen": START, "last_seen": START, **fields}
    return Asset(**values)  # type: ignore[arg-type]


def test_new_device_text() -> None:
    asset = device(vendor="Example Inc", hostname="tv")
    asset.addresses = {ip: Address(ip, "arp", START, START + n) for n, ip in enumerate(("192.0.2.9", "192.0.2.10"))}
    event = new_device_event(asset, START, "high", include_hostname=False)
    assert event.details == f"New device: MAC {ALICE} on eth0, vendor Example Inc, IP 192.0.2.10"
    assert (event.source_ip, event.severity, event.timestamp.timestamp()) == ("192.0.2.10", "high", START)
    assert new_device_event(asset, START, "high", True).details.endswith(', calls itself "tv"')


def test_new_device_without_an_address_or_vendor() -> None:
    event = new_device_event(device(mac=PHONE, randomized=True), START, "low", True)
    assert event.source_ip == "0.0.0.0"
    assert event.details == f"New device: MAC {PHONE} on eth0, randomized address, no IP address seen yet"
    assert "unknown vendor" in new_device_event(device(), START, "low", True).details


def test_the_actor_of_a_new_device_is_its_mac() -> None:
    hostile = device(hostname=f"x New device: MAC {BOB} on eth0")
    event = new_device_event(hostile, START, "low", True)
    assert actor_key(event.event_type, event.source_ip, event.details) == f"mac:{ALICE}"


@pytest.mark.parametrize("segment", ["eth0", "eth0.20", "Wi-Fi 2"])
def test_the_actor_of_a_mac_flood_is_the_segment(segment: str) -> None:
    event = mac_flooding_event(segment, 31, 60, 30, START)
    assert event.details == f"MAC flooding on {segment}: 31 new MAC addresses within 60 s (limit 30)"
    key = actor_key(event.event_type, event.source_ip, event.details)
    assert key == f"segment:{segment}" and describe(key) == f"segment {segment}"
    assert actor_key(event.event_type, event.source_ip, "something else") == "unknown"


class Watch:
    """A service past its learning phase, and the events it raised."""

    def __init__(self, database: Database, whitelist: Tuple[str, ...] = (), **settings: Any) -> None:
        self.now = START
        settings = {"learning_hours": 0, "oui_paths": [], **settings}
        config = Config(assets=AssetsConfig(**settings), whitelist=list(whitelist))
        self.service = AssetService(database, config, lambda: self.now, lookup)
        self.events: List[Event] = []

    def see(self, *packets: PacketInfo) -> None:
        for one in packets:
            self.now = one.timestamp
            self.events += self.service.observe(one)


@pytest.fixture
def database() -> Iterator[Database]:
    with Database(":memory:") as opened:
        yield opened


def test_a_new_device_is_announced_once(database: Database) -> None:
    watch = Watch(database, new_device_severity="high")
    watch.see(*(packet(ALICE, "192.0.2.10", at=n) for n in range(0, 100, 5)))
    assert [(e.event_type, e.source_ip, e.severity, e.mac) for e in watch.events] == [
        ("NEW_DEVICE", "192.0.2.10", "high", ALICE)
    ]
    watch.service.close()
    again = Watch(database)
    again.see(*(packet(ALICE, "192.0.2.11", at=n) for n in range(200, 300, 5)))
    assert again.events == []


def test_the_alert_waits_a_little_for_an_address(database: Database) -> None:
    watch = Watch(database)
    watch.see(packet(ALICE), packet(ALICE, "fe80::a", at=1), packet(BOB, "192.0.2.11", at=2))
    assert [e.mac for e in watch.events] == [BOB]
    watch.see(packet(ALICE, "192.0.2.10", at=4), packet(ALICE, "fe80::a", at=5))
    assert watch.events[-1].source_ip == "192.0.2.10"


def test_a_device_without_an_address_is_announced_all_the_same(database: Database) -> None:
    watch = Watch(database)
    watch.see(packet(ALICE), packet(ALICE, at=9))
    assert watch.events == []
    watch.see(packet(BOB, at=11))  # anyone's packet will do
    assert [(e.mac, e.source_ip) for e in watch.events] == [(ALICE, "0.0.0.0")]


@pytest.mark.parametrize("settings", [
    {"learning_hours": 24}, {"alert_on_new_device": False}, {"whitelist": ("192.0.2.0/28",)},
])
def test_no_alert(database: Database, settings: Any) -> None:
    watch = Watch(database, **settings)
    watch.see(*(packet(ALICE, "192.0.2.10", at=n) for n in range(30)))
    assert watch.events == []


def test_randomized_addresses_only_when_asked(database: Database) -> None:
    quiet = Watch(database)
    quiet.see(packet(PHONE, "192.0.2.12"), packet(PHONE, "192.0.2.12", at=20))
    assert quiet.events == []
    with Database(":memory:") as other:
        loud = Watch(other, alert_on_randomized_mac=True)
        loud.see(packet(PHONE, "192.0.2.12"))
        assert "randomized address" in loud.events[0].details


@pytest.mark.parametrize("state, alerts", [("approved", 0), ("ignored", 0), ("unknown", 1)])
def test_a_device_reviewed_while_it_waits(database: Database, state: str, alerts: int) -> None:
    watch = Watch(database, flush_interval_seconds=1)
    watch.see(packet(ALICE), packet(ALICE, at=2))
    with database.transaction() as conn:
        assert conn.execute("UPDATE assets SET state = ?", (state,)).rowcount == 1
    watch.see(packet(ALICE, at=12))
    assert len(watch.events) == alerts
    with database.transaction() as conn:  # and the writer didn't change it back
        assert conn.execute("SELECT state FROM assets").fetchone()[0] == state


def test_the_host_name_is_only_in_the_alert_when_asked(database: Database) -> None:
    names = {"dhcp_chaddr": ALICE, "dhcp_hostname": "tv", "dhcp_message_type": "REQUEST"}
    for include in (False, True):
        with Database(":memory:") as own:
            watch = Watch(own, collect_hostnames=True, include_hostname_in_alerts=include)
            watch.see(packet(ALICE, "192.0.2.10", **names))
            assert ('calls itself "tv"' in watch.events[0].details) is include


def flood(at: float, count: int, first: int = 0, **fields: Any) -> List[PacketInfo]:
    """count packets within a second, each from a MAC of its own."""
    return [packet(mac_number(first + n), at=at + n / count, **fields) for n in range(count)]


LIMITS = MacFloodConfig(max_new_macs=30, window_seconds=60)


def test_a_mac_flood_is_one_event_per_segment_and_cooldown(database: Database) -> None:
    watch = Watch(database, mac_flood=LIMITS, alert_on_new_device=False)
    watch.see(*flood(0, 30))
    assert watch.events == []
    watch.see(*flood(2, 500, first=1000), *flood(3, 40, first=5000, interface="eth1"))
    assert [(e.event_type, e.source_ip, e.details.split(" (")[0]) for e in watch.events] == [
        ("MAC_FLOODING", "0.0.0.0", "MAC flooding on eth0: 31 new MAC addresses within 60 s"),
        ("MAC_FLOODING", "0.0.0.0", "MAC flooding on eth1: 31 new MAC addresses within 60 s"),
    ]
    watch.see(*flood(50, 500, first=10_000))
    assert len(watch.events) == 2
    watch.see(*flood(63, 500, first=20_000))
    assert len(watch.events) == 3


def test_no_flood_event_while_learning_or_when_turned_off(database: Database) -> None:
    learning = Watch(database, learning_hours=1, mac_flood=LIMITS)
    learning.see(*flood(0, 500))
    assert learning.events == []
    with Database(":memory:") as other:
        off = Watch(other, mac_flood=MacFloodConfig(enabled=False, max_new_macs=30), alert_on_new_device=False)
        off.see(*flood(0, 500))
        assert off.events == []
        off.service.close()
        with other.transaction() as conn:  # the limit on new devices holds all the same
            assert conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 30
