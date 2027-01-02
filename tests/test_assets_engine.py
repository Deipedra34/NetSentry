"""The inventory inside the detection engine."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Iterator, List, Optional, Tuple

import pytest

from src.assets.events import new_device_event
from src.assets.models import Asset
from src.assets.service import AssetService
from src.config import AssetsConfig, Config
from src.database import Database, Event
from src.engine import DetectionEngine
from src.incidents.rebuild import rebuild_incidents
from src.incidents.service import IncidentService
from src.live_stream.serializer import event_payload, frame
from src.packet_info import PacketInfo
from src.webhooks.alert import Alert
from src.webhooks.slack import build_slack_message
from src.webhooks.teams import build_teams_message
from tests.assets_helpers import ALICE, BOB, START, lookup, packet


@pytest.fixture
def database() -> Iterator[Database]:
    with Database(":memory:") as opened:
        yield opened


class Recorder:
    """Stands in for the SIEM forwarder and the PCAP exporter."""

    def __init__(self) -> None:
        self.seen: List[Tuple[Event, Optional[PacketInfo]]] = []

    def forward(self, event: Event, packet: Optional[PacketInfo] = None, threat: Any = None) -> None:
        self.seen.append((event, packet))


def service(database: Database, **settings: Any) -> AssetService:
    config = Config(assets=AssetsConfig(**{"learning_hours": 0, "oui_paths": [], **settings}))
    return AssetService(database, config, lambda: START, lookup)


def test_events_go_through_the_pipeline(database: Database) -> None:
    siem = Recorder()
    engine = DetectionEngine(database, [], siem=siem, assets=service(database))  # type: ignore[arg-type]
    first, second = packet(ALICE), packet(BOB, "192.0.2.11", at=11)
    engine.handle_packet(first)
    engine.handle_packet(second)
    assert engine.event_count == 2
    assert [(event.mac, found) for event, found in siem.seen] == [(ALICE, None), (BOB, second)]
    assert {event.event_type for event in database.get_events()} == {"NEW_DEVICE"}


def test_whitelisted_devices_are_listed_too(database: Database) -> None:
    assets = service(database)
    DetectionEngine(database, [], whitelist=["192.0.2.0/24"], assets=assets).handle_packet(packet(ALICE, "192.0.2.10"))
    assets.close()
    with database.transaction() as conn:
        assert conn.execute("SELECT mac FROM assets").fetchone()[0] == ALICE


def test_a_failing_inventory_does_not_stop_detection(database: Database, caplog: pytest.LogCaptureFixture) -> None:
    class Broken:
        def observe(self, _packet: PacketInfo) -> None:
            raise RuntimeError("bug")

    engine = DetectionEngine(database, [], assets=Broken())  # type: ignore[arg-type]
    engine.handle_packet(packet(ALICE))
    assert engine.packet_count == 1 and "AssetService raised" in caplog.text


def test_incidents_are_the_same_after_a_rebuild(database: Database) -> None:
    # critical here, but a rebuild doesn't know that: incidents use the type's own level
    config = Config()
    incidents = IncidentService(database, config)
    engine = DetectionEngine(
        database, [], incidents=incidents, assets=service(database, new_device_severity="critical")
    )
    for number, mac in enumerate((ALICE, BOB)):
        engine.handle_packet(packet(mac, f"192.0.2.{10 + number}", at=number * 5))
    incidents.close()
    query = "SELECT actor_key, severity, score, stages, event_count, first_seen, last_seen FROM incidents ORDER BY id"
    with database.transaction() as conn:
        live = [tuple(row) for row in conn.execute(query)]
    assert [row[0] for row in live] == [f"mac:{ALICE}", f"mac:{BOB}"] and live[0][3] == "other"
    last = database.get_events()[0].timestamp
    rebuild_incidents(database, config, last)
    with database.transaction() as conn:
        assert [tuple(row) for row in conn.execute(query)] == live


def test_a_hostile_device_name_is_only_text_in_messages() -> None:
    # whoever runs the device chooses its DHCP host name
    name = "<!channel> <https://evil.example|click> [x](https://evil.example) <at>all</at> \n\ndata: {}"
    asset = Asset("eth0", ALICE, START, START, hostname=name)
    event = new_device_event(asset, START, "medium", True)
    alert = Alert(
        event_type=event.event_type, title="New device", severity="medium", source_ip=event.source_ip,
        timestamp=datetime.fromtimestamp(START, timezone.utc), details=event.details,
    )
    slack = json.dumps(build_slack_message(alert))
    assert "<!channel>" not in slack and "<https://evil" not in slack
    teams = json.dumps(build_teams_message(alert))
    assert "<at>" not in teams and "[x](https://evil" not in teams
    text = frame("event", event_payload(event, None))
    # one frame, one line of data: the name can't start another
    assert text.count("\ndata:") == 1 and text.count("\n\n") == 1
