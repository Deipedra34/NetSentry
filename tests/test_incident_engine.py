"""The engine feeding the correlator (src/engine.py)."""

from __future__ import annotations

from typing import List
from unittest.mock import MagicMock

from src.config import Config
from src.database import Database, Event
from src.detectors import Detector
from src.engine import DetectionEngine
from src.incidents.service import IncidentService
from src.incidents.store import IncidentStore
from src.packet_info import PacketInfo
from tests.conftest import make_packet
from tests.incident_helpers import at


class _Alerting(Detector):
    """Raises one event per packet."""

    name = "PORT_SCAN"

    def process_packet(self, packet: PacketInfo) -> List[Event]:
        return [Event(event_type="PORT_SCAN", source_ip="203.0.113.5", details="x", timestamp=at(0))]


def test_an_event_reaches_the_correlator_after_it_is_stored() -> None:
    database = Database(":memory:")
    engine = DetectionEngine(database, [_Alerting()], incidents=IncidentService(database, Config(), lambda: at(0)))
    engine.handle_packet(make_packet(timestamp=100.0))
    engine.handle_packet(make_packet(timestamp=100.0))
    items, total = IncidentStore(database).list()
    assert total == 1 and items[0].event_count == 2
    assert items[0].first_event_id == 1


def test_without_a_service_nothing_is_correlated() -> None:
    database = Database(":memory:")
    engine = DetectionEngine(database, [_Alerting()])
    engine.handle_packet(make_packet(timestamp=100.0))
    assert database.count_events() == 1
    assert IncidentStore(database).list()[1] == 0


def test_a_broken_correlator_affects_nothing_else() -> None:
    database = Database(":memory:")
    broken = MagicMock()
    broken.tick.side_effect = RuntimeError("boom")
    broken.handle.side_effect = RuntimeError("boom")
    notifier = MagicMock()
    engine = DetectionEngine(database, [_Alerting()], incidents=broken, notifier=notifier)
    engine.handle_packet(make_packet(timestamp=100.0))
    assert database.count_events() == 1
    notifier.notify.assert_called_once()
