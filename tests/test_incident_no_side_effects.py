"""Correlating changes nothing about what NetSentry did before: the same
traffic gives the same stored events, notifications, SIEM messages and
auto-block offers with incidents on and off."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import MagicMock

import pytest

from benchmarks.traffic import generate
from src.config import Config
from src.database import Database
from src.engine import DetectionEngine
from src.incidents.service import build_incident_service
from src.incidents.store import IncidentStore
from src.packet_info import PacketInfo
from src.web import create_app
from tests.incident_helpers import at


def _run(path: Path, packets: list[PacketInfo], correlating: bool) -> Dict[str, Any]:
    from main import build_detectors

    config = Config()
    config.incidents.enabled = correlating
    database = Database(path)
    notifier, siem, blocker = MagicMock(), MagicMock(), MagicMock()
    incidents: Optional[Any] = build_incident_service(database, config, notifier=notifier, siem=siem,
                                                      clock=lambda: at(0))
    assert (incidents is not None) is correlating
    engine = DetectionEngine(database, build_detectors(config), notifier=notifier, siem=siem, auto_blocker=blocker,
                             incidents=incidents)
    for packet in packets:
        engine.handle_packet(packet)

    def seen(calls: list) -> list:
        return [(call.args[0].event_type, call.args[0].source_ip, call.args[0].details) for call in calls]

    result = {
        "events": [(e.id, e.event_type, e.source_ip, e.details, e.timestamp) for e in database.get_events(10_000)],
        "notified": seen(notifier.notify.call_args_list),
        "siem": seen(siem.forward.call_args_list),
        "blocked": len(blocker.method_calls),
        "summaries": notifier.notify_incident.call_count + siem.forward_incident.call_count,
        "incidents": IncidentStore(database).list()[1],
    }
    database.close()
    return result


@pytest.mark.parametrize("profile", ["scan_heavy", "ipv6_mix"])
def test_the_same_traffic_gives_the_same_outputs(tmp_path: Path, profile: str) -> None:
    packets = generate(profile, 3000, hosts=50, event_share=0.05)
    off = _run(tmp_path / "off.db", packets, correlating=False)
    on = _run(tmp_path / "on.db", packets, correlating=True)
    assert off.pop("incidents") == 0 and on.pop("incidents") > 0
    assert off["events"]
    assert on == off


def test_disabled_incidents_leave_no_pages_or_endpoints(tmp_path: Path) -> None:
    config = Config()
    config.incidents.enabled = False
    client = create_app(Database(tmp_path / "e.db"), incidents_config=config.incidents).test_client()
    for path in ("/incidents", "/incidents/1", "/api/incidents", "/api/incidents/summary", "/api/incidents/1"):
        assert client.get(path).status_code == 404
    page = client.get("/")
    assert page.status_code == 200 and b"Open Incidents" not in page.data
