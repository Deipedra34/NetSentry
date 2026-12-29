"""Connecting notifications and the SIEM to incidents."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

from src.config import Config
from src.database import Database
from src.incidents.service import build_incident_service
from tests.incident_helpers import at, log

ATTACKER = "203.0.113.5"


def _run(config: Config) -> Any:
    """Feeds a scan, a beacon and enough silence to close the incident."""
    now = [0.0]
    database, notifier, siem = Database(":memory:"), MagicMock(), MagicMock()
    service = build_incident_service(database, config, notifier, siem, clock=lambda: at(now[0]))
    if service is not None:
        for second, event_type in enumerate(("PORT_SCAN", "PORT_SCAN", "BEACONING", "BEACONING")):
            service.handle(log(database, event_type, ATTACKER, second))
        now[0] = 9999
        service.tick()
    return notifier, siem


def test_everything_is_off_by_default() -> None:
    notifier, siem = _run(Config())
    notifier.notify_incident.assert_not_called()
    siem.forward_incident.assert_not_called()


def test_disabled_incidents_build_no_service() -> None:
    config = Config()
    config.incidents.enabled = False
    assert build_incident_service(Database(":memory:"), config) is None


def test_notifications_when_enabled() -> None:
    config = Config()
    config.incidents.notifications.enabled = True
    notifier, _ = _run(config)
    notifier.notify_incident.assert_called_once()
    assert notifier.notify_incident.call_args.args[0].severity == "high"


def test_the_siem_hears_of_opening_escalation_and_closing() -> None:
    config = Config()
    config.incidents.siem_summary = True
    _, siem = _run(config)
    assert [call.args[1] for call in siem.forward_incident.call_args_list] == ["opened", "escalated", "closed"]
