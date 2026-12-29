"""Incident summaries for the SIEM (src/siem/)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

from src.config import Config
from src.incidents.scoring import Score
from src.siem.cef import format_cef
from src.siem.dispatcher import SiemForwarder
from src.siem.formatting import FormatSettings
from src.siem.json_format import format_json
from src.siem.normalize import normalize_incident
from src.siem.rfc5424 import format_rfc5424
from tests.incident_helpers import at, incident

ITEM = incident(id=7, actor_key="ip:203.0.113.5", stages=["reconnaissance", "impact"], event_count=12,
                last_seen=at(60), score=Score(base=75, stages=8), note="private remark")


def test_the_normalized_fields() -> None:
    record = normalize_incident(ITEM, "opened", sensor="sensor-1")
    assert record["event_type"] == "incident"
    assert record["event_name"] == "Incident"
    assert record["severity"] == "critical"
    assert record["source_ip"] == "203.0.113.5"
    assert record["timestamp"] == "2026-01-01T12:01:00.000Z"
    assert record["incident_id"] == 7
    assert record["incident_change"] == "opened"
    assert record["incident_score"] == 83
    assert record["incident_stages"] == "reconnaissance,impact"
    assert "event_id" not in record


def test_an_actor_that_is_no_address_has_no_source_ip() -> None:
    record = normalize_incident(incident(id=1, actor_key="mac:02:00:00:00:00:09"), "opened")
    assert "source_ip" not in record
    assert record["incident_actor"] == "mac:02:00:00:00:00:09"


def test_every_format_carries_the_incident_but_never_the_note() -> None:
    record = normalize_incident(ITEM, "escalated", sensor="sensor-1")
    plain = format_json(record, FormatSettings(hostname="h")).decode()
    ecs = format_json(record, FormatSettings(hostname="h", ecs_fields=True)).decode()
    cef = format_cef(record, FormatSettings(hostname="h")).decode()
    syslog = format_rfc5424(record, FormatSettings(hostname="h")).decode()
    assert json.loads(plain)["incident_status"] == "open"
    assert json.loads(ecs)["netsentry"]["incident"]["score"] == 83
    assert "flexNumber2=7" in cef and "flexString1=escalated" in cef
    assert 'incident_id="7"' in syslog
    for text in (plain, ecs, cef, syslog):
        assert "private remark" not in text


def test_details_can_be_left_out() -> None:
    assert "details" not in normalize_incident(ITEM, "opened", include_details=False)


def test_destinations_apply_their_min_severity() -> None:
    forwarder = SiemForwarder(Config(), start=False)
    low, critical, broken = MagicMock(), MagicMock(), MagicMock(sender=None)
    low.config.min_severity, critical.config.min_severity = "low", "critical"
    forwarder.destinations = [low, critical, broken]
    forwarder.forward_incident(incident(id=1, score=Score(base=55)), "opened")
    low.sender.submit.assert_called_once()
    critical.sender.submit.assert_not_called()
