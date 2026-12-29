"""The Incident record (src/incidents/models.py)."""

from __future__ import annotations

from datetime import datetime, timezone

from src.incidents.models import MAX_NOTE_LENGTH, Incident, clean_note
from src.incidents.scoring import Score

T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _incident(**values: object) -> Incident:
    incident = Incident(actor_key="ip:192.0.2.1", first_event_id=7, first_seen=T, last_seen=T)
    for name, value in values.items():
        setattr(incident, name, value)
    return incident


def test_fingerprint_is_actor_and_first_event() -> None:
    assert _incident().fingerprint == "ip:192.0.2.1#7"


def test_titles_come_from_templates() -> None:
    assert _incident(stages=["reconnaissance"]).title == "Reconnaissance by host 192.0.2.1"
    many = _incident(stages=["reconnaissance", "anomaly", "command_and_control"])
    assert many.title == "3-stage activity by host 192.0.2.1, up to Command and control"
    assert _incident(stages=["impact"], overflow=True, actor_key="overflow:impact").title == (
        "Overflow: Impact from many actors"
    )


def test_latest_stage() -> None:
    assert _incident(stages=[]).latest_stage == "other"
    assert _incident(stages=["anomaly"]).latest_stage == "anomaly"
    assert _incident(stages=["exfiltration", "reconnaissance", "anomaly"]).latest_stage == "exfiltration"


def test_to_dict() -> None:
    data = _incident(stages=["impact"], score=Score(base=75), id=3).to_dict()
    assert data["severity"] == "critical"
    assert data["score"] == 75
    assert data["score_breakdown"]["base"] == 75
    assert data["first_seen"] == T.isoformat()
    assert data["closed_at"] is None


def test_clean_note() -> None:
    assert clean_note("  hello\x00\x1b[31m world\u202e  ") == "hello[31m world"
    assert clean_note("line one\r\nline two") == "line one\nline two"
    assert len(clean_note("x" * 5000)) == MAX_NOTE_LENGTH
    assert clean_note("<script>alert(1)</script>") == "<script>alert(1)</script>"  # escaped when shown
