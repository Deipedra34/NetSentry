"""Tests for the live stream's SSE frames (src/live_stream/serializer.py):
hostile event text must never break a frame or inject SSE fields."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.database import Database, Event, ThreatIntelResult
from src.live_stream import serializer
from src.live_stream.serializer import FrameError, event_payload, frame, to_json
from src.web import create_app
from tests.sse_helpers import parse_sse

HOSTILE_VALUES = [
    "line one\nline two",
    "carriage\rreturn",
    "crlf\r\nline",
    "\n\ndata: {\"injected\": true}\n\n",
    "id: 999999\nevent: auth\ndata: {}\n",
    "retry: 1\n\n",
    ": fake comment\n\n",
    'quotes " and \' and \\ backslashes',
    "<script>alert(1)</script><img src=x onerror=alert(1)>",
    "unicode line separators   and  , NEL \x85, NUL \x00, bell \x07",
    "emoji \U0001f600 and accents éè",
    "a" * 100_000,
]


def _event(details: str, event_id: int = 41, **overrides: str) -> Event:
    fields = {"event_type": "DNS_TUNNEL", "source_ip": "203.0.113.7"}
    fields.update(overrides)
    return Event(
        event_type=fields["event_type"],
        source_ip=fields["source_ip"],
        details=details,
        timestamp=datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
        id=event_id,
    )


@pytest.mark.parametrize("hostile", HOSTILE_VALUES)
def test_hostile_details_stay_inside_one_data_line(hostile: str) -> None:
    payload = event_payload(_event(hostile), None)
    text = frame("event", payload, event_id=41)
    # exactly three lines and the blank line that ends the frame
    assert text.count("\n") == 4
    assert "\r" not in text
    parsed = parse_sse(text)
    assert len(parsed.events) == 1
    sse = parsed.events[0]
    assert sse.event == "event"
    assert sse.id == "41"
    assert sse.json() == payload
    assert sse.json()["details"] == hostile
    assert parsed.comments == []


@pytest.mark.parametrize("hostile", HOSTILE_VALUES)
def test_hostile_values_in_every_text_field(hostile: str) -> None:
    payload = event_payload(_event(hostile, event_type=hostile, source_ip=hostile), None)
    parsed = parse_sse(frame("event", payload, event_id=7))
    assert len(parsed.events) == 1
    assert parsed.events[0].json() == payload
    assert parsed.last_event_id == "7"


def test_many_hostile_frames_in_a_row_parse_one_to_one() -> None:
    text = "".join(
        frame("event", event_payload(_event(value, event_id=i + 1), None), event_id=i + 1)
        for i, value in enumerate(HOSTILE_VALUES)
    )
    parsed = parse_sse(text)
    assert [sse.id for sse in parsed.events] == [str(i + 1) for i in range(len(HOSTILE_VALUES))]
    assert [sse.json()["details"] for sse in parsed.events] == HOSTILE_VALUES


def test_json_is_ascii_only() -> None:
    text = to_json({"details": "  \x85\U0001f600é"})
    assert text.isascii()
    assert json.loads(text) == {"details": "  \x85\U0001f600é"}


def test_html_is_not_interpreted_but_kept_as_text() -> None:
    # the browser renders with textContent, so the text round-trips exactly
    payload = {"details": "<b>bold</b>&amp;"}
    assert json.loads(to_json(payload)) == payload


def test_payload_has_exactly_the_events_api_fields_and_escaping(in_memory_db: Database) -> None:
    event = in_memory_db.log_event(
        Event(event_type="TLS_ANOMALY", source_ip="2001:db8::1", details="cn=\"evil\"\n<x> ")
    )
    intel = ThreatIntelResult(source_ip="2001:db8::1", abuseipdb_score=12, raw_response_summary="{}")
    in_memory_db.save_threat_intel(intel)
    api_text = create_app(in_memory_db).test_client().get("/api/events").get_data(as_text=True).strip()
    api_item = json.loads(api_text)[0]

    (stored, stored_intel), = in_memory_db.events_after(0, 10).rows
    payload = event_payload(stored, stored_intel)
    assert set(payload) == set(api_item) == {"id", "timestamp", "source_ip", "event_type", "details", "threat_intel"}
    assert payload == api_item
    # byte for byte the same JSON as the API's (one-item list) response
    assert "[" + to_json(payload) + "]" == api_text
    assert event.id == payload["id"]


def test_payload_never_carries_secrets() -> None:
    intel = ThreatIntelResult(source_ip="10.0.0.1", raw_response_summary='{"api_key": "secret"}')
    payload = event_payload(_event("x"), intel)
    assert "raw_response_summary" not in payload["threat_intel"]
    assert "secret" not in to_json(payload)


def test_retry_and_id_fields() -> None:
    text = frame("hello", {"type": "hello"}, retry_ms=5000)
    parsed = parse_sse(text)
    assert parsed.events[0].retry == 5000
    assert parsed.events[0].event == "hello"
    assert parsed.last_event_id is None


@pytest.mark.parametrize("name", ["message\ndata: x", "unknown", "", "event "])
def test_unknown_event_names_are_refused(name: str) -> None:
    with pytest.raises(FrameError):
        frame(name, {})


@pytest.mark.parametrize("bad_id", ["12\n\ndata: x", "7", 1.5, True])
def test_non_integer_ids_are_refused(bad_id: object) -> None:
    with pytest.raises(FrameError):
        frame("event", {}, event_id=bad_id)  # type: ignore[arg-type]


def test_single_line_strips_cr_lf_and_nul() -> None:
    assert serializer.single_line("a\r\nb\nc\rd\0e") == "abcde"


def test_nan_is_refused_rather_than_written_as_invalid_json() -> None:
    with pytest.raises(ValueError):
        to_json({"value": float("nan")})


def test_heartbeat_is_a_comment() -> None:
    parsed = parse_sse(serializer.HEARTBEAT)
    assert parsed.events == []
    assert parsed.comments == ["keep-alive"]


def test_control_payload_builders() -> None:
    assert serializer.hello_payload(5, True, 3, 1000, 15) == {
        "type": "hello",
        "last_id": 5,
        "resync": True,
        "replayed": 3,
        "poll_interval_ms": 1000,
        "heartbeat_seconds": 15,
    }
    assert serializer.summary_payload(840, {"PORT_SCAN": 600, "SYN_FLOOD": 240}, "rate_limit") == {
        "type": "summary",
        "suppressed": 840,
        "by_type": {"PORT_SCAN": 600, "SYN_FLOOD": 240},
        "reason": "rate_limit",
    }
    assert serializer.dropped_payload(12) == {"type": "dropped", "dropped": 12}
    assert serializer.auth_payload("expired") == {"type": "auth", "reason": "expired"}
    assert serializer.EVENT_NAMES == {"incident", "hello", "event", "summary", "dropped", "auth"}
