"""Server-Sent Events frames for the live stream.

Event text is untrusted (DNS names, certificate fields, hostnames from the
wire), so nothing here concatenates it into a frame: every payload goes
through json.dumps with the same settings Flask's jsonify uses for the
JSON API (ASCII only, sorted keys, compact), which escapes newlines and
every other control character, and frame() writes only a fixed set of
field names with values stripped of CR, LF and NUL. A value can therefore
never start a new SSE field or frame.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from src.database import Event, ThreatIntelResult
from src.incidents.models import Incident

# the `event:` names the stream ever sends (the dashboard listens for each)
EVENT_HELLO = "hello"
EVENT_EVENT = "event"
EVENT_SUMMARY = "summary"
EVENT_DROPPED = "dropped"
EVENT_AUTH = "auth"
EVENT_INCIDENT = "incident"
EVENT_NAMES = frozenset({EVENT_HELLO, EVENT_EVENT, EVENT_SUMMARY, EVENT_DROPPED, EVENT_AUTH, EVENT_INCIDENT})

HEARTBEAT = ": keep-alive\n\n"

_LINE_BREAKS = str.maketrans("", "", "\r\n\0")


class FrameError(ValueError):
    """A frame that can't be written safely (a bug, never event data)."""


def single_line(value: str) -> str:
    """value without CR, LF or NUL -- for the id and event fields, so they
    can't end their line early."""
    return value.translate(_LINE_BREAKS)


def to_json(payload: Dict[str, Any]) -> str:
    """payload as one line of JSON, escaped like the JSON API's responses.
    ensure_ascii turns every control character and U+2028/U+2029 into an
    escape; the check below makes sure a line break can never slip out."""
    text = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if text != single_line(text):
        raise FrameError("serialized payload contains a line break")
    return text


def frame(
    event: str, payload: Dict[str, Any], event_id: Optional[int] = None, retry_ms: Optional[int] = None
) -> str:
    """One SSE frame: optional retry and id, the event name and a single
    data line, ended by a blank line. event must be one of EVENT_NAMES and
    event_id an int, so neither can come from event text."""
    if event not in EVENT_NAMES:
        raise FrameError(f"unknown stream event name {event!r}")
    fields = []
    if retry_ms is not None:
        fields.append(("retry", str(int(retry_ms))))
    if event_id is not None:
        if isinstance(event_id, bool) or not isinstance(event_id, int):
            raise FrameError("event ids must be integers")
        fields.append(("id", str(event_id)))
    fields.append(("event", event))
    fields.append(("data", to_json(payload)))
    return "".join(f"{name}: {single_line(value)}\n" for name, value in fields) + "\n"


def event_payload(event: Event, intel: Optional[ThreatIntelResult]) -> Dict[str, Any]:
    """An event exactly as /api/events returns it: Event.to_dict() plus
    its cached threat intel (or null). Nothing else is ever added."""
    item = event.to_dict()
    item["threat_intel"] = intel.to_dict() if intel else None
    return item


def incident_payload(incident: Incident, change: str, summary: Dict[str, int]) -> Dict[str, Any]:
    """An incident that was opened, updated or closed (change), and the
    open incidents per severity for the summary card. The analyst's note
    is left out: the detail page loads it."""
    item = incident.to_dict()
    del item["note"]
    return {"type": EVENT_INCIDENT, "change": change, "incident": item, "summary": dict(summary)}


def hello_payload(
    last_id: int, resync: bool, replayed: int, poll_interval_ms: int, heartbeat_seconds: int
) -> Dict[str, Any]:
    """The first frame of every stream: where the client starts, whether
    its last id was ahead of the database (reset or restored), and how many
    replayed events follow."""
    return {
        "type": EVENT_HELLO,
        "last_id": last_id,
        "resync": resync,
        "replayed": replayed,
        "poll_interval_ms": poll_interval_ms,
        "heartbeat_seconds": heartbeat_seconds,
    }


def summary_payload(suppressed: int, by_type: Dict[str, int], reason: str) -> Dict[str, Any]:
    """Events counted instead of sent: reason is "rate_limit" (more than
    max_events_per_second in the last second), "backlog" (the poller fell
    behind a flood) or "replay" (a long gap on reconnect)."""
    return {"type": EVENT_SUMMARY, "suppressed": suppressed, "by_type": dict(by_type), "reason": reason}


def dropped_payload(dropped: int) -> Dict[str, Any]:
    """Queued frames thrown away because this client read too slowly."""
    return {"type": EVENT_DROPPED, "dropped": dropped}


def auth_payload(reason: str) -> Dict[str, Any]:
    """The last frame of a stream closed because its session ended."""
    return {"type": EVENT_AUTH, "reason": reason}
