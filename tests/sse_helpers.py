"""A small Server-Sent Events parser for the live stream tests, following
the WHATWG event-stream rules: CR, LF and CRLF all end a line, a blank line
dispatches the event, lines starting with ':' are comments, and a field
without a colon has an empty value."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, List, Optional

_LINE_END = re.compile(r"\r\n|\r|\n")


@dataclass
class SseEvent:
    event: str = "message"
    data: str = ""
    id: Optional[str] = None
    retry: Optional[int] = None
    comments: List[str] = field(default_factory=list)

    def json(self) -> Any:
        return json.loads(self.data)


@dataclass
class ParsedStream:
    events: List[SseEvent]
    comments: List[str]
    # the id the browser would send back as Last-Event-ID
    last_event_id: Optional[str]


def parse_sse(text: str) -> ParsedStream:
    """Every dispatched event in text, in order, as a browser would see them."""
    events: List[SseEvent] = []
    comments: List[str] = []
    last_id: Optional[str] = None
    current = SseEvent()
    data_lines: List[str] = []
    for line in _LINE_END.split(text):
        if line == "":
            if data_lines:
                current.data = "\n".join(data_lines)
                current.id = last_id if current.id is None else current.id
                events.append(current)
            # a frame without data (e.g. id or retry only) dispatches nothing
            current, data_lines = SseEvent(), []
            continue
        if line.startswith(":"):
            comments.append(line[1:].strip())
            continue
        name, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if name == "data":
            data_lines.append(value)
        elif name == "event":
            current.event = value
        elif name == "id" and "\0" not in value:
            current.id = value
            last_id = value
        elif name == "retry" and value.isdigit():
            current.retry = int(value)
    return ParsedStream(events, comments, last_id)
