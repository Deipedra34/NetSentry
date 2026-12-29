"""The Incident record and its fixed-template texts."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.incidents.actors import describe
from src.incidents.scoring import Score
from src.incidents.stages import stage_label, stage_rank

SYSTEM_STATUSES = ("open", "closed")
ANALYST_STATUSES = ("new", "acknowledged", "resolved", "false_positive")
MAX_NOTE_LENGTH = 1000


def clean_note(text: str) -> str:
    """An analyst note as stored: control and format characters removed
    (line breaks kept), surrounding whitespace trimmed, at most
    MAX_NOTE_LENGTH characters. Plain text: it is escaped wherever shown."""
    kept = "".join(
        char for char in text.replace("\r\n", "\n")
        if char == "\n" or unicodedata.category(char) not in ("Cc", "Cf", "Zl", "Zp")
    )
    return kept.strip()[:MAX_NOTE_LENGTH]


@dataclass
class Incident:
    """One incident: a group of events of one actor. Times are event
    timestamps; stages are in the order first seen."""

    actor_key: str
    first_event_id: int
    first_seen: datetime
    last_seen: datetime
    stages: List[str] = field(default_factory=list)
    max_event_severity: str = "low"
    event_count: int = 0
    status: str = "open"
    analyst_status: str = "new"
    score: Score = field(default_factory=Score)
    progressed: bool = False
    pivot_from: Optional[int] = None
    overflow: bool = False
    closed_at: Optional[datetime] = None
    note: str = ""
    id: Optional[int] = None

    @property
    def fingerprint(self) -> str:
        """What a rebuild recognizes the incident by: actor and first event."""
        return f"{self.actor_key}#{self.first_event_id}"

    @property
    def severity(self) -> str:
        return self.score.severity

    @property
    def latest_stage(self) -> str:
        """The furthest progression stage reached, else the first stage."""
        ranked = [stage for stage in self.stages if stage_rank(stage) is not None]
        if ranked:
            return max(ranked, key=lambda stage: stage_rank(stage) or 0)
        return self.stages[0] if self.stages else "other"

    @property
    def title(self) -> str:
        """A fixed template filled with the actor and stage names only."""
        who = describe(self.actor_key)
        if self.overflow:
            return f"Overflow: {stage_label(self.latest_stage)} from many actors"
        if len(self.stages) > 1:
            return f"{len(self.stages)}-stage activity by {who}, up to {stage_label(self.latest_stage)}"
        return f"{stage_label(self.latest_stage)} by {who}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "actor_key": self.actor_key,
            "status": self.status,
            "analyst_status": self.analyst_status,
            "severity": self.severity,
            "score": self.score.total,
            "score_breakdown": self.score.to_dict(),
            "max_event_severity": self.max_event_severity,
            "stages": list(self.stages),
            "event_count": self.event_count,
            "first_event_id": self.first_event_id,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "closed_at": self.closed_at.isoformat() if self.closed_at else None,
            "progressed": self.progressed,
            "pivot_from": self.pivot_from,
            "overflow": self.overflow,
            "note": self.note,
        }
