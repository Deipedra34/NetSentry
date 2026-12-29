"""Incident scores (docs/incidents-design.md "Scoring").

Deterministic: a score depends only on the incident's own counts and
flags, never on the clock.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Optional

SEVERITIES = ("low", "medium", "high", "critical")
BASE_POINTS: Dict[str, int] = {"low": 10, "medium": 30, "high": 55, "critical": 75}
POINTS_PER_EXTRA_STAGE = 8
MAX_STAGE_POINTS = 24
MAX_VOLUME_POINTS = 10
INTEL_POINTS = 10
PROGRESSION_POINTS = 10
MAX_SCORE = 100
# threat intel counts when either cached value reaches its threshold
INTEL_MIN_ABUSEIPDB_CONFIDENCE = 50
INTEL_MIN_VIRUSTOTAL_MALICIOUS = 3


@dataclass(frozen=True)
class Score:
    """A score and its components, all whole points."""

    base: int = 0
    stages: int = 0
    volume: int = 0
    intel: int = 0
    progression: int = 0

    @property
    def total(self) -> int:
        return min(MAX_SCORE, self.base + self.stages + self.volume + self.intel + self.progression)

    @property
    def severity(self) -> str:
        return severity_for(self.total)

    def to_dict(self) -> Dict[str, int]:
        return {
            "base": self.base,
            "stages": self.stages,
            "volume": self.volume,
            "intel": self.intel,
            "progression": self.progression,
            "total": self.total,
        }


def severity_rank(severity: str) -> int:
    """0 for low up to 3 for critical; unknown text counts as low."""
    return SEVERITIES.index(severity) if severity in SEVERITIES else 0


def severity_for(total: int) -> str:
    """The incident severity of a total score."""
    if total < 25:
        return "low"
    if total < 50:
        return "medium"
    if total < 75:
        return "high"
    return "critical"


def volume_points(event_count: int) -> int:
    """min(10, 2 * floor(log2(count))); nothing for fewer than two events."""
    if event_count < 2:
        return 0
    return min(MAX_VOLUME_POINTS, 2 * int(math.floor(math.log2(event_count))))


def stage_points(distinct_stages: int) -> int:
    """8 for each distinct stage beyond the first, at most 24."""
    return min(MAX_STAGE_POINTS, POINTS_PER_EXTRA_STAGE * max(0, distinct_stages - 1))


def intel_flagged(abuseipdb_confidence: Optional[int], virustotal_malicious: Optional[int]) -> bool:
    """True when a cached threat intel result reaches either threshold."""
    return (abuseipdb_confidence or 0) >= INTEL_MIN_ABUSEIPDB_CONFIDENCE or (
        virustotal_malicious or 0
    ) >= INTEL_MIN_VIRUSTOTAL_MALICIOUS


def score(max_severity: str, distinct_stages: int, event_count: int, intel: bool, progressed: bool) -> Score:
    """The score of an incident with these properties."""
    return Score(
        base=BASE_POINTS.get(max_severity, BASE_POINTS["low"]),
        stages=stage_points(distinct_stages),
        volume=volume_points(event_count),
        intel=INTEL_POINTS if intel else 0,
        progression=PROGRESSION_POINTS if progressed else 0,
    )


def never_lower(previous: Score, current: Score) -> Score:
    """current, but no component below previous's: an open incident's
    score never goes down."""
    return Score(
        base=max(previous.base, current.base),
        stages=max(previous.stages, current.stages),
        volume=max(previous.volume, current.volume),
        intel=max(previous.intel, current.intel),
        progression=max(previous.progression, current.progression),
    )
