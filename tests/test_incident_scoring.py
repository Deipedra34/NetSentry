"""Incident scoring (src/incidents/scoring.py)."""

from __future__ import annotations

import pytest

from src.incidents.scoring import (
    Score,
    intel_flagged,
    never_lower,
    score,
    severity_for,
    severity_rank,
    stage_points,
    volume_points,
)


@pytest.mark.parametrize("severity, base", [("low", 10), ("medium", 30), ("high", 55), ("critical", 75)])
def test_base_points(severity: str, base: int) -> None:
    assert score(severity, 1, 1, False, False).base == base


def test_unknown_severity_scores_as_low() -> None:
    assert score("<b>", 1, 1, False, False).base == 10


@pytest.mark.parametrize("stages, points", [(0, 0), (1, 0), (2, 8), (3, 16), (4, 24), (8, 24)])
def test_stage_points(stages: int, points: int) -> None:
    assert stage_points(stages) == points


@pytest.mark.parametrize(
    "count, points", [(0, 0), (1, 0), (2, 2), (3, 2), (4, 4), (31, 8), (32, 10), (10**6, 10)]
)
def test_volume_points(count: int, points: int) -> None:
    assert volume_points(count) == points


def test_intel_thresholds() -> None:
    assert not intel_flagged(None, None)
    assert not intel_flagged(49, 2)
    assert intel_flagged(50, None)
    assert intel_flagged(None, 3)


@pytest.mark.parametrize("total, severity", [(0, "low"), (24, "low"), (25, "medium"), (49, "medium"),
                                             (50, "high"), (74, "high"), (75, "critical"), (100, "critical")])
def test_severity_bands(total: int, severity: str) -> None:
    assert severity_for(total) == severity


def test_total_is_capped_and_components_are_kept() -> None:
    result = score("critical", 6, 1000, True, True)
    assert result.to_dict() == {"base": 75, "stages": 24, "volume": 10, "intel": 10, "progression": 10,
                                "total": 100}
    assert result.severity == "critical"


def test_scores_are_deterministic() -> None:
    assert score("high", 2, 17, True, False) == score("high", 2, 17, True, False)


def test_never_lower_keeps_each_component() -> None:
    merged = never_lower(Score(base=55, intel=10), Score(base=30, stages=8))
    assert merged == Score(base=55, stages=8, intel=10)


def test_severity_rank() -> None:
    assert [severity_rank(s) for s in ("low", "medium", "high", "critical", "x")] == [0, 1, 2, 3, 0]
