"""docs/incidents.md keeps up with the code."""

from __future__ import annotations

import re
from pathlib import Path

from src.incidents.scoring import BASE_POINTS, severity_for
from src.incidents.stages import BUILTIN_STAGES, STAGE_LABELS

TEXT = (Path(__file__).resolve().parent.parent / "docs" / "incidents.md").read_text(encoding="utf-8")


def test_the_stage_table_matches_the_code() -> None:
    documented = {}
    for label, types in re.findall(r"^\| ([A-Z][a-z ]+) \| (`[A-Z].*) \|$", TEXT, re.MULTILINE):
        documented.update(dict.fromkeys(re.findall(r"`([A-Z0-9_]+)`", types), label))
    assert documented == {name: STAGE_LABELS[stage] for name, stage in BUILTIN_STAGES.items()}


def test_the_severity_table_matches_the_code() -> None:
    for line in ("| below 25 | low |", "| 25 to 49 | medium |", "| 50 to 74 | high |", "| 75 and up | critical |"):
        assert line in TEXT
    assert [severity_for(total) for total in (24, 25, 49, 50, 74, 75)] == [
        "low", "medium", "medium", "high", "high", "critical"]


def test_the_base_points_match_the_code() -> None:
    points = ", ".join(f"{name} {value}" for name, value in BASE_POINTS.items())
    assert f"| {points} |" in TEXT
