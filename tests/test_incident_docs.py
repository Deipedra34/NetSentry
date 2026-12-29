"""docs/incidents.md keeps up with the code."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import yaml

from src.config import INCIDENT_NOTIFICATION_LIMITS, INCIDENTS_LIMITS, IncidentsConfig
from src.database import Database
from src.incidents.scoring import BASE_POINTS, severity_for
from src.incidents.stages import BUILTIN_STAGES, STAGE_LABELS
from src.incidents.store import SORTS
from src.web import create_app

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


def test_every_setting_is_documented_with_its_default() -> None:
    documented = dict(re.findall(r"^\| `([a-z_.]+)` \| `?([^|`]+?)`? \|", TEXT.split("## Settings")[1], re.MULTILINE))
    defaults = dataclasses.asdict(IncidentsConfig())
    defaults.update({f"notifications.{name}": value for name, value in defaults.pop("notifications").items()})
    assert {name: yaml.safe_load(value) for name, value in documented.items() if name in defaults} == defaults


def test_every_range_matches_the_code() -> None:
    for name, (low, high) in {**INCIDENTS_LIMITS, "notifications.cooldown_seconds":
                              INCIDENT_NOTIFICATION_LIMITS["cooldown_seconds"]}.items():
        row = next(line for line in TEXT.splitlines() if line.startswith(f"| `{name}` |"))
        assert row.split(" | ")[2].replace(",", "") == f"{low} to {high}", name


def test_every_endpoint_is_documented(tmp_path: Path) -> None:
    app = create_app(Database(tmp_path / "e.db"), incidents_config=IncidentsConfig())
    routes = {rule.rule.replace("<int:incident_id>", "<id>") for rule in app.url_map.iter_rules()
              if rule.rule.startswith("/api/incidents")}
    assert routes and routes <= set(re.findall(r"`(?:GET|POST) (/api/incidents[^`]*)`", TEXT))


def test_every_sort_order_is_documented() -> None:
    listed = TEXT.split("`sort`")[1].split(")")[0]
    assert set(re.findall(r"`(\w+)`", listed)) == set(SORTS)
