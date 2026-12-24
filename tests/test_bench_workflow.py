"""The benchmark workflow stays manual or scheduled, read-only and pinned."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "benchmark.yml"


def load() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_triggers_are_manual_and_weekly_only() -> None:
    triggers = load()[True]  # yaml reads the key `on` as True
    assert set(triggers) == {"workflow_dispatch", "schedule"}
    assert "base_ref" in triggers["workflow_dispatch"]["inputs"]


def test_permissions_secrets_and_pins() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    workflow = load()
    assert workflow["permissions"] == {"contents": "read"}
    assert "secrets." not in text and "pull_request" not in text
    job = workflow["jobs"]["benchmark"]
    assert job["timeout-minutes"] <= 120 and "concurrency" in workflow
    for step in job["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", step["uses"]), step["uses"]
        if step.get("uses", "").startswith("actions/checkout@"):
            assert step["with"]["persist-credentials"] is False
        # inputs reach shells only through env
        assert "inputs." not in step.get("run", "")


def test_the_current_pipeline_is_profiled_into_the_artifact() -> None:
    steps = load()["jobs"]["benchmark"]["steps"]
    runs = [step.get("run", "") for step in steps]
    assert any("python -m benchmarks profile" in run and "${RESULTS}/profile" in run for run in runs)
