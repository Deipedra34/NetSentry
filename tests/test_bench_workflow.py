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
    assert "concurrency" in workflow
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


def test_scheduled_runs_are_quick_and_time_limited() -> None:
    workflow = load()
    scale = workflow[True]["workflow_dispatch"]["inputs"]["scale"]
    assert scale["default"] == "quick" and scale["options"] == ["quick", "default"]
    job = workflow["jobs"]["benchmark"]
    assert job["timeout-minutes"] == "${{ inputs.scale == 'default' && 75 || 30 }}"
    choose = next(step["run"] for step in job["steps"] if step.get("id") == "choose")
    # no input at all, as on a schedule, means quick
    assert '"${SCALE_INPUT:-quick}"' in choose


def test_errors_are_never_ignored() -> None:
    assert "continue-on-error" not in WORKFLOW.read_text(encoding="utf-8")


def test_without_a_release_tag_only_the_current_commit_runs() -> None:
    steps = {step.get("name"): step for step in load()["jobs"]["benchmark"]["steps"]}
    for name in ("Prepare the base worktree", "Run the benchmarks on the base"):
        assert steps[name]["if"] == "steps.choose.outputs.base != ''"
    assert "no comparison" in steps["Compare and write the job summary"]["run"]


def test_a_regression_is_a_warning_and_a_failed_comparison_an_error() -> None:
    steps = {step.get("name"): step for step in load()["jobs"]["benchmark"]["steps"]}
    run = steps["Compare and write the job summary"]["run"]
    assert "--fail-on-regression" in run
    regressed, failed = run.split('elif [ "${status}" -ne 0 ]')
    assert "::warning::" in regressed and "exit 1" not in regressed.split("status=0")[1]
    assert "exit 1" in failed
