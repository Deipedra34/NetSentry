"""compare on synthetic result files: classification with the tolerance,
widening for noisy metrics, refusals, environment warnings and the exit
status."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Dict, List

import pytest

from benchmarks import cli
from benchmarks.compare import IMPROVED, REGRESSED, UNCHANGED, NotComparable, change, compare
from benchmarks.results import Result, make_metric, write_result

ENV = {"cpu_model": "Test CPU", "cpu_count": 8, "os": "Linux", "os_release": "6", "python_version": "3.13.1",
       "python_implementation": "CPython"}
SETTINGS = {"seed": 1, "profile": "benign_mix", "packets": 1000, "hosts": 10, "scale": "quick",
            "event_share": 0.005}


def result(metrics: Dict[str, List[float]], direction: str = "higher", env: Dict | None = None,
           **settings: object) -> Result:
    made = Result(environment={**ENV, **(env or {})}, settings={**SETTINGS, **settings})
    for name, samples in metrics.items():
        made.add(make_metric(name, "x", direction, samples))
    return made


STEADY = [100.0, 101.0, 99.0, 100.0, 100.5]


def scaled(factor: float) -> List[float]:
    return [value * factor for value in STEADY]


@pytest.mark.parametrize("direction,factor,expected", [
    ("higher", 1.2, IMPROVED), ("higher", 0.8, REGRESSED), ("higher", 1.05, UNCHANGED),
    ("lower", 0.8, IMPROVED), ("lower", 1.2, REGRESSED), ("lower", 0.95, UNCHANGED),
])
def test_classification(direction: str, factor: float, expected: str) -> None:
    [row] = compare(result({"m": STEADY}, direction), result({"m": scaled(factor)}, direction)).rows
    assert row.status == expected and not row.noisy
    assert row.median_change == pytest.approx(factor - 1)


def test_noisy_metrics_widen_the_tolerance_and_never_fail() -> None:
    noisy = [50.0, 150.0, 100.0, 60.0, 140.0]
    comparison = compare(result({"m": noisy}), result({"m": [v * 0.75 for v in noisy]}))
    [row] = comparison.rows
    assert row.noisy and row.widened and row.tolerance > 0.5 and row.status == UNCHANGED
    assert comparison.failing == []


def test_a_noisy_regression_beyond_the_widened_tolerance_is_shown_but_does_not_count() -> None:
    noisy = [90.0, 110.0, 100.0, 95.0, 125.0]
    [row] = compare(result({"m": noisy}), result({"m": [v * 0.3 for v in noisy]})).rows
    assert row.status == REGRESSED and row.noisy


def test_metrics_in_only_one_run_are_listed() -> None:
    comparison = compare(result({"a": STEADY, "b": STEADY}), result({"b": STEADY, "c": STEADY}))
    assert [row.name for row in comparison.rows] == ["b"]
    assert comparison.only_base == ["a"] and comparison.only_head == ["c"]


@pytest.mark.parametrize("key,value", [("seed", 2), ("profile", "flood"), ("packets", 999)])
def test_different_traffic_is_refused(key: str, value: object) -> None:
    with pytest.raises(NotComparable, match=key):
        compare(result({"m": STEADY}), result({"m": STEADY}, **{key: value}))


def test_a_different_environment_is_a_warning() -> None:
    comparison = compare(result({"m": STEADY}), result({"m": STEADY}, env={"cpu_model": "Other CPU"}))
    assert len(comparison.warnings) == 1 and "cpu_model" in comparison.warnings[0]


def test_change_edge_cases() -> None:
    assert change(0.0, 0.0) == 0.0 and change(0.0, 1.0) is None and change(-2.0, -1.0) == pytest.approx(0.5)


def files(tmp_path: Path, head: Result, base: Result | None = None) -> List[str]:
    return [str(write_result(base or result({"m": STEADY}), tmp_path / "a.json")),
            str(write_result(head, tmp_path / "b.json"))]


def test_command_exit_status(tmp_path: Path) -> None:
    regressed = files(tmp_path, result({"m": scaled(0.5)}))
    out = io.StringIO()
    assert cli.main(["compare", *regressed], out) == 0
    assert "regressed" in out.getvalue() and "-50.0%" in out.getvalue()
    assert cli.main(["compare", *regressed, "--fail-on-regression"], io.StringIO()) == 1
    improved = files(tmp_path, result({"m": scaled(2.0)}))
    assert cli.main(["compare", *improved, "--fail-on-regression"], io.StringIO()) == 0


def test_command_markdown_output_and_refusals(tmp_path: Path) -> None:
    paths = files(tmp_path, result({"m": STEADY}, env={"os": "Windows"}))
    out = io.StringIO()
    assert cli.main(["compare", *paths, "--format", "markdown", "--output", str(tmp_path / "c.md")], out) == 0
    text = (tmp_path / "c.md").read_text(encoding="utf-8")
    assert text == out.getvalue() and "| `m` |" in text and "- warning: different os" in text
    for argv in ([*files(tmp_path, result({"m": STEADY}, seed=9))], [*paths[:1], str(tmp_path / "none.json")],
                 [*paths, "--tolerance", "-1"]):
        out = io.StringIO()
        assert cli.main(["compare", *argv], out) == 2 and out.getvalue().startswith("error:")
