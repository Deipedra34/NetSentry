"""Result files: JSON with a schema version, stable metric names, units,
raw samples and their statistics.

Nothing is rounded here; benchmarks/report.py rounds for people. A file
records the environment and the settings of its run (see
docs/performance-design.md), so compare.py can tell whether two files
can be compared at all.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from benchmarks.stats import Summary, summarize

SCHEMA_VERSION = 1
TOOL = "netsentry-benchmarks"
LOWER_IS_BETTER = "lower"
HIGHER_IS_BETTER = "higher"
_DIRECTIONS = (LOWER_IS_BETTER, HIGHER_IS_BETTER)


class ResultError(ValueError):
    """A result file can't be read: not JSON, another schema, or damaged."""


@dataclass
class Metric:
    """One measured quantity. name is stable across runs (it is what
    compare.py matches on); params says what it was measured on."""

    name: str
    unit: str
    direction: str
    samples: List[float]
    summary: Summary
    params: Dict[str, Any] = field(default_factory=dict)
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "unit": self.unit,
            "direction": self.direction,
            "description": self.description,
            "params": self.params,
            "samples": self.samples,
            "stats": self.summary.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Metric:
        return cls(
            name=data["name"],
            unit=data["unit"],
            direction=data["direction"],
            samples=list(data["samples"]),
            summary=Summary.from_dict(data["stats"]),
            params=dict(data.get("params", {})),
            description=data.get("description", ""),
        )


def make_metric(
    name: str,
    unit: str,
    direction: str,
    samples: Sequence[float],
    noisy_threshold: float = 0.10,
    params: Optional[Dict[str, Any]] = None,
    description: str = "",
) -> Metric:
    """A Metric with its statistics computed from samples."""
    if direction not in _DIRECTIONS:
        raise ValueError(f"direction must be one of {_DIRECTIONS}")
    values = [float(value) for value in samples]
    return Metric(name, unit, direction, values, summarize(values, noisy_threshold), dict(params or {}),
                  description)


@dataclass
class Check:
    """A pass/fail outcome a benchmark asserts (a memory bound, the time
    budget disabling a slow plugin, ...), with a message for people."""

    name: str
    passed: bool
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "message": self.message}


@dataclass
class Result:
    """Everything one run wrote."""

    environment: Dict[str, Any]
    settings: Dict[str, Any]
    metrics: List[Metric] = field(default_factory=list)
    checks: List[Check] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    errors: List[Dict[str, str]] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION

    def add(self, metric: Metric) -> None:
        if any(existing.name == metric.name for existing in self.metrics):
            raise ValueError(f"metric {metric.name} is recorded twice")
        self.metrics.append(metric)

    def metric(self, name: str) -> Optional[Metric]:
        return next((metric for metric in self.metrics if metric.name == name), None)

    @property
    def failed_checks(self) -> List[Check]:
        return [check for check in self.checks if not check.passed]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": TOOL,
            "environment": self.environment,
            "settings": self.settings,
            "metrics": [metric.to_dict() for metric in self.metrics],
            "checks": [check.to_dict() for check in self.checks],
            "notes": list(self.notes),
            "errors": list(self.errors),
        }

    @classmethod
    def from_dict(cls, data: Any) -> Result:
        if not isinstance(data, dict) or data.get("tool") != TOOL:
            raise ResultError("not a NetSentry benchmark result")
        version = data.get("schema_version")
        if version != SCHEMA_VERSION:
            raise ResultError(f"schema version {version!r} is not supported (this tool reads {SCHEMA_VERSION})")
        try:
            return cls(
                environment=dict(data["environment"]),
                settings=dict(data["settings"]),
                metrics=[Metric.from_dict(item) for item in data["metrics"]],
                checks=[Check(**item) for item in data.get("checks", [])],
                notes=list(data.get("notes", [])),
                errors=list(data.get("errors", [])),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ResultError(f"damaged result file: {exc}") from None


def write_result(result: Result, path: Path) -> Path:
    """Writes result as JSON at path (parents created); returns path.
    NaN and infinity are refused rather than written as invalid JSON."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(result.to_dict(), indent=2, allow_nan=False, sort_keys=False)
    path.write_text(text + "\n", encoding="utf-8")
    return path


def read_result(path: Path) -> Result:
    """Reads a result file. Raises ResultError if it isn't one."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ResultError(f"{Path(path).name}: {exc}") from None
    return Result.from_dict(data)
