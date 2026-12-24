"""``python -m benchmarks compare A.json B.json``: what changed from A to B.

- Runs on different traffic are not comparable: a different seed,
  profile or packet count (or scale or host count) is refused.
- A different machine, OS or Python is allowed with a warning: the
  numbers then mix code and environment changes.
- Each metric present in both is classified by its median: improved,
  regressed or unchanged within the tolerance (10% by default). When
  either side is noisy the tolerance is widened to twice the larger
  coefficient of variation, and the row says so.
- The exit status is 0 unless --fail-on-regression is given and a metric
  regressed with neither side noisy.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from benchmarks.environment import COMPARABLE_KEYS
from benchmarks.report import fmt
from benchmarks.results import HIGHER_IS_BETTER, Metric, Result

DEFAULT_TOLERANCE = 0.10
# settings two runs must share for their numbers to mean the same thing
MATCHING_SETTINGS = ("seed", "profile", "packets", "hosts", "scale", "event_share")

IMPROVED = "improved"
REGRESSED = "regressed"
UNCHANGED = "unchanged"


class NotComparable(ValueError):
    """The two results ran on different traffic."""


@dataclass
class Row:
    name: str
    unit: str
    base_median: float
    head_median: float
    median_change: Optional[float]
    p95_change: Optional[float]
    status: str
    tolerance: float
    widened: bool
    noisy: bool


@dataclass
class Comparison:
    rows: List[Row]
    only_base: List[str]
    only_head: List[str]
    warnings: List[str]

    @property
    def failing(self) -> List[Row]:
        """Regressions that count: neither side noisy."""
        return [row for row in self.rows if row.status == REGRESSED and not row.noisy]


def change(base: float, head: float) -> Optional[float]:
    """(head - base) / |base|, or None when base is 0."""
    if base == 0:
        return None if head != 0 else 0.0
    return (head - base) / abs(base)


def check_comparable(base: Result, head: Result) -> List[str]:
    """Raises NotComparable for different traffic; returns environment warnings."""
    different = [key for key in MATCHING_SETTINGS if base.settings.get(key) != head.settings.get(key)]
    if different:
        detail = ", ".join(f"{key} {base.settings.get(key)!r} vs {head.settings.get(key)!r}" for key in different)
        raise NotComparable(f"the runs used different traffic ({detail}); compare runs of the same settings")
    warnings = []
    for key in COMPARABLE_KEYS:
        if base.environment.get(key) != head.environment.get(key):
            warnings.append(f"different {key}: {base.environment.get(key)!r} vs {head.environment.get(key)!r}; "
                            "differences mix code and environment")
    return warnings


def classify(metric_base: Metric, metric_head: Metric, tolerance: float) -> Row:
    a, b = metric_base.summary, metric_head.summary
    noisy = a.noisy or b.noisy
    widened = False
    if noisy:
        spread = 2 * max(a.cv or 0.0, b.cv or 0.0)
        if spread > tolerance:
            tolerance, widened = spread, True
    median_change = change(a.median, b.median)
    status = UNCHANGED
    if median_change is None:
        status = REGRESSED if metric_base.direction != HIGHER_IS_BETTER else IMPROVED
    else:
        better = median_change if metric_base.direction == HIGHER_IS_BETTER else -median_change
        if better > tolerance:
            status = IMPROVED
        elif better < -tolerance:
            status = REGRESSED
    return Row(metric_base.name, metric_base.unit, a.median, b.median, median_change, change(a.p95, b.p95),
               status, tolerance, widened, noisy)


def compare(base: Result, head: Result, tolerance: float = DEFAULT_TOLERANCE) -> Comparison:
    warnings = check_comparable(base, head)
    head_names = {metric.name for metric in head.metrics}
    base_names = {metric.name for metric in base.metrics}
    rows = []
    for metric in base.metrics:
        other = head.metric(metric.name)
        if other is not None:
            rows.append(classify(metric, other, tolerance))
    return Comparison(
        rows=rows,
        only_base=sorted(base_names - head_names),
        only_head=sorted(head_names - base_names),
        warnings=warnings,
    )


def _percent(value: Optional[float]) -> str:
    return "-" if value is None else f"{value * 100:+.1f}%"


def _status(row: Row) -> str:
    if row.widened:
        return f"{row.status} (noisy: tolerance widened to {row.tolerance * 100:.0f}%)"
    if row.noisy:
        return f"{row.status} (noisy)"
    return row.status


HEADER = ["metric", "unit", "A median", "B median", "median", "p95", "result"]


def _table(comparison: Comparison) -> List[List[str]]:
    return [[row.name, row.unit, fmt(row.base_median), fmt(row.head_median), _percent(row.median_change),
             _percent(row.p95_change), _status(row)] for row in comparison.rows]


def _summary_lines(comparison: Comparison, tolerance: float) -> List[str]:
    counts = {status: sum(1 for row in comparison.rows if row.status == status)
              for status in (IMPROVED, REGRESSED, UNCHANGED)}
    lines = [f"{counts[IMPROVED]} improved, {counts[REGRESSED]} regressed, {counts[UNCHANGED]} unchanged "
             f"(tolerance {tolerance * 100:.0f}%, wider for noisy metrics)"]
    lines += [f"warning: {warning}" for warning in comparison.warnings]
    if comparison.only_base:
        lines.append("only in A: " + ", ".join(comparison.only_base))
    if comparison.only_head:
        lines.append("only in B: " + ", ".join(comparison.only_head))
    return lines


def format_text(comparison: Comparison, tolerance: float = DEFAULT_TOLERANCE) -> str:
    table = [HEADER, *_table(comparison)]
    widths = [max(len(row[col]) for row in table) for col in range(len(HEADER))]
    numeric = {2, 3, 4, 5}
    lines = []
    for index, row in enumerate(table):
        lines.append("  ".join(cell.rjust(widths[c]) if c in numeric else cell.ljust(widths[c])
                               for c, cell in enumerate(row)).rstrip())
        if index == 0:
            lines.append("  ".join("-" * width for width in widths))
    return "\n".join(lines + [""] + _summary_lines(comparison, tolerance)) + "\n"


def format_markdown(comparison: Comparison, tolerance: float = DEFAULT_TOLERANCE) -> str:
    lines = ["| " + " | ".join(HEADER) + " |", "|---|---|---:|---:|---:|---:|---|"]
    for row in _table(comparison):
        lines.append("| " + " | ".join([f"`{row[0]}`", *row[1:]]) + " |")
    return "\n".join(lines + [""] + [f"- {line}" for line in _summary_lines(comparison, tolerance)]) + "\n"
