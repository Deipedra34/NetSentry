"""Statistics of one metric's samples.

Percentiles interpolate linearly between the closest ranks (the
"inclusive" method of statistics.quantiles). Outliers are found with
Tukey's fences and reported, never removed: every statistic covers every
sample (docs/performance-design.md "Statistics").
"""

from __future__ import annotations

import math
import statistics
from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional, Sequence, Tuple

TUKEY_K = 1.5
# below this many samples quartiles mean little, so no outliers are flagged
MIN_SAMPLES_FOR_OUTLIERS = 4


@dataclass(frozen=True)
class Summary:
    """The statistics of one metric. cv is the coefficient of variation
    (stdev / mean), None when the mean is 0 but the samples vary."""

    count: int
    minimum: float
    maximum: float
    median: float
    mean: float
    p95: float
    p99: float
    stdev: float
    cv: Optional[float]
    noisy: bool
    noisy_threshold: float
    outliers: Tuple[int, ...]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["outliers"] = list(self.outliers)
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Summary:
        values = dict(data)
        values["outliers"] = tuple(values.get("outliers", ()))
        return cls(**values)


def percentile(ordered: Sequence[float], fraction: float) -> float:
    """The fraction-th percentile (0..1) of already sorted values."""
    if not ordered:
        raise ValueError("no samples")
    if not 0.0 <= fraction <= 1.0:
        raise ValueError("fraction must be between 0 and 1")
    position = (len(ordered) - 1) * fraction
    low = math.floor(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def outlier_indexes(samples: Sequence[float]) -> Tuple[int, ...]:
    """Positions of the samples outside Tukey's fences (more than 1.5
    interquartile ranges below the first or above the third quartile)."""
    if len(samples) < MIN_SAMPLES_FOR_OUTLIERS:
        return ()
    ordered = sorted(samples)
    q1, q3 = percentile(ordered, 0.25), percentile(ordered, 0.75)
    spread = q3 - q1
    low, high = q1 - TUKEY_K * spread, q3 + TUKEY_K * spread
    return tuple(index for index, value in enumerate(samples) if value < low or value > high)


def summarize(samples: Sequence[float], noisy_threshold: float = 0.10) -> Summary:
    """The Summary of samples. One sample gives a standard deviation of 0
    and can't be noisy. Raises ValueError for no samples or a sample that
    isn't a finite number."""
    if not samples:
        raise ValueError("no samples")
    values = [float(value) for value in samples]
    if not all(math.isfinite(value) for value in values):
        raise ValueError("samples must be finite numbers")
    ordered = sorted(values)
    mean = statistics.fmean(values)
    stdev = statistics.stdev(values) if len(values) > 1 else 0.0
    if mean != 0:
        cv: Optional[float] = stdev / abs(mean)
    else:
        cv = 0.0 if stdev == 0 else None
    noisy = cv is None or cv > noisy_threshold
    return Summary(
        count=len(values),
        minimum=ordered[0],
        maximum=ordered[-1],
        median=statistics.median(ordered),
        mean=mean,
        p95=percentile(ordered, 0.95),
        p99=percentile(ordered, 0.99),
        stdev=stdev,
        cv=cv,
        noisy=noisy,
        noisy_threshold=noisy_threshold,
        outliers=outlier_indexes(values),
    )
