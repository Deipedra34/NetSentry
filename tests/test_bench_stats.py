"""Tests for the benchmark statistics (benchmarks/stats.py)."""

from __future__ import annotations

import statistics

import pytest

from benchmarks.stats import Summary, outlier_indexes, percentile, summarize


def test_basic_statistics() -> None:
    summary = summarize([10, 12, 11, 13, 9])
    assert summary.count == 5
    assert (summary.minimum, summary.maximum) == (9, 13)
    assert summary.median == 11
    assert summary.mean == 11
    assert summary.stdev == pytest.approx(statistics.stdev([10, 12, 11, 13, 9]))
    assert summary.cv == pytest.approx(summary.stdev / 11)
    assert summary.noisy is True  # cv is about 14%
    assert summary.outliers == ()


def test_percentiles_match_the_inclusive_method() -> None:
    values = [float(v) for v in range(1, 101)]
    expected = statistics.quantiles(values, n=100, method="inclusive")
    assert percentile(values, 0.95) == pytest.approx(expected[94])
    assert percentile(values, 0.99) == pytest.approx(expected[98])
    assert percentile(values, 0.0) == 1 and percentile(values, 1.0) == 100
    assert percentile([5.0, 7.0], 0.5) == 6.0


def test_a_steady_metric_is_not_noisy() -> None:
    summary = summarize([100.0, 101.0, 99.0, 100.5, 99.5])
    assert summary.cv is not None and summary.cv < 0.02
    assert summary.noisy is False


def test_the_noise_threshold_is_configurable() -> None:
    samples = [100, 104, 96, 103, 97]
    assert summarize(samples, noisy_threshold=0.10).noisy is False
    assert summarize(samples, noisy_threshold=0.01).noisy is True


def test_a_single_sample() -> None:
    summary = summarize([42.0])
    assert summary.stdev == 0.0 and summary.cv == 0.0
    assert summary.noisy is False
    assert summary.p95 == summary.p99 == summary.median == 42.0
    assert summary.outliers == ()


def test_outliers_are_reported_not_removed() -> None:
    samples = [10.0, 10.2, 9.9, 10.1, 10.0, 25.0]
    summary = summarize(samples)
    assert summary.outliers == (5,)
    assert summary.maximum == 25.0
    assert summary.mean == pytest.approx(sum(samples) / len(samples))


def test_too_few_samples_for_outliers() -> None:
    assert outlier_indexes([1.0, 2.0, 100.0]) == ()


def test_zero_mean() -> None:
    assert summarize([0.0, 0.0]).cv == 0.0
    varying = summarize([-1.0, 1.0])
    assert varying.cv is None and varying.noisy is True


@pytest.mark.parametrize("bad", [[], [float("nan")], [float("inf"), 1.0]])
def test_bad_samples(bad: list) -> None:
    with pytest.raises(ValueError):
        summarize(bad)


def test_percentile_arguments() -> None:
    with pytest.raises(ValueError):
        percentile([], 0.5)
    with pytest.raises(ValueError):
        percentile([1.0], 1.5)


def test_round_trip_through_a_dict() -> None:
    summary = summarize([1.0, 2.0, 3.0, 4.0, 50.0])
    assert Summary.from_dict(summary.to_dict()) == summary
