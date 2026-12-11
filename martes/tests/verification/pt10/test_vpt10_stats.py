"""The verifier's own tests for the Clopper-Pearson bounds and the percentiles (S-53v-pt10).

Three independent routes to the same number are compared:

1. this package's Beta-quantile inversion (``vpt10_stats.clopper_pearson_upper``);
2. the harness's bisection on a log-space binomial CDF (``proving.pt10.stats``);
3. an exact-integer binomial CDF inverted by bisection (``vpt10_stats.binomial_cdf_exact``).

Agreement between three routes that share no code is the evidence that the harness's bounds are
right; a disagreement would be a finding, not something to adjust here.
"""

from __future__ import annotations

import math

import pytest

from proving.pt10 import stats as harness_stats
from verification.pt10.vpt10_stats import (
    beta_quantile,
    beta_regularized_cdf,
    binomial_cdf_exact,
    clopper_pearson_interval,
    clopper_pearson_upper,
    percentile_linear,
    percentile_nearest_rank,
)


def _exact_upper(k: int, n: int, alpha: float) -> float:
    """The upper bound found by inverting the exact binomial CDF (a third route)."""
    low, high = 0.0, 1.0
    for _ in range(200):
        mid = (low + high) / 2.0
        if binomial_cdf_exact(k, n, mid) > alpha:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


def test_the_zero_of_n_bound_has_the_closed_form() -> None:
    """Zero of n: the one-sided bound is ``1 - alpha ** (1 / n)``."""
    for n in (2, 30, 60, 518, 2072):
        assert clopper_pearson_upper(0, n, 0.05) == pytest.approx(1.0 - 0.05 ** (1.0 / n), abs=1e-9)


def test_the_amendments_worked_examples_hold() -> None:
    """The figures the harness's own docstring quotes, checked from the amendment's own text."""
    # "zero in n is about 3/n: 0 of 60 gives about 4.9%, 0 of 2,072 about 0.14%"
    assert clopper_pearson_upper(0, 60) == pytest.approx(0.0487, abs=5e-4)
    assert clopper_pearson_upper(0, 2072) == pytest.approx(0.00144, abs=5e-5)
    # the two-sided reading: "1 of 30 gives about 17%" -- the exact value is 0.17217
    assert clopper_pearson_upper(1, 30, 0.025) == pytest.approx(0.17217, abs=5e-4)


def test_a_full_rate_has_an_upper_bound_of_one() -> None:
    assert clopper_pearson_upper(30, 30) == 1.0
    assert clopper_pearson_upper(2072, 2072) == 1.0


def test_the_two_readings_are_never_conflated() -> None:
    """The one-sided 95% bound is always below the two-sided 95% upper bound."""
    for k, n in ((0, 60), (1, 30), (10, 2072), (5, 518), (0, 518)):
        one_sided = clopper_pearson_upper(k, n, 0.05)
        two_sided = clopper_pearson_upper(k, n, 0.025)
        assert one_sided < two_sided


def test_the_beta_and_the_binomial_routes_agree() -> None:
    """The Beta-quantile inversion and the exact binomial inversion agree everywhere."""
    for k, n in ((0, 60), (1, 30), (3, 40), (5, 518), (10, 2072), (40, 518), (120, 2072)):
        assert clopper_pearson_upper(k, n) == pytest.approx(_exact_upper(k, n, 0.05), abs=1e-9)
        assert clopper_pearson_upper(k, n, 0.025) == pytest.approx(
            _exact_upper(k, n, 0.025), abs=1e-9
        )


def test_the_verifier_and_the_harness_agree_on_every_rate_the_gates_report() -> None:
    """Every (k, n) pair a PT-10 rate can take, on both readings."""
    grid = [(k, n) for n in (24, 30, 40, 60, 100, 518, 2072) for k in range(0, min(n, 41) + 1)]
    grid += [(1, 30), (10, 2072), (518, 518), (2072, 2072)]
    for k, n in grid:
        mine = clopper_pearson_upper(k, n, 0.05)
        theirs = harness_stats.clopper_pearson_upper(k, n, 0.05)
        assert mine == pytest.approx(theirs, abs=1e-9), (k, n)
        mine_two = clopper_pearson_upper(k, n, 0.025)
        theirs_two = harness_stats.clopper_pearson_upper(k, n, 0.025)
        assert mine_two == pytest.approx(theirs_two, abs=1e-9), (k, n)


def test_the_harness_reports_both_readings_under_distinct_names() -> None:
    """``rate_bounds`` names the two readings separately, so a reader cannot confuse them."""
    bounds = harness_stats.rate_bounds(1, 30).as_dict()
    assert bounds["upper_95_one_sided"] == pytest.approx(
        clopper_pearson_upper(1, 30, 0.05), abs=1e-6
    )
    assert bounds["upper_two_sided_95"] == pytest.approx(
        clopper_pearson_upper(1, 30, 0.025), abs=1e-6
    )
    assert bounds["upper_95_one_sided"] < bounds["upper_two_sided_95"]


def test_the_interval_brackets_the_point_rate() -> None:
    for k, n in ((0, 60), (1, 30), (10, 2072), (518, 518)):
        lower, upper = clopper_pearson_interval(k, n)
        assert lower <= k / n <= upper


def test_the_beta_cdf_is_a_distribution_function() -> None:
    assert beta_regularized_cdf(2.0, 3.0, 0.0) == 0.0
    assert beta_regularized_cdf(2.0, 3.0, 1.0) == 1.0
    # Beta(2, 3) has density 12x(1-x)^2 and CDF 6x^2 - 8x^3 + 3x^4
    assert beta_regularized_cdf(2.0, 3.0, 0.5) == pytest.approx(0.6875, abs=1e-12)
    assert beta_regularized_cdf(2.0, 3.0, 0.25) == pytest.approx(
        6 * 0.0625 - 8 * 0.015625 + 3 * 0.00390625, abs=1e-12
    )
    # Beta(2, 3) is left-skewed, so its median is below one half
    assert beta_quantile(2.0, 3.0, 0.5) == pytest.approx(0.385727, abs=1e-5)


def test_the_nearest_rank_percentile_matches_the_harness() -> None:
    values = [float(v) for v in range(1, 519)]
    for q in (50, 95, 99):
        assert percentile_nearest_rank(values, q) == pytest.approx(
            harness_stats.percentile_nearest_rank(values, q)
        )


def test_the_nearest_rank_percentile_is_the_documented_rank() -> None:
    """The nearest rank of 518 values at p95 is the 493rd smallest."""
    values = [float(v) for v in range(1, 519)]
    assert percentile_nearest_rank(values, 95) == 493.0
    assert percentile_nearest_rank(values, 50) == 259.0


def test_the_nearest_rank_convention_is_the_conservative_one_for_an_upper_limit_gate() -> None:
    """Nearest rank never reads below the interpolating percentile.

    The G-lat bars are upper limits, so the convention the harness picked can only make the gate
    stricter; had it gone the other way the bars would have been looser than they read.
    """
    values = [500.0 + (v % 37) for v in range(518)]
    for q in (50, 95):
        assert percentile_nearest_rank(values, q) >= percentile_linear(values, q)


def test_the_g_lat_bars_do_not_flip_between_the_two_percentile_conventions() -> None:
    """The planted warm-latency population passes p50, p95 and max under **both** conventions."""
    values = [500.0 + (v % 100) for v in range(518)]
    for convention in (percentile_nearest_rank, percentile_linear):
        assert convention(values, 50) <= 2000.0
        assert convention(values, 95) <= 6000.0
        assert max(values) <= 15000.0


def test_the_percentile_conventions_can_move_a_bar_by_a_step() -> None:
    """The two conventions are not the same number, so the choice is a real choice.

    This is the size of the difference the G-lat bars would see if the convention were changed:
    at most the gap between two neighbouring order statistics.
    """
    values = [float(v) for v in range(1, 519)]
    gap = percentile_linear(values, 95) - percentile_nearest_rank(values, 95)
    assert gap == pytest.approx(0.0, abs=1.0)
    assert not math.isnan(gap)
