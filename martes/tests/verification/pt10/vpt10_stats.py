"""Independent statistics for the PT-10 gates (step S-53v-pt10).

Written from the gate definitions, not from the harness. Where the harness and this module use the
same mathematics, they use **different routes to it**, so agreement is evidence and disagreement is
a finding rather than a shared bug.

* ``clopper_pearson_upper`` -- the exact upper bound computed by **inverting the regularized
  incomplete beta function** (the Beta-quantile formulation of Clopper-Pearson: the upper limit is
  the ``1 - alpha`` quantile of ``Beta(k + 1, n - k)``). The harness
  (``proving.pt10.stats.clopper_pearson_upper``) instead **bisects a log-space binomial CDF**. Two
  routes, one number.
* ``clopper_pearson_interval`` -- both ends of the two-sided interval, from the Beta quantiles
  ``BetaInv(alpha / 2; k, n - k + 1)`` and ``BetaInv(1 - alpha / 2; k + 1, n - k)``.
* ``binomial_cdf_exact`` -- a **third** route: the binomial CDF summed with the exact integer
  binomial coefficients. Used only to cross-check the two above.
* ``percentile_nearest_rank`` -- the nearest-rank percentile the harness uses.
* ``percentile_linear`` -- the "type 7" (interpolating) percentile, carried so the G-lat bars can
  be tested for **method sensitivity**: a gate whose verdict flips between the two conventions is
  a gate whose verdict depends on an unpinned choice.

Pure functions over numbers: no text, no I/O, no daemon.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Final

__all__ = [
    "beta_quantile",
    "beta_regularized_cdf",
    "binomial_cdf_exact",
    "clopper_pearson_interval",
    "clopper_pearson_upper",
    "percentile_linear",
    "percentile_nearest_rank",
]

_TINY: Final = 1e-300
_EPS: Final = 3e-16
_MAX_ITER: Final = 300
_BISECTIONS: Final = 200


def _betacf(a: float, b: float, x: float) -> float:
    """The continued fraction of the incomplete beta function (Lentz's method)."""
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < _TINY:
        d = _TINY
    d = 1.0 / d
    h = d
    for m in range(1, _MAX_ITER):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < _TINY:
            d = _TINY
        c = 1.0 + aa / c
        if abs(c) < _TINY:
            c = _TINY
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < _TINY:
            d = _TINY
        c = 1.0 + aa / c
        if abs(c) < _TINY:
            c = _TINY
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _EPS:
            break
    return h


def beta_regularized_cdf(a: float, b: float, x: float) -> float:
    """The regularized incomplete beta function ``I_x(a, b)``."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_front = (
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x)
    )
    front = math.exp(log_front)
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def beta_quantile(a: float, b: float, p: float) -> float:
    """The ``p``-quantile of ``Beta(a, b)``, by bisection on ``I_x(a, b)``."""
    if a <= 0.0 or b <= 0.0:
        raise ValueError("beta_shape_invalid")
    if not 0.0 < p < 1.0:
        raise ValueError("beta_probability_invalid")
    low, high = 0.0, 1.0
    for _ in range(_BISECTIONS):
        mid = (low + high) / 2.0
        if beta_regularized_cdf(a, b, mid) < p:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


def clopper_pearson_upper(k: int, n: int, alpha: float = 0.05) -> float:
    """The exact upper confidence bound of a binomial rate (Clopper-Pearson).

    The one-sided 95% bound is the ``alpha = 0.05`` reading; the upper end of the two-sided 95%
    interval is the ``alpha = 0.025`` reading. The gate definitions name both readings, so both are
    exposed and never conflated.
    """
    if n <= 0 or k < 0 or k > n:
        raise ValueError("rate_needs_0_le_k_le_n")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha_invalid")
    if k == n:
        return 1.0
    return beta_quantile(k + 1, n - k, 1.0 - alpha)


def clopper_pearson_interval(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Both ends of the exact two-sided ``1 - alpha`` interval."""
    if n <= 0 or k < 0 or k > n:
        raise ValueError("rate_needs_0_le_k_le_n")
    lower = 0.0 if k == 0 else beta_quantile(k, n - k + 1, alpha / 2.0)
    upper = 1.0 if k == n else beta_quantile(k + 1, n - k, 1.0 - alpha / 2.0)
    return lower, upper


def binomial_cdf_exact(k: int, n: int, p: float) -> float:
    """``P(X <= k)`` for ``X ~ Binomial(n, p)``, summed with the exact integer coefficients."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    total = 0.0
    for i in range(k + 1):
        total += math.comb(n, i) * (p**i) * ((1.0 - p) ** (n - i))
    return min(1.0, total)


def percentile_nearest_rank(values: Sequence[float], q: float) -> float:
    """The nearest-rank percentile: the smallest value at or below which at least ``q`` percent of
    the sample lies."""
    if not values:
        raise ValueError("percentile_needs_values")
    if not 0.0 < q <= 100.0:
        raise ValueError("percentile_q_invalid")
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100.0 * len(ordered)))
    return ordered[rank - 1]


def percentile_linear(values: Sequence[float], q: float) -> float:
    """The interpolating ("type 7") percentile, carried only to test the G-lat bars for method
    sensitivity."""
    if not values:
        raise ValueError("percentile_needs_values")
    if not 0.0 < q <= 100.0:
        raise ValueError("percentile_q_invalid")
    ordered = sorted(values)
    size = len(ordered)
    if size == 1:
        return ordered[0]
    position = (q / 100.0) * (size - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[int(position)]
    weight = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * weight
