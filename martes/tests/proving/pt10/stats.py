"""Exact statistics for the PT-10 gates (G1 amendment 1 section 4; plan S-52a).

* ``clopper_pearson_upper`` -- the exact (Clopper-Pearson) upper confidence bound of a binomial
  rate, by bisection on the exact binomial distribution. Two readings are exposed because the
  amendment text uses both: the **one-sided 95%** bound (``alpha = 0.05``; zero in ``n`` is about
  ``3/n``: 0 of 60 gives about 4.9%, 0 of 2,072 about 0.14%) and the bound of the **two-sided 95%**
  interval (``alpha = 0.025``; 1 of 30 gives about 17%). ``rate_bounds`` returns both under their
  own names, so a reader never mistakes one for the other.
* ``percentile_nearest_rank`` -- the nearest-rank percentile (the smallest value with at least
  ``q`` percent of the sample at or below it). It is conservative for an upper-limit gate and
  involves no interpolation. The method name is recorded with every figure.

Pure functions over numbers: no text, no I/O.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Final

__all__ = [
    "PERCENTILE_METHOD",
    "RateBounds",
    "binomial_cdf",
    "clopper_pearson_upper",
    "percentile_nearest_rank",
    "rate_bounds",
]

PERCENTILE_METHOD: Final = "nearest_rank"
_ITERATIONS: Final = 200


def binomial_cdf(k: int, n: int, p: float) -> float:
    """``P(X <= k)`` for ``X ~ Binomial(n, p)``, summed in log space (``0 <= k <= n``)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    log_p, log_q = math.log(p), math.log1p(-p)
    total = 0.0
    for i in range(k + 1):
        log_term = (
            math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * log_p
        ) + (n - i) * log_q
        total += math.exp(log_term)
    return min(1.0, total)


def clopper_pearson_upper(k: int, n: int, alpha: float = 0.05) -> float:
    """The exact upper bound ``p_U`` with ``P(X <= k; n, p_U) = alpha`` (1.0 when ``k == n``)."""
    if n <= 0 or k < 0 or k > n:
        raise ValueError("a rate needs 0 <= k <= n and n >= 1")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha is in (0, 1)")
    if k == n:
        return 1.0
    low, high = 0.0, 1.0
    for _ in range(_ITERATIONS):
        mid = (low + high) / 2.0
        if binomial_cdf(k, n, mid) > alpha:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


class RateBounds:
    """A rate with both of its upper bounds (see the module docstring)."""

    __slots__ = ("k", "n", "rate", "upper_95_one_sided", "upper_two_sided_95")

    def __init__(self, k: int, n: int) -> None:
        self.k = k
        self.n = n
        self.rate = k / n
        self.upper_95_one_sided = clopper_pearson_upper(k, n, 0.05)
        self.upper_two_sided_95 = clopper_pearson_upper(k, n, 0.025)

    def as_dict(self) -> dict[str, float | int]:
        return {
            "k": self.k,
            "n": self.n,
            "rate": round(self.rate, 6),
            "upper_95_one_sided": round(self.upper_95_one_sided, 6),
            "upper_two_sided_95": round(self.upper_two_sided_95, 6),
        }


def rate_bounds(k: int, n: int) -> RateBounds:
    return RateBounds(k, n)


def percentile_nearest_rank(values: Sequence[float], q: float) -> float:
    """The ``q``-th percentile (``0 < q <= 100``) by the nearest-rank method."""
    if not values:
        raise ValueError("a percentile needs at least one value")
    if not 0.0 < q <= 100.0:
        raise ValueError("q is in (0, 100]")
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100.0 * len(ordered)))
    return ordered[rank - 1]
