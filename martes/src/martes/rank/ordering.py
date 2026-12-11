"""Non-dominated fronts and the weighted order within them (design C-16; plan S-45).

**Missing is not zero (F-04).** A candidate with no usable value for a criterion is handled by
that criterion's missing rule, and no rule substitutes a number for the value:

* ``penalize`` -- *Pareto*: the missing value is worse than every observed value (and equal to
  another missing one), so it can never help a candidate dominate. *Weighted*: the criterion
  contributes 0 (the worst utility) while its weight stays in the denominator, so it can only
  lower a score. A missing value is never a raw ``0``: for a "minimize" property, ``0`` would be
  the best value there is.
* ``ignore`` -- *Pareto*: a missing value is incomparable to an observed one, so it neither
  dominates nor is dominated on that criterion. *Weighted*: the criterion is dropped for that
  candidate and the remaining weights stand in the denominator (the score is the weighted mean
  of what is observed).
* ``exclude`` -- the candidate has already left as ``missing_required``; if one reaches here it
  is read as ``penalize``.

Both comparisons are partial orders (the product of per-criterion partial orders), so dominance
is a strict partial order and the front peeling terminates.

**Utility** of an observed value is its min-max position among the candidates being ranked: 1 is
the best observed value in the direction of the criterion, 0 the worst; if every observed value
is equal the utility is 1 for all of them. The pool is the candidates that survived the hard
filters, so adding or removing an excluded candidate never moves a utility.

Scores are rounded to 12 decimals so that floating-point noise cannot decide an order; two
scores that agree to that precision tie, and the tie breaks on the canonical id. Sums use
``math.fsum``, so the result does not depend on summation order either.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Final

from martes.rank.candidates import Candidate
from martes.rank.settings import AppliedCriterion

__all__ = ["SCORE_DECIMALS", "fronts_of", "order_pool", "scores_of"]

SCORE_DECIMALS: Final = 12
_WORST: Final = -1

Level = int | None


def _levels(pool: Sequence[Candidate], criteria: Sequence[AppliedCriterion]) -> list[list[Level]]:
    """Per candidate, per criterion: a dense level (higher is better), -1 or ``None``."""
    table: list[list[Level]] = [[] for _ in pool]
    for criterion in criteria:
        observed = sorted({v for c in pool if (v := c.value_of(criterion.property)) is not None})
        rank_of = {value: index for index, value in enumerate(observed)}
        top = len(observed) - 1
        for row, candidate in zip(table, pool, strict=True):
            value = candidate.value_of(criterion.property)
            if value is None:
                row.append(None if criterion.missing_rule == "ignore" else _WORST)
            elif criterion.direction == "maximize":
                row.append(rank_of[value])
            else:
                row.append(top - rank_of[value])
    return table


def _dominates(left: Sequence[Level], right: Sequence[Level]) -> bool:
    strictly = False
    for a, b in zip(left, right, strict=True):
        if a is None or b is None:
            if a is None and b is None:
                continue
            return False
        if a < b:
            return False
        if a > b:
            strictly = True
    return strictly


def fronts_of(pool: Sequence[Candidate], criteria: Sequence[AppliedCriterion]) -> list[int]:
    """The 1-based non-dominated front of each candidate of ``pool`` (same order).

    Front 1 is every candidate no other candidate dominates; front 2 is what is left after
    removing front 1; and so on. With no criteria nothing dominates, so everything is front 1.
    """
    levels = _levels(pool, criteria)
    count = len(pool)
    dominated_by_count = [0] * count
    dominates_list: list[list[int]] = [[] for _ in range(count)]
    for i in range(count):
        for j in range(i + 1, count):
            if _dominates(levels[i], levels[j]):
                dominates_list[i].append(j)
                dominated_by_count[j] += 1
            elif _dominates(levels[j], levels[i]):
                dominates_list[j].append(i)
                dominated_by_count[i] += 1
    fronts = [0] * count
    current = [i for i in range(count) if dominated_by_count[i] == 0]
    number = 1
    while current:
        following: list[int] = []
        for i in current:
            fronts[i] = number
            for j in dominates_list[i]:
                dominated_by_count[j] -= 1
                if dominated_by_count[j] == 0:
                    following.append(j)
        current = following
        number += 1
    return fronts


def _utilities(
    pool: Sequence[Candidate], criteria: Sequence[AppliedCriterion]
) -> list[list[float | None]]:
    table: list[list[float | None]] = [[] for _ in pool]
    for criterion in criteria:
        values = [c.value_of(criterion.property) for c in pool]
        seen = [v for v in values if v is not None]
        low, high = (min(seen), max(seen)) if seen else (0.0, 0.0)
        span = high - low
        for row, value in zip(table, values, strict=True):
            if value is None:
                row.append(None if criterion.missing_rule == "ignore" else 0.0)
            elif span == 0.0:
                row.append(1.0)
            elif criterion.direction == "maximize":
                row.append((value - low) / span)
            else:
                row.append((high - value) / span)
    return table


def scores_of(
    pool: Sequence[Candidate],
    criteria: Sequence[AppliedCriterion],
    weights: Sequence[float],
) -> list[float]:
    """The weighted score of each candidate (see the module docstring), rounded."""
    utilities = _utilities(pool, criteria)
    scores: list[float] = []
    for row in utilities:
        weighted = [(w, u) for w, u in zip(weights, row, strict=True) if u is not None]
        total = math.fsum(w for w, _ in weighted)
        scores.append(
            round(math.fsum(w * u for w, u in weighted) / total, SCORE_DECIMALS) if total else 0.0
        )
    return scores


def order_pool(
    pool: Sequence[Candidate], fronts: Sequence[int], scores: Sequence[float]
) -> list[int]:
    """Indices of ``pool`` in ranking order: front, then score (high first), then canonical id."""
    return sorted(range(len(pool)), key=lambda i: (fronts[i], -scores[i], pool[i].canonical_id))
