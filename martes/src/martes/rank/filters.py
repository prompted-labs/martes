"""Hard filters (design C-16; plan S-45): step 1 of the ranking order.

**The ranker applies every hard filter itself.** The source clients push only the required
elements down to a source (``plan_fetch``), so property ranges, excluded elements and formula
filters are all evaluated here, over the candidates the fetch stored.

A candidate leaves with one fixed reason:

* ``hard_filter`` -- a filter it can be shown to fail: an observed value outside a range, an
  excluded element present, a required element absent, a formula that does not match. The
  criterion is the property for a range, ``None`` for an element or formula filter;
* ``missing_required`` -- no definite failure, but a range filter's property has no usable value
  (missing or conflicting). A requirement that cannot be shown to hold is not met, and a missing
  value is never read as a pass. The criterion is that property.

A definite failure takes precedence over a missing value, so the reason does not depend on the
order the filters were written in. Ranges are inclusive at both ends.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction

from martes.contracts.query_spec import ElementFilter, FormulaFilter, HardFilter, PropertyRange
from martes.contracts.rank_result import ExclusionReason
from martes.rank.candidates import Candidate
from martes.rank.errors import RankInputInvalid
from martes.rank.formula import contains_composition, element_counts, same_composition

__all__ = ["CompiledFilters", "Verdict", "compile_filters", "hard_filter_verdict"]


@dataclass(frozen=True, slots=True)
class Verdict:
    reason: ExclusionReason
    criterion: str | None


@dataclass(frozen=True, slots=True)
class _Formula:
    parts: dict[str, Fraction]
    match: str


@dataclass(frozen=True, slots=True)
class CompiledFilters:
    ranges: tuple[PropertyRange, ...]
    elements: tuple[ElementFilter, ...]
    formulas: tuple[_Formula, ...]


def compile_filters(filters: Sequence[HardFilter]) -> CompiledFilters:
    """Parse the formula filters once; a formula that cannot be evaluated refuses the spec."""
    ranges: list[PropertyRange] = []
    elements: list[ElementFilter] = []
    formulas: list[_Formula] = []
    for hard in filters:
        if isinstance(hard, PropertyRange):
            ranges.append(hard)
        elif isinstance(hard, ElementFilter):
            elements.append(hard)
        elif isinstance(hard, FormulaFilter):
            parts = element_counts(hard.formula)
            if parts is None:
                raise RankInputInvalid("formula_filter_invalid")
            formulas.append(_Formula(parts, hard.match))
        else:  # pragma: no cover - HardFilter is a closed union
            raise RankInputInvalid("input_type")
    return CompiledFilters(tuple(ranges), tuple(elements), tuple(formulas))


def hard_filter_verdict(candidate: Candidate, compiled: CompiledFilters) -> Verdict | None:
    """Why ``candidate`` is removed by the hard filters, or ``None`` if it stays."""
    for bound in compiled.ranges:
        value = candidate.value_of(bound.property)
        if value is None:
            continue
        if (bound.minimum is not None and value < bound.minimum) or (
            bound.maximum is not None and value > bound.maximum
        ):
            return Verdict("hard_filter", bound.property)
    for element in compiled.elements:
        present = element.symbol in candidate.elements
        if present != (element.presence == "required"):
            return Verdict("hard_filter", None)
    if compiled.formulas:
        own = element_counts(candidate.formula)
        for formula in compiled.formulas:
            if own is None or not _formula_holds(own, formula):
                return Verdict("hard_filter", None)
    for bound in compiled.ranges:
        if candidate.value_of(bound.property) is None:
            return Verdict("missing_required", bound.property)
    return None


def _formula_holds(own: dict[str, Fraction], formula: _Formula) -> bool:
    if formula.match == "exact":
        return same_composition(own, formula.parts)
    return contains_composition(own, formula.parts)
