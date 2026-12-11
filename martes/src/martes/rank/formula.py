"""Formula arithmetic for the formula and element filters (design C-16; plan S-45).

A formula is parsed to exact element counts (``Fraction``, so ``Li0.5CoO2`` has no rounding), with
parentheses and group multipliers. Two questions are asked of it:

* ``same_composition`` -- equal element *ratios*: ``TiO2`` and ``Ti2O4`` are the same composition;
* ``contains_composition`` -- the filter formula's counts fit inside the candidate's, element by
  element (the candidate's formula as the database reports it, which is the reduced formula).

Pure: no I/O, no clock, no randomness.
"""

from __future__ import annotations

import re
from fractions import Fraction
from typing import Final

__all__ = ["contains_composition", "element_counts", "same_composition"]

_TOKEN: Final = re.compile(r"([A-Z][a-z]?)(\d+(?:\.\d+)?)?|([()])(\d+(?:\.\d+)?)?")
_MAX_DEPTH: Final = 8


def element_counts(formula: str) -> dict[str, Fraction] | None:
    """Exact element counts of ``formula``, or ``None`` if it is not a balanced formula."""
    stack: list[dict[str, Fraction]] = [{}]
    position = 0
    while position < len(formula):
        match = _TOKEN.match(formula, position)
        if match is None:
            return None
        position = match.end()
        symbol, count, paren, multiplier = match.groups()
        if symbol is not None:
            top = stack[-1]
            top[symbol] = top.get(symbol, Fraction(0)) + (Fraction(count) if count else 1)
        elif paren == "(":
            if multiplier is not None or len(stack) > _MAX_DEPTH:
                return None
            stack.append({})
        else:
            if len(stack) < 2:
                return None
            group = stack.pop()
            factor = Fraction(multiplier) if multiplier else Fraction(1)
            top = stack[-1]
            for element, amount in group.items():
                top[element] = top.get(element, Fraction(0)) + amount * factor
    if len(stack) != 1 or not stack[0] or any(v <= 0 for v in stack[0].values()):
        return None
    return stack[0]


def _ratio(counts: dict[str, Fraction]) -> dict[str, Fraction]:
    smallest = min(counts.values())
    return {element: amount / smallest for element, amount in counts.items()}


def same_composition(left: dict[str, Fraction], right: dict[str, Fraction]) -> bool:
    return _ratio(left) == _ratio(right)


def contains_composition(whole: dict[str, Fraction], part: dict[str, Fraction]) -> bool:
    return all(whole.get(element, Fraction(0)) >= amount for element, amount in part.items())
