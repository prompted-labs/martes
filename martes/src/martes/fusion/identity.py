"""§4.2 identity join: one reduced-composition key, computed on both sides.

A candidate's formula (from ``cand:<formula>:sg<N>``) and a paper item's ``material_key`` are
each passed through :func:`reduced_composition`, so the join does not depend on whether M3
reduced a key: ``BaTiO3`` and ``Ba2|O6|Ti2`` both become ``Ba1|O3|Ti1``. The function parses a
strict composition only — a formula or a ``MaterialKey`` — and returns ``None`` for anything
else, including every raw paper surface string. That is the SEC-ND control: research focus and
helper vocabulary take :func:`focus_formula`'s output, never text a paper happened to print.

Match classes are closed (``des:177``): one candidate sharing the key is ``exact_unique``; two
or more (two polymorphs) is ``polymorph_ambiguous``, which is never a ranking value; none is
``unmatched``. An identity with a null key, or a model-assisted merge that no reviewer has
confirmed, is excluded before the join (M3 withholds those, ``m3r2:265-273``).

:class:`FusionError` lives here because this module owns the composition parser and therefore
its refusal; the fusion package has no errors module of its own in this step's write set.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal
from math import gcd
from typing import Final, Literal

from martes.contracts.entity_identity import EntityIdentity

__all__ = [
    "FusionError",
    "IdentityJoin",
    "MatchClass",
    "focus_formula",
    "identity_join",
    "match_class_for",
    "reduced_composition",
]

MatchClass = Literal["exact_unique", "polymorph_ambiguous", "unmatched"]

# A ``MaterialKey`` part (``Ba2``) and a plain formula (``Ba2O6Ti2``). Neither admits whitespace,
# punctuation or a sentence, which is what keeps a surface string out of the key.
_KEY_PART: Final = re.compile(r"([A-Z][a-z]?)(\d+(?:\.\d+)?)")
_FORMULA: Final = re.compile(r"(?:[A-Z][a-z]?(?:\d+(?:\.\d+)?)?)+")
_TERM: Final = re.compile(r"([A-Z][a-z]?)(\d+(?:\.\d+)?)?")
_MAX_KEY_LENGTH: Final = 512

_REASON_CODES: Final = {
    "focus_not_composition": "research focus takes a parsed composition, not a surface string",
    "coverage_window_size": "the coverage window is a non-negative whole number",
    "coverage_cell_invalid": "a coverage cell does not satisfy its contract",
    "agreement_value_missing": "an agreement value is absent where the rule needs one",
    "agreement_unit_missing": "a paper value travels with its unit",
    "agreement_unit_mismatch": "a paper value is not in the property's registry unit",
}


class FusionError(Exception):
    """A fusion input was refused. ``reason_code`` names it; the message is fixed (MF-4)."""

    exit_code = 4

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _REASON_CODES:
            raise ValueError("unknown fusion reason code")
        super().__init__(_REASON_CODES[reason_code])
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class IdentityJoin:
    """One identity's reduced key and how many of the run's candidates share it."""

    entity_id: str
    reduced_key: str
    match_class: MatchClass


def _amounts(text: str) -> dict[str, Decimal] | None:
    """The composition's symbol totals, or ``None`` when ``text`` is not a composition."""
    totals: dict[str, Decimal] = {}
    if "|" in text:
        parts = text.split("|")
        for part in parts:
            match = _KEY_PART.fullmatch(part)
            if match is None:
                return None
            _add(totals, match.group(1), match.group(2))
    else:
        if _FORMULA.fullmatch(text) is None:
            return None
        for symbol, count in _TERM.findall(text):
            _add(totals, symbol, count)
    return totals or None


def _add(totals: dict[str, Decimal], symbol: str, count: str) -> None:
    amount = Decimal(count) if count else Decimal(1)
    totals[symbol] = totals.get(symbol, Decimal(0)) + amount


def reduced_composition(text: object) -> str | None:
    """The reduced composition key for a formula or ``MaterialKey``, else ``None``.

    Integer counts are divided by their greatest common divisor, so a doubled cell reduces to
    the formula unit. A composition with a fractional amount is left unreduced: dividing it by
    a common factor would invent a chemistry the source did not state.
    """
    if type(text) is not str:
        return None
    totals = _amounts(text)
    if totals is None or any(amount <= 0 for amount in totals.values()):
        return None
    if all(amount == amount.to_integral_value() for amount in totals.values()):
        divisor = 0
        for amount in totals.values():
            divisor = gcd(divisor, int(amount))
        if divisor > 1:
            totals = {symbol: amount / divisor for symbol, amount in totals.items()}
    parts: list[str] = []
    for symbol in sorted(totals):
        shown = format(totals[symbol].normalize(), "f")
        parts.append(f"{symbol}{shown}")
    key = "|".join(parts)
    return key if len(key) <= _MAX_KEY_LENGTH else None


def focus_formula(text: object) -> str:
    """The reduced key that may reach web search or a helper prompt; refuse anything else."""
    key = reduced_composition(text)
    if key is None:
        raise FusionError("focus_not_composition")
    return key


def match_class_for(reduced_key: str, candidate_keys: Iterable[str]) -> MatchClass:
    """How many candidates share ``reduced_key``: one, more than one, or none."""
    count = sum(1 for key in candidate_keys if key == reduced_key)
    if count == 0:
        return "unmatched"
    return "exact_unique" if count == 1 else "polymorph_ambiguous"


def identity_join(
    identities: Iterable[EntityIdentity], candidate_formulas: Iterable[str]
) -> tuple[IdentityJoin, ...]:
    """Join each eligible identity to the run's candidates by reduced composition.

    A null key and an unconfirmed model-assisted merge are excluded, never guessed at. The
    result is in ``entity_id`` order.
    """
    keys = [
        key
        for key in (reduced_composition(formula) for formula in candidate_formulas)
        if key is not None
    ]
    joined: list[IdentityJoin] = []
    for identity in identities:
        if identity.material_key is None:
            continue
        if identity.model_assisted and identity.review_status != "confirmed":
            continue
        key = reduced_composition(identity.material_key)
        if key is None:
            continue
        joined.append(IdentityJoin(identity.entity_id, key, match_class_for(key, keys)))
    return tuple(sorted(joined, key=lambda join: (join.entity_id, join.reduced_key)))
