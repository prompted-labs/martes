"""Number extraction and matching for the write-up validator (design C-17).

``NORMALISER_VERSION`` names the rule, so a verdict can record which normaliser produced it
(``contracts/eval_verdict.py``).

The fixed normalisation, in this order:

1. Unicode NFKC (so a fullwidth digit or a subscript digit is the plain digit);
2. the minus sign U+2212 becomes ``-``;
3. a thousands separator (``1,234``) is dropped;
4. a number is a sign, digits, an optional decimal part and an optional exponent (``1.5e-3``);
5. a stated number matches a stored value when the value, **rounded half up to the number of
   decimal places the sentence states**, equals the stated number. ``1.1`` matches ``1.0996``;
   ``1.2`` does not match ``1.0996``; ``2`` matches ``1.9``.

A token is only a number when no letter, digit, underscore or dot runs into its front, so
``sp3``, ``HSE06`` and a version string such as ``v1.2.3`` give no number.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from martes.registry import Registry

__all__ = [
    "NORMALISER_VERSION",
    "canonical_value",
    "match_number",
    "matches_any",
    "normalise_text",
    "numbers_in",
]

# The version of the fixed normalisation this module implements. It is recorded on every
# ``eval_verdict`` row (``contracts/eval_verdict.py``: ``normaliser_version``), so a later change
# to the normalisation is visible in the record rather than silently changing what "the same
# number" means. Named after the instrument, as the splitter and matcher versions are.
NORMALISER_VERSION: Final = "martes.normaliser/1"

_NUMBER: Final = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>[-+]?)"
    r"(?P<int>\d{1,3}(?:,\d{3})+|\d+)"
    r"(?P<frac>\.\d+)?"
    r"(?:[eE](?P<exp>[-+]?\d{1,3}))?"
)
_MAX_PLACES: Final = 12
# A digit that is the exponent of a unit is part of the unit, not a stated number. Two forms, and
# nothing looser (a bare ``-3`` after a word stays a number):
#   * an explicit power mark straight after a letter or a bracket: ``cm^3``, ``Å^-3``, ``m^{-3}``,
#     ``cm**3`` (NFKC already turned ``cm³`` and ``m⁻³`` into ``cm3`` and ``m-3``);
#   * a negative exponent straight after a length-unit symbol: ``cm-3``, ``m-3``, ``Å-3``.
# ``cm3`` needs no rule: a digit that runs into a letter is already not a number.
_UNIT_POWER: Final = re.compile(r"(?<=[A-Za-zÅ)\]])(?:\^|\*\*)\{?[-+]?\d{1,3}\}?")
_UNIT_NEGATIVE: Final = re.compile(
    r"(?<![A-Za-z0-9_])(?P<unit>[pnµu]?m|[cdk]m|Å|Ang)-\d{1,3}(?![\dA-Za-z]|\.\d)"
)


def normalise_text(text: str) -> str:
    """NFKC with the Unicode minus folded to ``-``."""
    return unicodedata.normalize("NFKC", text).replace("−", "-")


def _without_unit_exponents(text: str) -> str:
    return _UNIT_NEGATIVE.sub(lambda m: m["unit"], _UNIT_POWER.sub("", text))


def numbers_in(text: str) -> tuple[Decimal, ...]:
    """Every number in ``text`` (already normalised), as an exact ``Decimal``, in order.

    A digit that is a unit's exponent (``g/cm^3``, ``Å^-3``, ``cm-3``) is not a number.
    """
    found: list[Decimal] = []
    for match in _NUMBER.finditer(_without_unit_exponents(text)):
        digits = match["int"].replace(",", "") + (match["frac"] or "")
        exponent = match["exp"] or "0"
        try:
            found.append(Decimal(f"{match['sign']}{digits}e{exponent}"))
        except InvalidOperation:  # pragma: no cover - the pattern admits only valid forms
            continue
    return tuple(found)


def match_number(stated: Decimal, value: float) -> bool:
    """``True`` when ``value`` rounds, at the precision ``stated`` carries, to ``stated``."""
    exponent = stated.as_tuple().exponent
    places = max(-exponent, 0) if isinstance(exponent, int) else 0
    if places > _MAX_PLACES:
        return False
    try:
        step = Decimal(1).scaleb(-places)
        return Decimal(repr(value)).quantize(step, rounding=ROUND_HALF_UP) == stated.quantize(step)
    except InvalidOperation:
        return False


def matches_any(stated: Decimal, values: Iterable[float]) -> bool:
    """``True`` when ``stated`` matches at least one of ``values``."""
    return any(match_number(stated, v) for v in values)


def canonical_value(
    value: float | None,
    unit: str | None,
    property_id: str | None,
    *,
    registry: Registry | None = None,
) -> float | None:
    """``value`` in its property's registry unit, or ``None`` when it cannot be expressed in it.

    The registry holds exactly one unit per property and **no conversion factors**, so
    canonicalisation here is identity-or-refuse: a value already in the registry unit passes
    through unchanged, and a value stated in any other unit is not number-matchable. That is the
    fail-closed direction (an unconvertible value refuses rather than guesses), and it is
    disclosed: a paper value reported in a convertible-but-different unit will be seen as
    ``number_unmatched`` until a conversion table lands. A composition record, or a paper claim
    that carries no value, has nothing to express and yields ``None``; a paper claim that does
    carry a value and its unit is canonicalised exactly like any other value.
    """
    if value is None or property_id is None:
        return None
    if registry is None:
        from martes.registry import package_registry

        registry = package_registry()
    registered = registry.get_property(property_id)
    if registered is None or registered.unit != unit:
        return None
    return value
