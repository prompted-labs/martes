"""The pinned normalisation for the value/property provenance limbs (the design record).

The design fixed this function rather than leaving it to prose: the negative fixtures are only
meaningful if "the number in the sentence" has one definition:

    normalise(text) = NFC -> casefold -> U+2212 MINUS to '-', U+00B7 MIDDLE DOT to '*'
                      -> whitespace runs collapsed to one space -> stripped
    numeric_token   = (?<![0-9.])[0-9]+(?:\\.[0-9]+)?  over the normalised sentence
    value_match     = round(canonical(value), 6 sig) == round(token, 6 sig)

The **sentence hash** is a different function and is deliberately not re-implemented here: the
parser owns it (``martes.parse.worker.sentence_hash``, NFC plus whitespace collapse), and the
provenance check calls that one so a hash cannot drift from the sidecar it must resolve against.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from martes.contracts._types import Condition
    from martes.extraction.profile import M3Profile

__all__ = [
    "canonical_unit",
    "conditions_stated",
    "literal_position",
    "material_stated",
    "normalise",
    "numeric_token_positions",
    "numeric_tokens",
    "six_significant",
    "unit_stated",
    "units_equivalent",
    "value_stated",
]

_FOLD: Final = str.maketrans({"−": "-", "·": "*"})
_SPACE: Final = re.compile(r"\s+")
_NUMERIC: Final = re.compile(r"(?<![0-9.])[0-9]+(?:\.[0-9]+)?")
_TOKEN: Final = re.compile(r"[^0-9a-z]+")


def normalise(text: str) -> str:
    """The pinned match normalisation (see the module docstring)."""
    folded = unicodedata.normalize("NFC", text).casefold().translate(_FOLD)
    return _SPACE.sub(" ", folded).strip()


def numeric_tokens(text: str) -> list[float]:
    """Every numeric token of ``text`` under the pinned pattern, in sentence order."""
    return [token for _, token in numeric_token_positions(text)]


def numeric_token_positions(text: str) -> list[tuple[int, float]]:
    """The normalised text's numeric tokens with their start offsets, in sentence order."""
    folded = normalise(text)
    return [(match.start(), float(match.group())) for match in _NUMERIC.finditer(folded)]


def literal_position(sentence: str, mention: str) -> int | None:
    """Where ``mention`` first occurs in the normalised sentence, or ``None``."""
    folded = normalise(mention)
    if not folded:
        return None
    index = normalise(sentence).find(folded)
    return None if index < 0 else index


def six_significant(value: float) -> float:
    """``value`` rounded to six significant digits — the design's comparison form."""
    return float(f"{value:.6g}")


def value_stated(sentence: str, value: float) -> bool:
    """Whether ``value`` appears among the sentence's numeric tokens (limb 5a)."""
    wanted = six_significant(value)
    return any(six_significant(token) == wanted for token in numeric_tokens(sentence))


def _phrase(spelling: str) -> re.Pattern[str]:
    """A spelling as a word-bounded phrase over the normalised text.

    The unit limb is stated as "appears as a token"; a multi-token unit (``S cm-1``) is two tokens,
    so the phrase joins its tokens by one-or-more spaces and bounds the ends so ``v`` is the volt
    token, never the first letter of ``voltage``.
    """
    body = r"\s+".join(re.escape(part) for part in normalise(spelling).split(" ") if part)
    return re.compile(rf"(?<![a-z0-9]){body}(?![a-z0-9])")


def unit_stated(sentence: str, unit: str) -> bool:
    """Whether ``unit`` is a token of the sentence (or a declared multi-token spelling)."""
    return _phrase(unit).search(normalise(sentence)) is not None


def canonical_unit(unit: str, equivalences: Mapping[str, str]) -> str:
    """A unit's canonical spelling under a profile's ``unit_surface_equivalents``.

    The one unit identity both lanes use: the claim gate's ``M3Profile.canonical_unit`` delegates
    here, and the ontology stage's literal comparison calls :func:`units_equivalent`, which uses
    it. An undeclared spelling is its own canonical form.
    """
    folded = normalise(unit)
    return equivalences.get(folded, folded)


def units_equivalent(left: str, right: str, equivalences: Mapping[str, str]) -> bool:
    """Whether two unit spellings name the same unit under the declared equivalences.

    ``mAh/g`` and ``mAh g-1`` are equivalent exactly when the profile declares them so; an
    undeclared pair is equivalent only when its normalised spellings already agree.
    """
    return canonical_unit(left, equivalences) == canonical_unit(right, equivalences)


def conditions_stated(
    sentence: str,
    conditions: Sequence[Condition],
    profile: M3Profile,
    *,
    scope_text: str | None = None,
) -> bool:
    """Whether the cited sentence states every typed condition the record carries.

    A condition is a typed field the model supplies, so it is checked against the sentence the way
    the value and unit limbs are: a numeric condition checks its amount among the sentence's
    numeric tokens and its unit among the profile's declared spellings; a label checks its own
    word. Both lanes share this one definition, so the extraction stage and the claim gate agree
    on what "the sentence states the condition" means.

    ``scope_text`` is the cell's own resolved row-label sentence, supplied only for a table cell
    (V14t F-4). Each component is admitted when **either** text states it — a per-component OR,
    the table-context reading — never a whole-condition match in one text. The cited sentence
    stays authoritative; the scope contributes one additional text and never replaces it.
    """
    texts = (sentence,) if scope_text is None else (sentence, scope_text)
    for condition in conditions:
        if condition.amount is not None and not any(
            value_stated(text, condition.amount) for text in texts
        ):
            return False
        if condition.unit is not None and not any(
            unit_stated(text, spelling)
            for text in texts
            for spelling in profile.equivalent_units(condition.unit)
        ):
            return False
        if condition.qualifier is not None and not any(
            unit_stated(text, condition.qualifier) for text in texts
        ):
            return False
    return True


def material_stated(sentence: str, mention: str, *, scope_text: str | None = None) -> bool:
    """Whether the mention is a **contiguous token sequence** of the sentence (limb 5c).

    Round 3 compared casefolded substrings, so ``Al`` matched "also"; the design replaced that
    with a token-sequence match (the design record): both sides are normalised,
    split on whitespace/punctuation, and the mention's token list must be a contiguous sublist of
    the sentence's. Both ends are therefore bounded by token edges, and a formula that is one
    token (``LiFePO4``) still matches while a fragment inside a longer word does not.

    ``scope_text`` is the cell's own resolved row-label sentence, supplied only for a table cell
    (V14t F-1/F-2). The **same** contiguous-token test runs over either text; this widening changes
    the operand, never the match. Both lanes (``martes.extraction.provenance`` and
    ``martes.claims.verification``) call this one definition, so they cannot drift apart.
    """
    if _material_in_text(sentence, mention):
        return True
    return scope_text is not None and _material_in_text(scope_text, mention)


def _material_in_text(sentence: str, mention: str) -> bool:
    """The pinned contiguous-token match over one text (unchanged by the V14t operand widen)."""
    wanted = _tokens(mention)
    haystack = _tokens(sentence)
    if not wanted or len(wanted) > len(haystack):
        return False
    width = len(wanted)
    return any(
        haystack[start : start + width] == wanted for start in range(len(haystack) - width + 1)
    )


def _tokens(text: str) -> list[str]:
    """``text`` under the pinned normalisation as whitespace/punctuation-separated tokens."""
    return [part for part in _TOKEN.split(normalise(text)) if part]
