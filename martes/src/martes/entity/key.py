"""The deterministic material key: one normalized composition per material (design §B.3; plan S12).

D4 fixes the deterministic path: a material mention is resolved by a **normalized composition
key**, exact match only — no fuzzy string matching, no model call, no embedding similarity. This
module is that key and nothing else. It is a pure function of the mention text, so a reviewer can
recompute any key line by line and two runs cannot disagree.

**The key.** A mention is normalized in this order: whitespace is removed; the Unicode minus
(``U+2212``) is folded to ``-``; a hydrate is split on ``·`` and each fragment's leading integer
multiplies that fragment's composition; parentheses and brackets are expanded with their
multipliers; element symbols keep their canonical case; amounts are exact decimals with trailing
zeros removed; and a species charge is folded into a reserved pseudo-component. The components
are sorted by symbol and joined with ``|``: ``Fe1|Li1|O4|P1``. ``material_entity_id`` is
``"mat_" + sha256(key)[:32]``.

**Charge.** ``Fe3+``, ``Fe+3`` and ``Fe^3+`` all yield ``Fe1|Qp3``; ``Fe2+`` yields ``Fe1|Qp2``.
``Qp`` and ``Qm`` are reserved pseudo-symbols (``Q`` is not a periodic-table symbol) for a
positive and a negative charge. A digits-then-sign suffix on a **polyatomic** body (``NH4+``,
``SO42-``) can be read as a count plus a unit charge or as a charge magnitude; both readings are
computed and a disagreement makes the mention **unresolved** — never a guess (D4's failure
mode). The canonical polyatomic forms are ``SO4^2-`` and ``NH4^+``.

**The decimal point is not a hydrate separator.** ``·`` separates a hydrate; ``.`` is always part
of an amount, as the design's own non-integer example (``Li0.5CoO2``) requires. A plain-text
``CuSO4.5H2O`` therefore reads as the composition ``Cu1|H2|O5.5|S1``, not as the pentahydrate.

**Composite mentions.** A mention that names more than one substance (``LiFePO4/C``,
``Mo3P/Mo``, ``Fe3+/Fe2+``) is split on ``/`` **before** charge handling, and each fragment is
parsed by the single-phase path above. Every fragment must parse: an empty fragment, or any
unparseable one, refuses the whole mention with ``material_mention_unparseable`` — or with that
fragment's own classified reason (``material_phase_distinct``, ``material_non_stoichiometric``,
…). Otherwise the fragment keys are sorted and joined with ``/``, so ``Mo3P/Mo`` and ``Mo/Mo3P``
share one key while the composite, ``Mo3P`` and ``Mo`` stay three distinct entities. Nothing is
summed: a composite never mints a fictitious combined formula.

**Morphology descriptors.** A closed, versioned registry (:data:`MORPHOLOGY_DESCRIPTORS`) names
leading morphology tokens (first entry ``3DOP``). A descriptor is stripped only as a whole leading
token followed by whitespace, case-insensitively, from the raw mention *before* whitespace
removal. There is no general token stripping: ``anatase TiO2`` stays unparseable and never becomes
``TiO2``, and a descriptor not followed by a parseable formula leaves the mention unresolved.
Bump :data:`MORPHOLOGY_DESCRIPTORS_VERSION` whenever the set changes.

**What is refused.** A material name with no parseable composition (``anatase``), a
non-stoichiometric variable (``La1-xSrxMnO3``), a phase label in parentheses (``TiO2 (anatase)``)
and any string the grammar does not consume are :class:`UnresolvedMaterial` with a closed reason
code. The distinct entities stay distinct; nothing is merged here.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Final

from martes.contracts._types import EntityId, MaterialKey, ReasonCode
from martes.registry._elements import ELEMENT_SYMBOLS

__all__ = [
    "COMPOSITE_SEPARATOR",
    "KEY_SEPARATOR",
    "MORPHOLOGY_DESCRIPTORS",
    "MORPHOLOGY_DESCRIPTORS_VERSION",
    "RESOLUTION_REASONS",
    "MaterialResolution",
    "ResolvedMaterial",
    "UnresolvedMaterial",
    "material_entity_id",
    "material_key",
    "resolve_mention",
]

KEY_SEPARATOR: Final = "|"
COMPOSITE_SEPARATOR: Final = "/"

# Closed, versioned morphology-descriptor registry. A descriptor is stripped only as a leading
# whole token followed by whitespace; the set is closed (no general token stripping) and its
# version is bumped whenever an entry is added or removed.
MORPHOLOGY_DESCRIPTORS_VERSION: Final = "1"
MORPHOLOGY_DESCRIPTORS: Final[frozenset[str]] = frozenset({"3DOP"})

_MAX_MENTION: Final = 128
_MAX_KEY: Final = 512
_HYDRATE: Final = "·"
_MINUS: Final = "−"
_CHARGE_PREFIX: Final[Mapping[str, str]] = {"+": "Qp", "-": "Qm"}

# The closed set of reasons a mention does not resolve deterministically. Every one is a refusal
# to guess, never a different resolution (D4: "unresolved with a reason, not merged").
RESOLUTION_REASONS: Final[frozenset[str]] = frozenset(
    {
        "material_charge_ambiguous",
        "material_mention_empty",
        "material_mention_unparseable",
        "material_name_without_formula",
        "material_non_stoichiometric",
        "material_phase_distinct",
    }
)

_AMOUNT: Final = re.compile(r"\d+(?:\.\d+)?")
_EXPLICIT_CHARGE: Final = re.compile(
    r"\^(?:(?P<mag>\d+(?:\.\d+)?)(?P<sign1>[+-]?)|(?P<sign2>[+-]))$"
)
_SIGN_MAGNITUDE: Final = re.compile(r"(?P<sign>[+-])(?P<mag>\d+(?:\.\d+)?)$")
_MAGNITUDE_SIGN: Final = re.compile(r"(?P<mag>\d+(?:\.\d+)?)(?P<sign>[+-])$")
_BARE_SIGN: Final = re.compile(r"(?P<sign>[+-])$")
_LETTERS_ONLY: Final = re.compile(r"[A-Za-z]+")
_NAME_RUN: Final = re.compile(r"[a-z]{2,}")
_PHASE_LABEL: Final = re.compile(r"\([A-Za-z]*[a-z]{2,}[A-Za-z]*\)")
_DESCRIPTOR_LEAD: Final = re.compile(r"(\S+)\s+")


class _Unparseable(Exception):
    """A mention the grammar does not consume; carries its closed reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class ResolvedMaterial:
    """A mention with a deterministic composition key and the entity id that key derives."""

    mention: str
    material_key: MaterialKey
    entity_id: EntityId


@dataclass(frozen=True, slots=True)
class UnresolvedMaterial:
    """A mention with no deterministic key: the stated failure mode, carried with its reason."""

    mention: str
    reason_code: ReasonCode


MaterialResolution = ResolvedMaterial | UnresolvedMaterial


def material_key(mention: str) -> MaterialKey | None:
    """The normalized composition key, or ``None`` when the mention has no parseable formula."""
    key, _ = _key_or_reason(mention)
    return key


def material_entity_id(key: MaterialKey) -> EntityId:
    """``"mat_" + sha256(key)[:32]``: the deterministic id of a composition key (design §B.3)."""
    return "mat_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def resolve_mention(mention: str) -> MaterialResolution:
    """Resolve one mention to its key and entity id, or to its closed refusal reason."""
    key, reason = _key_or_reason(mention)
    if key is not None:
        return ResolvedMaterial(
            mention=mention, material_key=key, entity_id=material_entity_id(key)
        )
    if reason is None:  # pragma: no cover - the two returns are exhaustive by construction
        raise RuntimeError("an unresolved mention carries its reason")
    return UnresolvedMaterial(mention=mention, reason_code=reason)


# ---- the grammar -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Charge:
    body: str
    sign: str
    magnitude: Decimal


def _normalise(mention: str) -> str:
    """Remove whitespace and fold the Unicode minus; no chemistry is decided here."""
    return "".join(mention.split()).replace(_MINUS, "-")


def _strip_descriptor(mention: str) -> str:
    """Drop one leading registry descriptor token and its trailing whitespace.

    Runs on the raw mention, before whitespace removal, so the descriptor must be a whole leading
    token followed by whitespace. Matching is case-insensitive; the registry is closed, so any
    other leading word (``anatase``) is left in place and the grammar will refuse it.
    """
    match = _DESCRIPTOR_LEAD.match(mention)
    if match is not None and match.group(1).upper() in MORPHOLOGY_DESCRIPTORS:
        return mention[match.end() :]
    return mention


def _key_or_reason(mention: str) -> tuple[MaterialKey | None, ReasonCode | None]:
    text = _normalise(_strip_descriptor(mention))
    try:
        if not text:
            raise _Unparseable("material_mention_empty")
        if len(text) > _MAX_MENTION:
            raise _Unparseable("material_mention_unparseable")
        if COMPOSITE_SEPARATOR in text:
            return _composite_key(text), None
        return _single_phase_key(text), None
    except _Unparseable as exc:
        if exc.reason_code != "material_mention_unparseable":
            return None, exc.reason_code
        return None, _classify_failure(text)


def _single_phase_key(text: str) -> MaterialKey:
    """The key of one fragment: a composition, optionally carrying one trailing charge."""
    charge = _split_charge(text)
    return _render(_parse_formula(text)) if charge is None else _key_of(charge)


def _composite_key(text: str) -> MaterialKey:
    """Parse each ``/`` fragment singly, refuse any bad one, then join the sorted fragment keys."""
    keys: list[MaterialKey] = []
    for fragment in text.split(COMPOSITE_SEPARATOR):
        if not fragment:
            raise _Unparseable("material_mention_unparseable")
        try:
            keys.append(_single_phase_key(fragment))
        except _Unparseable as exc:
            reason = exc.reason_code
            if reason == "material_mention_unparseable":
                reason = _classify_failure(fragment)
            raise _Unparseable(reason) from None
    keys.sort()
    composite = COMPOSITE_SEPARATOR.join(keys)
    if len(composite) > _MAX_KEY:
        raise _Unparseable("material_mention_unparseable")
    return composite


def _classify_failure(text: str) -> ReasonCode:
    """Name the reason a generic parse failed, without ever guessing a composition."""
    if _PHASE_LABEL.search(text):
        return "material_phase_distinct"
    if _LETTERS_ONLY.fullmatch(text) and _NAME_RUN.search(text):
        return "material_name_without_formula"
    if "x" in text:
        return "material_non_stoichiometric"
    return "material_mention_unparseable"


def _split_charge(text: str) -> _Charge | None:
    """Strip one trailing charge annotation, or return ``None`` when the text carries none."""
    match = _EXPLICIT_CHARGE.search(text)
    if match is not None:
        magnitude = Decimal(match.group("mag")) if match.group("mag") else Decimal(1)
        sign = match.group("sign1") or match.group("sign2") or "+"
        return _Charge(text[: match.start()], sign, magnitude)
    match = _SIGN_MAGNITUDE.search(text)
    if match is not None:
        return _Charge(text[: match.start()], match.group("sign"), Decimal(match.group("mag")))
    match = _MAGNITUDE_SIGN.search(text)
    if match is not None:
        body = text[: match.start()]
        if re.fullmatch(r"[A-Z][a-z]?", body):
            # A lone element: ``Fe3+`` is the iron(III) ion, charge 3, one atom (design rule).
            return _Charge(body, match.group("sign"), Decimal(match.group("mag")))
        return _unambiguous_polyatomic_charge(
            text, body, match.group("mag"), match.group("sign")
        )
    match = _BARE_SIGN.search(text)
    if match is not None:
        return _Charge(text[: match.start()], match.group("sign"), Decimal(1))
    return None


def _unambiguous_polyatomic_charge(
    text: str, body: str, magnitude_text: str, sign: str
) -> _Charge:
    """Two readings of ``<digits><sign>`` on a polyatomic body; agree or refuse, never guess."""
    as_count = _Charge(text[:-1], sign, Decimal(1))
    as_charge = _Charge(body, sign, Decimal(magnitude_text))
    try:
        same = _key_of(as_count) == _key_of(as_charge)
    except _Unparseable:
        raise _Unparseable("material_charge_ambiguous") from None
    if not same:
        raise _Unparseable("material_charge_ambiguous")
    return as_count


def _key_of(charge: _Charge) -> MaterialKey:
    if charge.magnitude <= 0 or charge.magnitude % 1 != 0:
        raise _Unparseable("material_mention_unparseable")
    counts = _parse_formula(charge.body)
    counts[_CHARGE_PREFIX[charge.sign]] = charge.magnitude
    return _render(counts)


def _parse_formula(text: str) -> dict[str, Decimal]:
    """Expand hydrates and groups into an element -> amount multiset."""
    if not text:
        raise _Unparseable("material_mention_empty")
    totals: dict[str, Decimal] = {}
    for fragment in text.split(_HYDRATE):
        if not fragment:
            raise _Unparseable("material_mention_unparseable")
        leading = re.match(r"(\d+)(.*)$", fragment)
        if leading is None:
            multiplier, rest = Decimal(1), fragment
        else:
            multiplier, rest = Decimal(leading.group(1)), leading.group(2)
        if not rest:
            raise _Unparseable("material_mention_unparseable")
        for symbol, amount in _Expression(rest).parse().items():
            totals[symbol] = totals.get(symbol, Decimal(0)) + amount * multiplier
    return totals


class _Expression:
    """A recursive-descent reader for ``element [amount] | (group) [amount]`` sequences."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._pos = 0

    def parse(self) -> dict[str, Decimal]:
        counts = self._group(None)
        if self._pos != len(self._text):
            raise _Unparseable("material_mention_unparseable")
        return counts

    def _group(self, closing: str | None) -> dict[str, Decimal]:
        counts: dict[str, Decimal] = {}
        while self._pos < len(self._text):
            char = self._text[self._pos]
            if char == "(" or char == "[":
                expected = ")" if char == "(" else "]"
                self._pos += 1
                inner = self._group(expected)
                multiplier = self._amount()
                for symbol, amount in inner.items():
                    counts[symbol] = counts.get(symbol, Decimal(0)) + amount * multiplier
            elif char == ")" or char == "]":
                if char != closing:
                    raise _Unparseable("material_mention_unparseable")
                self._pos += 1
                return counts
            elif "A" <= char <= "Z":
                symbol = self._element()
                counts[symbol] = counts.get(symbol, Decimal(0)) + self._amount()
            else:
                raise _Unparseable("material_mention_unparseable")
        if closing is not None:
            raise _Unparseable("material_mention_unparseable")
        return counts

    def _element(self) -> str:
        start = self._pos
        symbol = self._text[start]
        self._pos += 1
        if self._pos < len(self._text) and "a" <= self._text[self._pos] <= "z":
            two_letter = symbol + self._text[self._pos]
            if two_letter in ELEMENT_SYMBOLS:
                self._pos += 1
                symbol = two_letter
        if symbol not in ELEMENT_SYMBOLS:
            raise _Unparseable("material_mention_unparseable")
        return symbol

    def _amount(self) -> Decimal:
        match = _AMOUNT.match(self._text, self._pos)
        if match is None:
            return Decimal(1)
        self._pos = match.end()
        amount = Decimal(match.group(0))
        if amount <= 0:
            raise _Unparseable("material_mention_unparseable")
        return amount


def _render(counts: Mapping[str, Decimal]) -> MaterialKey:
    parts: list[str] = []
    for symbol in sorted(counts):
        amount = counts[symbol]
        if amount <= 0:
            raise _Unparseable("material_mention_unparseable")
        parts.append(symbol + _decimal_text(amount))
    key = KEY_SEPARATOR.join(parts)
    if not parts or len(key) > _MAX_KEY:
        raise _Unparseable("material_mention_unparseable")
    return key


def _decimal_text(amount: Decimal) -> str:
    """An exact decimal without trailing zeros: ``4.50`` -> ``4.5``, ``4.0`` -> ``4``."""
    text = format(amount, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text
