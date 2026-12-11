"""The run's evidence-set index (``des`` §4.10 bullet 1; proposal §3.9; design C-17).

Every sentence a validator reads is checked against **one** index of the run's frozen evidence
set, so the database rows and the paper items are asked the same three questions:

* **membership** -- is the cited id in the set (``evidence_id_foreign``), or is it a brief id,
  which is never evidence whatever the set holds (``evidence_id_brief``)? ``citation_code`` is
  the single answer both validators use; the brief predicate is ``martes.validate.briefs``'s,
  consolidated here so the two C-17 consumers cannot drift;
* **binding** -- what material does the item bind (its reduced composition key and, for a paper
  item, its entity id) and what registry property (``property_id``)? The binding matcher reads
  this and nothing else;
* **values** -- the numbers a cited sentence may state, and the space groups it may name. A
  paper value is included only when it is expressible in its property's registry unit
  (``martes.validate.numbers.canonical_value``); the registry carries no conversion factors, so
  an unconvertible unit refuses rather than guesses.

The material identity is the item's **reduced** composition key: ``Ba2Ti2O6`` and ``BaTiO3`` are
one material, so their entries bind one identity. The database row carries a formula, not an
entity id, so its identity is derived locally from that formula; a paper item already carries
``reduced_key`` and ``material_entity_id``. Nothing here reads request text or a claim's prose:
an entry is identifiers, a reduced composition, a value and its unit.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction
from math import gcd, lcm
from typing import TYPE_CHECKING, Any, Final

from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.entity.key import material_entity_id, material_key
from martes.rank.formula import element_counts
from martes.registry import Registry, package_registry
from martes.validate.briefs import brief_id_refused
from martes.validate.errors import WriteUpInvalid
from martes.validate.numbers import canonical_value

if TYPE_CHECKING:
    from martes.evidence.snapshot import EvidenceSnapshot
    from martes.validate.context import ValidationContext

__all__ = [
    "PaperIndex",
    "PaperIndexEntry",
    "identity_for_formula",
    "reduced_formula",
    "reduced_key",
    "symbols_of_key",
]

_COMPONENT: Final = re.compile(r"^(?P<symbol>[A-Z][a-z]?)(?P<amount>\d+(?:\.\d+)?)$")
_FORMULA_ELEMENT: Final = re.compile(r"[A-Z][a-z]?")


def _components(key: str) -> list[tuple[str, Fraction]]:
    parts: list[tuple[str, Fraction]] = []
    for part in key.split("|"):
        match = _COMPONENT.fullmatch(part)
        if match is None:
            raise ValueError("not a material key")
        parts.append((match["symbol"], Fraction(match["amount"])))
    return parts


def reduced_key(key: str) -> str:
    """``key`` divided by the greatest common divisor of its element amounts.

    ``Ba2|O6|Ti2`` becomes ``Ba1|O3|Ti1`` and ``Co1|Li0.5|O2`` becomes ``Co2|Li1|O4`` (the
    denominators are cleared first), so two formulae of one composition name one identity.
    """
    parts = _components(key)
    scale = 1
    for _, amount in parts:
        scale = lcm(scale, amount.denominator)
    scaled = [int(amount * scale) for _, amount in parts]
    divisor = 0
    for count in scaled:
        divisor = gcd(divisor, count)
    if divisor <= 0:  # pragma: no cover - the key pattern admits only positive amounts
        raise ValueError("not a material key")
    return "|".join(
        f"{symbol}{count // divisor}" for (symbol, _), count in zip(parts, scaled, strict=True)
    )


def _render(components: Iterable[tuple[str, Fraction]]) -> str:
    """Element/amount pairs (in their own order) as a formula, reduced by their common divisor."""
    parts = list(components)
    scale = 1
    for _, amount in parts:
        scale = lcm(scale, amount.denominator)
    scaled = [int(amount * scale) for _, amount in parts]
    divisor = 0
    for count in scaled:
        divisor = gcd(divisor, count)
    return "".join(
        f"{symbol}{'' if count // divisor == 1 else count // divisor}"
        for (symbol, _), count in zip(parts, scaled, strict=True)
    )


def reduced_formula(formula: str) -> str:
    """``formula`` in its smallest whole-number ratio, **in the order it was written**.

    ``Ti2O4`` becomes ``TiO2`` (not ``O2Ti``): the surface form a sentence carries is the
    conventional order, which a composition key cannot recover because the key sorts by symbol.
    A formula the grammar does not consume is returned unchanged.
    """
    counts = element_counts(formula)
    if counts is None:
        return formula
    return _render((symbol, amount) for symbol, amount in counts.items())


def _formula_from_key(key: str) -> str:
    """A best-effort surface form for a key that carries no formula string (symbol-sorted).

    A paper item carries ``reduced_key``, not the formula a paper wrote, so this render is
    symbol-sorted (``Ba1|O3|Ti1`` -> ``BaO3Ti``). It is a last-resort surface form: a material
    known **only** from a paper item is recognised in prose through the run's database formulas
    or its ask targets, which merge into the same identity in ``PaperIndex.materials``.
    """
    return _render(_components(key))


def symbols_of_key(key: str) -> frozenset[str]:
    """The element symbols a material identity names (a fallback formula yields its symbols)."""
    try:
        return frozenset(symbol for symbol, _ in _components(key))
    except ValueError:
        return frozenset(_FORMULA_ELEMENT.findall(key))


def identity_for_formula(formula: str) -> tuple[str, frozenset[str]]:
    """The binding identity of ``formula`` and the surface forms a sentence may name it by.

    The identity is the reduced composition key; the surface forms are the formula as written,
    the reduced formula, and -- when the formula parses deterministically -- the entity id the
    key derives. A formula with no deterministic key falls back to its own normalised text, so
    it still binds (and still names) as itself.
    """
    key = material_key(formula)
    if key is None:
        normalised = "".join(formula.split())
        return normalised, frozenset({normalised})
    reduced = reduced_key(key)
    return reduced, frozenset({formula, reduced_formula(formula), material_entity_id(key)})


@dataclass(frozen=True, slots=True)
class PaperIndexEntry:
    """One evidence item, reduced to the three things the validators ask of it."""

    evidence_id: str
    kind: str
    material_keys: frozenset[str]
    surface_forms: frozenset[str]
    property_id: str | None
    values: tuple[float, ...]
    space_groups: frozenset[int]


def _database_entry(record: EvidenceRecord, registry: Registry) -> PaperIndexEntry:
    identity, surfaces = identity_for_formula(record.formula)
    value = canonical_value(record.value, record.unit, record.property, registry=registry)
    return PaperIndexEntry(
        evidence_id=record.evidence_id,
        kind=record.kind,
        material_keys=frozenset({identity}),
        surface_forms=surfaces,
        property_id=record.property,
        values=() if value is None else (value,),
        space_groups=frozenset() if record.space_group is None else frozenset({record.space_group}),
    )


def _paper_entry(item: PaperEvidence, registry: Registry) -> PaperIndexEntry:
    key = reduced_key(item.reduced_key)
    value = canonical_value(item.value, item.unit, item.property_id, registry=registry)
    return PaperIndexEntry(
        evidence_id=item.evidence_id,
        kind=item.kind,
        material_keys=frozenset({key, item.material_entity_id}),
        surface_forms=frozenset({_formula_from_key(key), item.material_entity_id}),
        property_id=item.property_id,
        values=() if value is None else (value,),
        space_groups=frozenset(),
    )


def _members(
    evidence: EvidenceSnapshot | Mapping[str, Any] | Iterable[Any],
) -> list[Any]:
    """The set's records: a frozen snapshot, a mapping, or the records themselves."""
    if isinstance(evidence, Mapping):
        return list(evidence.values())
    stored: Any = getattr(evidence, "records", None)
    if stored is not None:
        return [member.record for member in stored]
    if not isinstance(evidence, Iterable):
        raise WriteUpInvalid("context_evidence_invalid")
    return list(evidence)


@dataclass(frozen=True, slots=True)
class PaperIndex:
    """``evidence_id -> PaperIndexEntry`` for one frozen evidence set, and the citation check."""

    entries: Mapping[str, PaperIndexEntry]

    def __contains__(self, evidence_id: object) -> bool:
        return evidence_id in self.entries

    def __len__(self) -> int:
        return len(self.entries)

    def get(self, evidence_id: str) -> PaperIndexEntry | None:
        return self.entries.get(evidence_id)

    def citation_code(self, evidence_id: str) -> str | None:
        """``evidence_id_brief``, ``evidence_id_foreign``, or ``None`` when the id is citable."""
        if brief_id_refused(evidence_id):
            return "evidence_id_brief"
        if evidence_id not in self.entries:
            return "evidence_id_foreign"
        return None

    def materials(self) -> dict[str, frozenset[str]]:
        """Every material identity the set binds, with the surface forms its items carry."""
        merged: dict[str, set[str]] = {}
        for entry in self.entries.values():
            for identity in entry.material_keys:
                merged.setdefault(identity, set()).update(entry.surface_forms)
        return {identity: frozenset(forms) for identity, forms in merged.items()}

    @classmethod
    def build(
        cls,
        evidence: EvidenceSnapshot | Mapping[str, Any] | Iterable[Any],
        *,
        registry: Registry | None = None,
    ) -> PaperIndex:
        """Index the set; a member of no known record type is the caller's bug, not a bad answer."""
        loaded = package_registry() if registry is None else registry
        entries: dict[str, PaperIndexEntry] = {}
        for record in _members(evidence):
            evidence_id = getattr(record, "evidence_id", None)
            if not isinstance(evidence_id, str) or evidence_id in entries:
                raise WriteUpInvalid("context_evidence_invalid")
            if isinstance(evidence, Mapping) and evidence_id not in evidence:
                raise WriteUpInvalid("context_evidence_invalid")  # a mapping keyed by another id
            if isinstance(record, PaperEvidence):
                entries[evidence_id] = _paper_entry(record, loaded)
            elif isinstance(record, EvidenceRecord):
                entries[evidence_id] = _database_entry(record, loaded)
            else:
                raise WriteUpInvalid("context_evidence_invalid")
        return cls(entries=entries)

    @classmethod
    def from_context(cls, context: ValidationContext) -> PaperIndex:
        """Index the write-up context's own evidence mapping (database rows only)."""
        return cls.build(context.evidence)
