"""The shipped core identities a paper term may map to (round 1 §5; Ruling 5 §2).

A mapping target is a **shipped core identity**, never another paper's term: the 19 registry
properties, the 11 unit spellings those properties carry, the 8 measurement-condition names and
the semantic core classes. That set is fixed and code-owned, so ``exact_label`` is a deterministic
function of ``(term kind, canonical label)`` with no model in the loop, and a paper→paper edge is
not representable (``no paper→paper edge``).

**The target token.** A target is carried as ``<target_kind>:<local>``. The local for a class,
property or condition is its shipped name. A unit's local is ``sha256(unit text)[:32]`` — the same
digest key ``graph.iri.unit_iri`` gives its graph node — because a unit spelling such as ``mAh/g``
carries the ``/`` the closed audit-row field refuses. The token is therefore identifier-like and
can travel in the append's HMAC audit row unchanged.

**Same-kind only (S-O4).** ``class``, ``unit`` and ``condition`` terms fold by label equality to
their own core kind. A ``predicate`` or ``relation`` never reaches a ``property`` target by label
equality; it reaches one only through a model-proposed, review-confirmed mapping (the mapping
pass appends those as inert ``mapped_core`` rows).

Canonicalisation is NFC → casefold → collapsed whitespace, the same fold ``term_id_for`` uses, so
a label that identifies one global ``term_id`` is compared the same way here. The definition and
the publication are not inputs.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from typing import Final, get_args

from martes.contracts._types import ConditionKind, ConditionQualifier, canonical_term_text
from martes.contracts.term_mapping import TargetKind
from martes.graph.ontology import CLASSES
from martes.registry import package_registry

__all__ = [
    "CORE_CLASSLESS_ANCHORS",
    "CoreIdentity",
    "canonical_label",
    "core_identities",
    "exact_label_target",
    "is_core_target",
    "target_kind_for",
    "target_ref_for",
    "unit_local",
]

# The two core anchors the generated vocabulary introduces are not semantic mapping targets: a
# paper class named "VocabularyTerm" or "Condition" is an artefact of the layer, not a meaning.
CORE_CLASSLESS_ANCHORS: Final = frozenset({"VocabularyTerm", "Condition"})


def canonical_label(text: str) -> str:
    """NFC → casefold → collapsed whitespace, matching the global term-identity fold."""
    return canonical_term_text(text)


def unit_local(unit: str) -> str:
    """The audit-safe local of a unit target: the digest key of its graph unit node."""
    return hashlib.sha256(unit.encode("utf-8")).hexdigest()[:32]


def target_ref_for(target_kind: TargetKind, local: str) -> str:
    """The canonical target token ``<target_kind>:<local>``."""
    return f"{target_kind}:{local}"


@dataclass(frozen=True)
class CoreIdentity:
    """One shipped target: its core kind, its canonical token and the labels it answers to."""

    target_kind: TargetKind
    ref: str
    labels: frozenset[str]


def _class_identities() -> list[CoreIdentity]:
    return [
        CoreIdentity("class", target_ref_for("class", name), frozenset({canonical_label(name)}))
        for name in CLASSES
        if name not in CORE_CLASSLESS_ANCHORS
    ]


def _property_identities() -> list[CoreIdentity]:
    identities: list[CoreIdentity] = []
    for prop in package_registry().properties:
        labels = frozenset({canonical_label(prop.id), canonical_label(prop.title)})
        identities.append(CoreIdentity("property", target_ref_for("property", prop.id), labels))
    return identities


def _unit_identities() -> list[CoreIdentity]:
    units = sorted({prop.unit for prop in package_registry().properties})
    return [
        CoreIdentity(
            "unit",
            target_ref_for("unit", unit_local(unit)),
            frozenset({canonical_label(unit)}),
        )
        for unit in units
    ]


def _condition_identities() -> list[CoreIdentity]:
    names = sorted({*get_args(ConditionKind), *get_args(ConditionQualifier)})
    return [
        CoreIdentity(
            "condition", target_ref_for("condition", name), frozenset({canonical_label(name)})
        )
        for name in names
    ]


@cache
def core_identities() -> tuple[CoreIdentity, ...]:
    """The shipped target set, one identity per (kind, shipped name)."""
    return tuple(
        _class_identities() + _property_identities() + _unit_identities() + _condition_identities()
    )


@cache
def _exact_index() -> Mapping[tuple[TargetKind, str], str]:
    """``(target_kind, canonical label) -> target token``; an ambiguous label maps to nothing."""
    index: dict[tuple[TargetKind, str], str | None] = {}
    for identity in core_identities():
        for label in identity.labels:
            key = (identity.target_kind, label)
            current = index.get(key)
            if current is None and key not in index:
                index[key] = identity.ref
            elif current != identity.ref:
                # Two shipped identities answer to one label. Guessing is exactly what the design
                # forbids, so the label is dropped rather than resolved.
                index[key] = None
    return {key: ref for key, ref in index.items() if ref is not None}


@cache
def _known_targets() -> frozenset[tuple[TargetKind, str]]:
    return frozenset((identity.target_kind, identity.ref) for identity in core_identities())


def target_kind_for(term_kind: str) -> TargetKind:
    """The core kind a paper term kind maps against; unknown kinds are a programming error."""
    if term_kind == "class":
        return "class"
    if term_kind == "unit":
        return "unit"
    if term_kind == "condition":
        return "condition"
    if term_kind in ("predicate", "relation"):
        return "property"
    raise ValueError("not a generated term kind")


def exact_label_target(term_kind: str, label: str) -> str | None:
    """The deterministic label fold, or ``None``.

    Only same-kind matches are eligible (S-O4): a ``predicate``/``relation`` never folds to a
    ``property`` by label equality and returns ``None`` here.
    """
    if term_kind not in ("class", "unit", "condition"):
        return None
    return _exact_index().get((target_kind_for(term_kind), canonical_label(label)))


def is_core_target(target_kind: str, target_ref: str) -> bool:
    """Whether ``target_ref`` is a shipped core identity of ``target_kind`` — never a term id."""
    if not isinstance(target_kind, str) or not isinstance(target_ref, str):
        return False
    prefix, separator, _ = target_ref.partition(":")
    if separator != ":" or prefix != target_kind:
        return False
    return (target_kind, target_ref) in _known_targets()
