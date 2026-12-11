"""``disputed`` and ``duplicate``: intra-publication conflicts and the plan's duplicate reading.

Design §B.4.3 fixes the rule, and plan D-P1 fixes what a duplicate means for the graph:

* **Scope is one publication.** Two papers may legitimately report different values; cross-paper
  fusion is M4's and is not a conflict here.
* **Key:** ``(publication_id, material identity, property_id, canonical unit, condition
  identity)``, where the material identity is the deterministic composition key when the mention
  has one (``martes.entity.key``) and the normalised mention otherwise. At extraction time the
  key is already derived from the mention, so the key the design names is available; a mention
  with no parseable composition groups by its text, which is the identity the extraction record
  actually carries. **Condition identity** (Ruling 2) is the canonical form of the value's
  conditions (``martes.contracts._types.condition_identity``): a value measured under a different
  condition is a different group, and an unstated condition is its own ``""`` bucket that never
  merges with a conditioned one.
* **Comparison:** six significant digits in the canonical unit. Equal values collapse to **one
  asserted** value — the first in ``(sentence_hash, value_id)`` order, so the choice is not the
  model's — and the rest are ``duplicate`` with no conflict group (D-P1: a duplicate asserts
  nothing a node does not already assert; it is retained in the record, not a second graph node).
  Differing values are **all** ``disputed`` under one ``conflict_group_id``, and one review row
  records the group.
* A null value is not a number to compare: nulls never make a group disputed, and equal nulls
  (two properties stated in words) follow the same asserted-plus-duplicate rule.

A ``disputed`` value is absent from the graph and from the vectors; that absence is asserted at
the wire pass (S28) over the graph and the point store, so this module only marks the record.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from martes.contracts._types import condition_identity
from martes.contracts.extraction import ExtractedValue
from martes.entity.key import material_key
from martes.extraction.normalise import normalise, six_significant
from martes.extraction.profile import M3Profile
from martes.state.review_schema import ReviewRow, make_review_row

__all__ = ["ConflictOutcome", "drop_review", "label_material_identity", "resolve_conflicts"]

_CONFLICT_REASON = "conflicting_values"


@dataclass(frozen=True)
class ConflictOutcome:
    """The resolved items and the review rows the conflicts (and only the conflicts) wrote."""

    items: tuple[ExtractedValue, ...]
    review_rows: tuple[ReviewRow, ...]


def resolve_conflicts(
    items: Sequence[ExtractedValue],
    *,
    publication_id: str,
    profile: M3Profile,
    table_materials: Mapping[str, str | None] | None = None,
) -> ConflictOutcome:
    """Mark duplicates and disputes over the items that survived provenance.

    ``table_materials`` is the optional row-label material per ``value_id`` (``martes.extraction.
    table``), keyword-only and defaulted so existing call sites are unchanged. It is consulted only
    when the item carries no material identity of its own: the item's mention/key wins, the row
    label fills in the empty component — the composition key when the label parses, else the
    label's normalised text (``label_material_identity``) — and a label whose normalisation is
    empty leaves it ``""`` (the residual fail-closed bucket). This is the V14r union of the
    sentence and its scope.
    """
    groups: dict[tuple[str, str, str, str], list[ExtractedValue]] = {}
    order: list[tuple[str, str, str, str]] = []
    for item in items:
        key = (
            item.property_id,
            normalise(profile.canonical_unit(item.unit)),
            _material_identity(item, table_materials),
            condition_identity(item.conditions),
        )
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(item)
    resolved: list[ExtractedValue] = []
    reviews: list[ReviewRow] = []
    for key in order:
        members = sorted(groups[key], key=lambda item: (item.source.sentence_hash, item.value_id))
        distinct = {_value_form(item.value) for item in members}
        if len(members) > 1 and len(distinct) > 1:
            group_id = _conflict_group_id(publication_id, key)
            resolved.extend(_as_disputed(item, group_id) for item in members)
            reviews.append(
                make_review_row(
                    publication_id=publication_id,
                    property_id=key[0],
                    reason_code=_CONFLICT_REASON,
                    member_count=len(members),
                    conflict_group_id=group_id,
                )
            )
            continue
        resolved.append(members[0])
        resolved.extend(_as_duplicate(item) for item in members[1:])
    return ConflictOutcome(items=tuple(resolved), review_rows=tuple(reviews))


def drop_review(item: ExtractedValue, *, publication_id: str, reason_code: str) -> ReviewRow:
    """The one review row a provenance drop records (ids, a count, the reason; never a value)."""
    return make_review_row(
        publication_id=publication_id,
        property_id=item.property_id,
        reason_code=reason_code,
        member_count=1,
        discriminator=item.value_id,
    )


def label_material_identity(label: str) -> str | None:
    """The identity a row label contributes when the item carries none of its own.

    The composition key when the label parses, else its normalised text, else ``None`` for an
    empty normalisation. This is the label-only leaf both lanes consult after their key/mention
    branches; it never replaces ``_material_identity``'s precedence.
    """
    key = material_key(label)
    if key is not None:
        return key
    text = normalise(label)
    return text or None


def _material_identity(
    item: ExtractedValue, table_materials: Mapping[str, str | None] | None
) -> str:
    if item.material_key is not None:
        return item.material_key
    if item.material_mention is not None:
        return normalise(item.material_mention)
    if table_materials is not None:
        material = table_materials.get(item.value_id)
        if material:
            return material
    return ""


def _value_form(value: float | None) -> tuple[str, float] | None:
    return None if value is None else ("value", six_significant(value))


def _conflict_group_id(publication_id: str, key: tuple[str, str, str, str]) -> str:
    payload = json.dumps(
        {
            "publication_id": publication_id,
            "property_id": key[0],
            "unit": key[1],
            "material": key[2],
            "condition_identity": key[3],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "cfg_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _as_disputed(item: ExtractedValue, group_id: str) -> ExtractedValue:
    return ExtractedValue.model_validate(
        {**item.model_dump(), "disposition": "disputed", "conflict_group_id": group_id}
    )


def _as_duplicate(item: ExtractedValue) -> ExtractedValue:
    return ExtractedValue.model_validate(
        {**item.model_dump(), "disposition": "duplicate", "conflict_group_id": None}
    )
