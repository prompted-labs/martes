"""The provenance limbs: what a value must prove before it may be persisted (design §B.4.1, §B.3).

Under the compact reply (``martes.extraction_reply/1``, D1) the stage resolves the model's
``sentence_id`` to exactly one sentence and supplies ``quote``, the whole ``source`` block and the
span from that sentence. Two limbs the design wrote against a model-supplied quote and page are
therefore tautological here and **retired** (the design review and the maintainability review):

* ``quote_not_in_sentence`` — code copies the sentence's own text, so the quote is in the line by
  construction;
* ``page_mismatch`` — code copies the sentence's own page, so the page governs the line by
  construction.

A check that cannot fail must not count as a check, so neither is in the verdict set. The unknown-
``sentence_id`` refusal is the resolver's (``stage._resolve``), which keeps the
``sentence_hash_unresolved`` reason code.

Persistence requires **all** of the following for one ``ExtractedValue``, checked here in this
order; the first failure names the drop with a closed reason code and the stage writes a review
row, never a value:

1. ``sentence_hash`` resolves to a line of the publication's canonical markdown (the resolved
   sentence's own hash; an unknown ``sentence_id`` is refused before this point, and ``span_id``
   comes from that sentence's span);
2. ``value`` appears among the sentence's numeric tokens under the pinned normalisation;
3. ``unit`` appears as a token, **or** is the property's registry unit;
4. ``material_mention`` appears as a literal token sequence in the sentence, **or** (V14t) in the
   cell's own resolved row-label sentence when the span is a table cell for the item;
5. the sentence matches a surface form the profile declares for ``property_id`` — or, where the
   profile declares none, the limb is **attestation-grade** and the value is kept and labelled.

**The wrong-material guard.** Limb 5c as the design writes it (the mention is in the sentence)
cannot catch the design's own negative fixture (iii): a two-material sentence where a value is
bound to the wrong material. This module adds the mechanical form of that fixture as a
sentence-local **crossing** test over the items the model returned for one sentence: if item A's
mention lies before item B's but A's value token lies after B's, the pairings cross and both items
drop ``material_value_crossed``. It uses only the items and the sentence — no material lexicon, no
guessed proximity window — and drops rather than persists, which is the design's posture. The
design does not pin this rule; it is recorded as an implementation reading in the S11 report.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from martes.contracts.extraction import ExtractedValue
from martes.extraction.normalise import (
    literal_position,
    material_stated,
    normalise,
    numeric_token_positions,
    six_significant,
    unit_stated,
    value_stated,
)
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile, SurfaceVerdict
from martes.extraction.table import TableGeometry, TableScope, resolve_table_scope, row_scope_text

__all__ = [
    "CROSSED_REASON",
    "ItemVerdict",
    "check_item",
    "crossed_value_ids",
    "sentences_index",
]

CROSSED_REASON = "material_value_crossed"


@dataclass(frozen=True)
class ItemVerdict:
    """One item's provenance verdict: pass (with its resolved sentence) or a named drop."""

    ok: bool
    reason_code: str | None
    attestation_grade: bool
    sentence: Sentence | None


def sentences_index(sentences: Sequence[Sentence]) -> dict[str, tuple[Sentence, ...]]:
    """Every sentence of the body, by its hash (a hash may appear on more than one page)."""
    grouped: dict[str, list[Sentence]] = {}
    for sentence in sentences:
        grouped.setdefault(sentence.sentence_hash, []).append(sentence)
    return {digest: tuple(items) for digest, items in grouped.items()}


def check_item(
    item: ExtractedValue,
    *,
    sentences_by_hash: Mapping[str, tuple[Sentence, ...]],
    profile: M3Profile,
    table_geometry: Mapping[str, TableGeometry] | None = None,
) -> ItemVerdict:
    """Check the provenance limbs for one item; the first failure wins.

    ``table_geometry`` is the publication's derived table geometry (``martes.extraction.table``),
    keyword-only and defaulted so every existing call site keeps today's behaviour. When supplied,
    limb 5c also reads the cell's **own resolved row-label sentence** (V14t), limb 5d reads the
    **union** of the cited sentence and the cell's resolved column header, and the header is read
    only when the span is a table cell **for this item** (header and row both resolve). Limb order,
    the closed codes and the exclusion veto are unchanged.
    """
    if item.property_id not in profile.property_ids:
        return _drop("property_not_in_profile")
    occurrences = sentences_by_hash.get(item.source.sentence_hash, ())
    if not occurrences:
        return _drop("sentence_hash_unresolved")
    # ``quote`` and ``source.page`` are code-supplied from the resolved sentence (D1): the
    # quote-in-line and page-mismatch limbs cannot fail, so they are retired, not left passing.
    sentence = occurrences[0]
    if item.value is not None and not value_stated(sentence.text, item.value):
        return _drop("value_not_in_sentence")
    registry_unit = profile.registry_unit(item.property_id)
    canonical = profile.canonical_unit(item.unit)
    if normalise(canonical) != normalise(registry_unit) and not (
        unit_stated(sentence.text, item.unit) or unit_stated(sentence.text, canonical)
    ):
        return _drop("unit_not_in_sentence")
    # One scope resolution feeds the row-label operand (5c) and the header limb (5d). The material
    # union reads the row side only; 5d keeps its both-sides admission.
    scope = _table_scope(table_geometry, sentence, item, profile)
    if item.material_mention is not None and not material_stated(
        sentence.text, item.material_mention, scope_text=row_scope_text(scope)
    ):
        return _drop("material_not_in_sentence")
    surface = profile.surface_verdict(item.property_id, sentence.text)
    header_surface = _scoping_header_surface(scope, item, profile)
    excluded = surface.excluded or (header_surface is not None and header_surface.excluded)
    declared = surface.declared or (header_surface is not None and header_surface.declared)
    matched = (surface.declared and surface.matches) or (
        header_surface is not None and header_surface.declared and header_surface.matches
    )
    if excluded:
        return _drop("surface_form_excluded")
    if declared and not matched:
        return _drop("surface_form_unmatched")
    return ItemVerdict(ok=True, reason_code=None, attestation_grade=not declared, sentence=sentence)


def _table_scope(
    table_geometry: Mapping[str, TableGeometry] | None,
    sentence: Sentence,
    item: ExtractedValue,
    profile: M3Profile,
) -> TableScope | None:
    """The item's resolved table scope once, or ``None`` when its span does not participate."""
    if table_geometry is None:
        return None
    geometry = table_geometry.get(sentence.span_id)
    if geometry is None:
        return None
    return resolve_table_scope(
        geometry,
        declares=lambda text: profile.surface_verdict(item.property_id, text).matches,
        material_check=_material_check(item.material_mention, sentence.text),
    )


def _scoping_header_surface(
    scope: TableScope | None,
    item: ExtractedValue,
    profile: M3Profile,
) -> SurfaceVerdict | None:
    """The surface verdict on the cell's column header, when the span is a cell for this item.

    The header is consulted only when the span is a table cell **for the item** — its column
    resolves exactly one declaring header and its row side resolves by either route. A span that
    fails either side contributes no scope evidence, so the caller keeps today's behaviour. The
    resolved ``scope`` is passed in from :func:`check_item`, so this limb and limb 5c read one
    resolution.
    """
    if scope is None or scope.header_code is not None or scope.row_code is not None:
        return None
    if scope.column_header is None:  # pragma: no cover - a resolved header is always present
        return None
    return profile.surface_verdict(item.property_id, scope.column_header.text)


def _material_check(mention: str | None, sentence: str) -> Callable[[], bool] | None:
    """The item-aware sentence route (3b): a non-empty mention the cited sentence states.

    Reuses the existing limb-5c material check; an absent or blank mention yields ``None`` so the
    row side fails closed rather than treating "no material" as satisfied (the vacuity pin).
    """
    if mention is None or not mention.strip():
        return None
    return lambda: material_stated(sentence, mention)


def _drop(reason_code: str) -> ItemVerdict:
    return ItemVerdict(ok=False, reason_code=reason_code, attestation_grade=False, sentence=None)


def crossed_value_ids(
    items: Sequence[tuple[ExtractedValue, Sentence]],
) -> tuple[str, ...]:
    """Value ids whose (mention, value) pairing crosses another item's in the same sentence.

    ``items`` are the items that passed their per-item checks, each with the sentence it resolved
    to, in the model's order. Only items that name a material **and** carry a value take part: a
    null value or a null mention has no position to compare. Both members of a crossing pair
    drop: the model's pairing, not one side of it, is what failed.
    """
    placed: dict[str, list[tuple[str, int, int]]] = {}
    for item, sentence in items:
        if item.material_mention is None or item.value is None:
            continue
        mention_at = literal_position(sentence.text, item.material_mention)
        value_at = _value_position(sentence.text, item.value)
        if mention_at is None or value_at is None:
            continue
        placed.setdefault(item.source.sentence_hash, []).append(
            (item.value_id, mention_at, value_at)
        )
    crossed: set[str] = set()
    for group in placed.values():
        for left in range(len(group)):
            for right in range(left + 1, len(group)):
                left_id, left_mention, left_value = group[left]
                right_id, right_mention, right_value = group[right]
                if (left_mention - right_mention) * (left_value - right_value) < 0:
                    crossed.add(left_id)
                    crossed.add(right_id)
    return tuple(sorted(crossed))


def _value_position(sentence: str, value: float) -> int | None:
    """The start offset of the numeric token that states ``value``, or ``None``."""
    wanted = six_significant(value)
    for position, token in numeric_token_positions(sentence):
        if six_significant(token) == wanted:
            return position
    return None
