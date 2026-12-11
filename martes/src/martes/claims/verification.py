"""Verification and the publishability conjunction (design §B.4.2; G1 D6, H-2, C-5).

**Verification is a post-decomposition gate, not a fifth stage.** It is decided from the claim and
its resolved source sentence, with the same pinned normalisation the extraction lane uses (round 3
§B.3), so a claim and an extraction value that state the same number agree on what "stated" means:

* ``verified`` — the claim's material, property, value and unit are all stated by the source
  sentence: the material mention is a token sequence of the sentence, the property's declared
  surface form matches, the value appears among the sentence's numeric tokens (six significant
  digits) and the unit is stated or is a declared spelling of the same unit;
* ``contradicted`` — the sentence states a *different* value, or a different unit of the claim's
  own property (its registry unit and declared equivalents), where the claim asserts one;
* ``unverifiable`` — the claim cannot be tied to a source sentence at all, or the limb that fails is
  one the sentence neither states nor denies (a mention it never names, a property it never
  discusses, a value it never states, a condition it never states). That is the safe direction: an
  unverifiable claim is recorded and reviewed, never published.

**The table scope (V14r-C').** When a claim's cited sentence is a table cell for that claim — its
column resolves exactly one declaring header and its row side resolves — the **property** and
**material** limbs read the union of the cited sentence and that scope (the column-header sentence
for the property, the row-label sentence for the material). Value, unit and condition stay on the
cited sentence. An unresolved scope keeps the cited-sentence-only reading unchanged.

**Conditions (Ruling 2).** A claim's conditions are code-derived by **inheritance** from the
extraction item it restates (:func:`inherit_conditions`) — no second model call. A condition the
model supplied on the claim but the source sentence does not state makes the claim
``unverifiable`` (with no ``withheld_reason``, like every verification failure). ``source_value_
disputed`` matches asymmetrically: a **conditioned** claim matches only an item with the same
condition identity, while an **unconditioned** claim matches any item — the withhold-only
fallback, which can only ever add a withholding and never clear one.

A claim with a null value is allowed by the decomposition prompt ("null when the sentence states
the property only in words"); the value limb is then skipped and the unit limb still applies. A
null unit likewise has nothing the sentence must state, so the unit limb is skipped; a unit the
claim does state is always checked.

**The publishability conjunction.** A claim reaches the graph and Qdrant only when **all** of:

``verification == "verified"`` and the material entity is ok (a recomputable key, or a
model-assisted merge confirmed by review) and the source value is not ``disputed`` and the
provenance chain resolves (sentence hash -> span -> page -> canonical markdown -> CAS PDF -> the
publication's DOI, or its derived document id for a document-origin paper). The first failing limb
names the single ``withheld_reason``. A claim that fails *verification*
carries no ``withheld_reason`` — the contract's enum is the three non-verification reasons, and the
verification outcome already excludes it.

**The provenance chain is re-checked, not assumed.** The stage resolves the sentence from the body
it just read, and this module re-reads the four facts the chain rests on: the span on the claimed
page carries this sentence hash, the sidecar's markdown hash is the publication row's, the
sidecar's PDF hash is the row's, and the claim's origin (DOI, or the derived document id) is the
publication's. A publication whose sidecar and row disagree is withheld ``provenance_unresolved``
rather than published.

**What entity_ok reads.** A deterministic claim (no row for its ``mat_`` id) is ok only when it
carries its recomputable ``material_key``. A claim naming a recorded identity is ok only when its
review status is ``confirmed``; a ``pending`` or ``refused`` merge does not publish, which is H-2's
merge-review fence. Nothing here guesses a merge: the stage resolves a mention deterministically
first and only adopts a merge the entity stage already recorded and confirmed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

from martes.contracts._types import EntityId, MaterialKey, condition_identity
from martes.contracts.claim_set import Claim, Verification, WithheldReason
from martes.contracts.extraction import ExtractedValue, Extraction
from martes.contracts.inbox_job import document_id_for_sha256
from martes.contracts.parse import Parse
from martes.contracts.publish import Publication
from martes.entity.key import ResolvedMaterial, resolve_mention
from martes.extraction.conflicts import label_material_identity
from martes.extraction.normalise import (
    conditions_stated,
    normalise,
    numeric_tokens,
    six_significant,
    unit_stated,
    value_stated,
)
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile
from martes.extraction.table import TableGeometry, TableScope, resolve_table_scope
from martes.state.database import Database
from martes.state.entity_merge_schema import read_entity_identities, read_review_status

__all__ = [
    "ClaimContext",
    "claim_publishability",
    "claim_table_scope",
    "entity_ok",
    "inherit_conditions",
    "provenance_resolves",
    "resolve_claim_entity",
    "source_value_disputed",
    "verify_claim",
    "verify_claim_detail",
]


@dataclass(frozen=True)
class ClaimContext:
    """Everything the verification and publishability limbs read, gathered once per stage run."""

    publication: Publication
    sidecar: Parse
    sentences: Mapping[str, tuple[Sentence, ...]]
    profile: M3Profile
    extraction: Extraction
    database: Database
    # The publication's one table geometry (``martes.extraction.table``), built once per run. A
    # defaulted internal field: every existing constructor keeps working and no stored contract
    # moves. Empty means today's cited-sentence-only behaviour.
    table_geometry: Mapping[str, TableGeometry] = field(default_factory=dict)


def verify_claim(claim: Claim, context: ClaimContext) -> Verification:
    """The post-decomposition verification outcome for one claim (D6)."""
    return verify_claim_detail(claim, context)[0]


def verify_claim_detail(claim: Claim, context: ClaimContext) -> tuple[Verification, str]:
    """The outcome and the closed code of the limb that decided it.

    The outcome is exactly what :func:`verify_claim` returns; the reason is the diagnosis a
    ``contradicted_claim`` needs and is consumed only by the opt-in claim-record dump, never
    persisted. Each reason names one limb of the gate below.

    **The table scope is a union, not a replacement (V14r-C').** When the cited span is a table
    cell *for this claim* (:func:`claim_table_scope`), the property limb also reads the cell's
    column-header sentence and the material limb also reads its row-label sentence: a claim passes
    when the cited sentence **or** the scope states the fact. An exclusion or an unmatched declared
    form in either text fails closed, and the cited sentence stays authoritative so a cell that
    states its own tuple is unchanged. Value, unit and condition stay on the cited sentence; an
    unresolved scope keeps exactly today's behaviour.
    """
    sentence = _resolved_sentence(claim, context)
    if sentence is None:
        return "unverifiable", "sentence_unresolved"
    if claim.property_id not in context.profile.property_ids:
        return "unverifiable", "property_unknown"
    scope = claim_table_scope(claim, context)
    header_surface = (
        context.profile.surface_verdict(claim.property_id, scope.column_header.text)
        if scope is not None and scope.column_header is not None
        else None
    )
    surface = context.profile.surface_verdict(claim.property_id, sentence.text)
    excluded = surface.excluded or (header_surface is not None and header_surface.excluded)
    declared = surface.declared or (header_surface is not None and header_surface.declared)
    matched = (surface.declared and surface.matches) or (
        header_surface is not None and header_surface.declared and header_surface.matches
    )
    if excluded or (declared and not matched):
        return "unverifiable", "property_surface_mismatch"
    row_label = scope.row_label if scope is not None else None
    if not _material_stated(sentence.text, claim.material_mention) and not (
        row_label is not None and _material_stated(row_label.text, claim.material_mention)
    ):
        return "unverifiable", "material_not_stated"
    if claim.value is not None and not value_stated(sentence.text, claim.value):
        if numeric_tokens(sentence.text):
            return "contradicted", "value_contradicted"
        return "unverifiable", "value_not_stated"
    if claim.unit is not None:
        if not _unit_equivalent_stated(sentence.text, claim.unit, context.profile):
            if _different_known_unit(sentence.text, claim.unit, claim.property_id, context.profile):
                return "contradicted", "unit_contradicted"
            return "unverifiable", "unit_not_stated"
    if not conditions_stated(sentence.text, claim.conditions, context.profile):
        return "unverifiable", "condition_not_stated"
    return "verified", "verified"


def claim_table_scope(claim: Claim, context: ClaimContext) -> TableScope | None:
    """The cited cell's resolved table scope, or ``None`` when it is not a cell for this claim.

    The scope is read from the same derivation ``V14r-C`` produced: the cited span's geometry, the
    item's declaring column header and its row side. A span contributes scope only when **both**
    sides resolve (``header_code is None`` and ``row_code is None``) — the item-aware admission —
    so a span with no header, an ambiguous header, no left label, or an ambiguous left label keeps
    today's cited-sentence-only behaviour for its claim.

    The row side's sentence route (``V14r-S2`` (3b)) binds the claim's **non-empty** material
    mention to the cited sentence with this lane's own token check (``_material_stated``); an
    absent or blank mention supplies no route, so "no material" is never treated as satisfied.
    """
    sentence = _resolved_sentence(claim, context)
    if sentence is None:
        return None
    geometry = context.table_geometry.get(sentence.span_id)
    if geometry is None:
        return None
    scope = resolve_table_scope(
        geometry,
        declares=lambda text: context.profile.surface_verdict(claim.property_id, text).matches,
        material_check=_material_check(claim.material_mention, sentence.text),
    )
    if scope.header_code is not None or scope.row_code is not None:
        return None
    return scope


def claim_publishability(claim: Claim, context: ClaimContext) -> tuple[bool, WithheldReason | None]:
    """Whether the claim may reach both stores, and if not, the one reason it may not."""
    if claim.verification != "verified":
        return False, None
    if not entity_ok(claim, database=context.database):
        return False, "entity_unreviewed"
    if source_value_disputed(claim, context):
        return False, "source_disputed"
    if not provenance_resolves(claim, context):
        return False, "provenance_unresolved"
    return True, None


def entity_ok(claim: Claim, *, database: Database) -> bool:
    """H-2's entity fence: a recomputable key, or a merge the review confirmed."""
    if claim.material_entity_id is None:
        return False
    status = read_review_status(database, claim.material_entity_id)
    if status is None:
        return claim.material_key is not None
    return status == "confirmed"


def source_value_disputed(claim: Claim, context: ClaimContext) -> bool:
    """Whether the extraction value this claim restates is ``disputed`` (C-5).

    A claim restates one value: the extracted value of the same sentence, property, material
    identity and value. Any other extracted value — a different sentence, property, material or
    number — is not this claim's source and cannot make it disputed.

    The material identity is read through the same label leaf the conflict key uses (V14s-C3), so a
    row-label cell — whose item carries neither a key nor a mention — matches the identity the
    conflict reader assigned it. Conditions match asymmetrically (Ruling 2): a **conditioned** claim
    matches only an item with the same condition identity, while an **unconditioned** claim matches
    any item. The fallback is withhold-only — it can add a ``source_disputed`` withholding, never
    clear one.
    """
    label = _claim_label(claim, context)
    identity = _claim_material_identity(claim, label)
    conditions = condition_identity(claim.conditions)
    for item in context.extraction.items:
        if not _restates(claim, item, identity=identity, label=label, conditions=conditions):
            continue
        if item.disposition == "disputed":
            return True
    return False


def inherit_conditions(claim: Claim, context: ClaimContext) -> Claim:
    """The claim with the conditions of the extraction item it restates (Ruling 2).

    Claim-side conditions are **code-derived, never a second model output**: the claim inherits
    the typed conditions of the extraction value it restates under the same match rule
    :func:`source_value_disputed` uses (including the shared label identity, V14s-C3). An
    already-conditioned claim is returned unchanged (code never overwrites what it was given), and
    a claim whose value no extraction item matches keeps no conditions rather than inventing one.
    The first matching item wins when several match, which is the same order
    ``source_value_disputed`` reads.
    """
    if claim.conditions:
        return claim
    label = _claim_label(claim, context)
    identity = _claim_material_identity(claim, label)
    for item in context.extraction.items:
        if not _restates(claim, item, identity=identity, label=label, conditions=""):
            continue
        return Claim.model_validate(
            {
                **claim.model_dump(),
                "conditions": [condition.model_dump() for condition in item.conditions],
            }
        )
    return claim


def _restates(
    claim: Claim,
    item: ExtractedValue,
    *,
    identity: str,
    label: str | None,
    conditions: str,
) -> bool:
    """Whether ``item`` is the extraction value ``claim`` restates (the shared match rule).

    ``label`` is the cited cell's row-label text (``None`` when it is not a table cell); the item's
    identity falls back to it through the shared leaf when the item carries no key or mention.
    ``conditions`` is the claim's condition identity: when it is non-empty the item must carry the
    same identity; when it is ``""`` the condition limb is skipped (the withhold-only fallback).
    """
    if item.source.sentence_hash != claim.source.sentence_hash:
        return False
    if item.property_id != claim.property_id:
        return False
    if _item_material_identity(item, label) != identity:
        return False
    if not _same_value(claim.value, item.value):
        return False
    return not conditions or condition_identity(item.conditions) == conditions


def _claim_label(claim: Claim, context: ClaimContext) -> str | None:
    """The cited cell's row-label text for this claim, or ``None`` when it is not a table cell."""
    scope = claim_table_scope(claim, context)
    if scope is None or scope.row_label is None:
        return None
    return scope.row_label.text


def _claim_material_identity(claim: Claim, label: str | None) -> str:
    """The claim's identity: its own key/mention, else the shared label leaf (V14s-C3)."""
    if claim.material_key is not None or claim.material_mention is not None:
        return _material_identity(claim.material_key, claim.material_mention)
    resolved = label_material_identity(label) if label is not None else None
    return resolved or ""


def _item_material_identity(item: ExtractedValue, label: str | None) -> str:
    """The extraction item's identity: its own key/mention, else the shared label leaf (V14s-C3).

    A row-label cell's item carries no key or mention of its own; its identity is the label's
    identity through the same leaf the conflict key uses, so the claim lane reads the identity the
    conflict key read. A keyed or mention-bearing item is unchanged (its own identity wins).
    """
    if item.material_key is not None or item.material_mention is not None:
        return _material_identity(item.material_key, item.material_mention)
    resolved = label_material_identity(label) if label is not None else None
    return resolved or ""


def provenance_resolves(claim: Claim, context: ClaimContext) -> bool:
    """The chain claim -> sentence -> span -> page -> markdown -> PDF -> origin, re-checked here."""
    sentence = _resolved_sentence(claim, context)
    if sentence is None:
        return False
    if sentence.sentence_hash != claim.source.sentence_hash:
        return False
    if sentence.span_id != claim.source.span_id:
        return False
    publication = context.publication
    if publication.markdown_sha256 is None:
        return False
    if context.sidecar.markdown_sha256 != publication.markdown_sha256:
        return False
    if publication.pdf_sha256 is None:
        return False
    if context.sidecar.pdf_sha256 != publication.pdf_sha256:
        return False
    return _origin_resolves(claim, publication)


def _origin_resolves(claim: Claim, publication: Publication) -> bool:
    """Whether the claim's origin is the publication's: its DOI, or the derived document id.

    A DOI-vs-DOI comparison passes for a document-origin publication as ``None == None``, admitting
    a claim that names no origin at all. So the DOI-less branch fails closed: the claim must carry
    the id derived from the admitted PDF (``publication.pdf_sha256``, already non-null here), and a
    null ``document_id`` — the shape the ``None == None`` comparison used to let through — does
    not resolve.
    """
    if publication.doi is not None:
        return claim.doi == publication.doi
    if publication.pdf_sha256 is None:  # defensive: provenance_resolves guards this already
        return False
    return claim.doi is None and claim.document_id == document_id_for_sha256(publication.pdf_sha256)


def resolve_claim_entity(
    mention: str, *, database: Database
) -> tuple[MaterialKey | None, EntityId | None]:
    """The deterministic key and entity id for a mention, adopting a confirmed merge if one exists.

    A mention with no deterministic key yields no identity and so withholds ``entity_unreviewed``.
    A mention that resolves deterministically normally keeps its own ``mat_`` id; if the entity
    stage recorded a **confirmed** merge over that identity, the merged id is adopted so the claim
    and the graph name one cluster. A pending or refused merge is not adopted: the claim keeps the
    deterministic id and publishes under it, which is the recomputable identity D4 permits.
    """
    resolution = resolve_mention(mention)
    if not isinstance(resolution, ResolvedMaterial):
        return None, None
    merged = _confirmed_merge(database, resolution.entity_id)
    entity_id = resolution.entity_id if merged is None else merged
    return resolution.material_key, entity_id


def _confirmed_merge(database: Database, source_entity_id: EntityId) -> EntityId | None:
    """The first confirmed merge whose sources include ``source_entity_id``, in recorded order."""
    for identity in read_entity_identities(database):
        if not identity.model_assisted or identity.review_status != "confirmed":
            continue
        if source_entity_id in identity.source_entity_ids:
            return identity.entity_id
    return None


def _resolved_sentence(claim: Claim, context: ClaimContext) -> Sentence | None:
    """The source sentence on the claimed page, or ``None`` when the chain does not reach one."""
    for sentence in context.sentences.get(claim.source.sentence_hash, ()):
        if sentence.page == claim.source.page:
            return sentence
    return None


def _unit_equivalent_stated(sentence: str, unit: str, profile: M3Profile) -> bool:
    """Whether the sentence states any declared spelling of ``unit`` (S9g)."""
    return any(unit_stated(sentence, spelling) for spelling in profile.equivalent_units(unit))


def _different_known_unit(sentence: str, unit: str, property_id: str, profile: M3Profile) -> bool:
    """Whether the sentence states a *different* unit than the claim asserts, for this property.

    The set is the property's own registry unit and its declared equivalents, so a unit that
    belongs to another property (a voltage in a specific-capacity sentence) is never "different"
    here — it cannot turn a claim contradicted. Comparison is on **canonical** forms, so a
    declared equivalent spelling of the claim's unit is not "different" either. A unit outside
    the set is not matched; the caller then withholds ``unverifiable``, never publishes.
    """
    property_unit = profile.registry_unit(property_id)
    wanted = normalise(profile.canonical_unit(unit))
    if normalise(profile.canonical_unit(property_unit)) == wanted:
        return False
    return any(
        unit_stated(sentence, spelling) for spelling in profile.equivalent_units(property_unit)
    )


def _material_identity(key: MaterialKey | None, mention: str | None) -> str:
    if key is not None:
        return key
    if mention is not None:
        return normalise(mention)
    return ""


_TOKEN: Final = re.compile(r"[^0-9a-z]+")


def _material_check(mention: str, sentence: str) -> Callable[[], bool] | None:
    """The item-aware sentence route (3b), bound to a non-empty mention and the cited sentence.

    An absent or blank mention yields ``None`` so the row side fails closed rather than treating
    "no material" as satisfied (the ``V14r-S2`` vacuity pin). The check is this lane's own
    :func:`_material_stated`, never a new tokeniser or a second material rule.
    """
    if not mention.strip():
        return None
    return lambda: _material_stated(sentence, mention)


def _material_stated(sentence: str, mention: str) -> bool:
    """Whether the mention is a **token sequence** of the sentence (round 4 §B.3.2(a)).

    This is deliberately not the extraction lane's substring helper
    (``martes.extraction.normalise.material_stated``): a substring test lets the mention ``Al``
    match the word "also", publishing a claim against a material the sentence never names. The
    token rule is the design's mechanical fix for exactly that fixture, and it is safe to hold here
    even while the extraction limb still uses the substring form — the claim gate is stricter, so
    it can never publish what the design refuses (recorded as a cross-lane finding in the S16
    report).
    """
    wanted = _tokens(mention)
    haystack = _tokens(sentence)
    if not wanted or len(wanted) > len(haystack):
        return False
    width = len(wanted)
    return any(
        haystack[start : start + width] == wanted for start in range(len(haystack) - width + 1)
    )


def _tokens(text: str) -> list[str]:
    return [part for part in _TOKEN.split(normalise(text)) if part]


def _same_value(left: float | None, right: float | None) -> bool:
    if left is None or right is None:
        return left is None and right is None
    return six_significant(left) == six_significant(right)
