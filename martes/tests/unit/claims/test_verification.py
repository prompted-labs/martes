"""Verification and the publishability conjunction, one limb at a time (D6; design §B.4.2).

Every test changes exactly one fact from a claim that verifies, so the outcome it asserts is the
outcome that fact alone produces. The context is real: the sentence comes from the fixture body,
the sidecar from CAS, and the extraction record from the fixture.
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from martes.claims.sentences import claim_candidates
from martes.claims.verification import (
    ClaimContext,
    _claim_material_identity,
    _item_material_identity,
    claim_publishability,
    claim_table_scope,
    entity_ok,
    inherit_conditions,
    provenance_resolves,
    resolve_claim_entity,
    source_value_disputed,
    verify_claim,
    verify_claim_detail,
)
from martes.contracts._types import Condition
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.contracts.publish import Publication
from martes.entity.key import ResolvedMaterial, resolve_mention
from martes.entity.merge import propose_merge, with_review_status
from martes.extraction.conflicts import label_material_identity
from martes.extraction.passages import Sentence
from martes.extraction.provenance import sentences_index
from martes.extraction.table import derive_table_geometry
from martes.parse.worker import sentence_hash
from martes.state.entity_merge_schema import write_entity_identity

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
ANNEAL = "The electrode was annealed at 700 C."
MATERIAL = "LiFePO4"


def _body(world: Any) -> bytes:
    assert world.publication.markdown_sha256 is not None
    return cast(bytes, world.store.get(world.publication.markdown_sha256))


def _sentence(world: Any, text: str, page: int) -> Sentence:
    for candidate in claim_candidates(_body(world), world.sidecar):
        if candidate.sentence.text == text and candidate.sentence.page == page:
            return candidate.sentence
    raise AssertionError("the fixture body does not carry this sentence")


def _context(
    world: Any,
    *,
    extraction: Extraction | None = None,
    publication: Publication | None = None,
) -> ClaimContext:
    candidates = claim_candidates(_body(world), world.sidecar)
    return ClaimContext(
        publication=world.publication if publication is None else publication,
        sidecar=world.sidecar,
        sentences=sentences_index([candidate.sentence for candidate in candidates]),
        profile=world.profile,
        extraction=world.extraction if extraction is None else extraction,
        database=world.database,
    )


def _resolved(mention: str = MATERIAL) -> tuple[str, str]:
    resolution = resolve_mention(mention)
    assert isinstance(resolution, ResolvedMaterial)
    return resolution.material_key, resolution.entity_id


def _claim(sentence: Sentence, **over: Any) -> Claim:
    values: dict[str, Any] = {
        "claim_id": "clm_" + "1" * 32,
        "publication_id": PUBLICATION_ID,
        "doi": DOI,
        "material_mention": MATERIAL,
        "material_key": None,
        "material_entity_id": None,
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "statement": "LiFePO4 has a specific capacity of 150 mAh/g.",
        "source": ClaimSource(
            sentence_hash=sentence.sentence_hash,
            span_id=sentence.span_id,
            page=sentence.page,
            section=sentence.section,
            origin=sentence.origin,
        ),
        "decomposition_index": 0,
        "claimify": ClaimifyTrace(
            selection="selected",
            disambiguation="resolved",
            stage_prompt_ids=["martes.prompt.claimify_select"],
        ),
        "verification": "verified",
        "withheld_reason": None,
        "graph_node_id": None,
        "qdrant_point_id": None,
        "prompt_id": "martes.prompt.claim_set",
        "prompt_version": "0.2.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    values.update(over)
    return Claim.model_validate(values)


def _keyed(sentence: Sentence, **over: Any) -> Claim:
    key, entity_id = _resolved()
    return _claim(sentence, material_key=key, material_entity_id=entity_id, **over)


# ---- verification ---------------------------------------------------------------------------


def test_a_claimed_value_the_sentence_states_is_verified(world: Any) -> None:
    context = _context(world)
    assert verify_claim(_keyed(_sentence(world, CAPACITY, 1)), context) == "verified"


def test_a_different_value_is_contradicted(world: Any) -> None:
    context = _context(world)
    claim = _keyed(_sentence(world, CAPACITY, 1), value=140.0)
    assert verify_claim(claim, context) == "contradicted"


def test_a_different_unit_is_contradicted(world: Any) -> None:
    context = _context(world)
    claim = _keyed(_sentence(world, CAPACITY, 1), value=None, unit="V")
    assert verify_claim(claim, context) == "contradicted"


# ---- equivalent unit spellings (S9g) --------------------------------------------------------


def _one_sentence(world: Any, text: str, page: int = 1) -> tuple[ClaimContext, Sentence]:
    """A context whose only sentence is ``text``, so a spelling can be tested in isolation."""
    sentence = Sentence(
        page=page,
        text=text,
        sentence_hash=sentence_hash(text),
        section="results",
        origin="text",
        span_id="spn_" + "4" * 32,
    )
    base = _context(world)
    context = ClaimContext(
        publication=base.publication,
        sidecar=base.sidecar,
        sentences={sentence.sentence_hash: (sentence,)},
        profile=base.profile,
        extraction=base.extraction,
        database=base.database,
    )
    return context, sentence


# The real S9g defect: paper 1 states ``mAh g−1`` (U+2212 MINUS) where the claim says ``mAh/g``.
MINUS_CAPACITY = "LiFePO4 delivers a high specific capacity of 469.66 mAh g−1 after 500 cycles."


def test_the_minus_sign_spelling_of_the_claimed_unit_verifies(world: Any) -> None:
    """A declared equivalent spelling satisfies the unit limb instead of reading as different."""
    context, sentence = _one_sentence(world, MINUS_CAPACITY)
    claim = _claim(sentence, value=469.66, unit="mAh/g")
    assert verify_claim_detail(claim, context) == ("verified", "verified")


@pytest.mark.parametrize("spelling", ["mAh g-1", "mA h/g", "mAh*g-1"])
def test_each_declared_equivalent_spelling_of_the_claimed_unit_verifies(
    world: Any, spelling: str
) -> None:
    text = f"LiFePO4 delivers a high specific capacity of 469.66 {spelling} after 500 cycles."
    context, sentence = _one_sentence(world, text)
    claim = _claim(sentence, value=469.66, unit="mAh/g")
    assert verify_claim_detail(claim, context) == ("verified", "verified")


def test_a_genuinely_different_unit_for_the_property_is_contradicted(world: Any) -> None:
    """The sentence states the property's own unit; the claim asserts a different one."""
    context, sentence = _one_sentence(world, MINUS_CAPACITY)
    claim = _claim(sentence, value=469.66, unit="S/cm")
    assert verify_claim_detail(claim, context) == ("contradicted", "unit_contradicted")


def test_a_sentence_stating_no_unit_is_unverifiable(world: Any) -> None:
    text = "LiFePO4 delivers a high specific capacity of 469.66 after 500 cycles."
    context, sentence = _one_sentence(world, text)
    claim = _claim(sentence, value=469.66, unit="mAh/g")
    assert verify_claim_detail(claim, context) == ("unverifiable", "unit_not_stated")


def test_a_cross_property_unit_in_the_sentence_does_not_poison_the_unit_limb(
    world: Any,
) -> None:
    """A specific_capacity sentence that mentions a voltage still states the claim's unit."""
    text = "LiFePO4 delivers a high specific capacity of 469.66 mAh g−1 at 3.2 V after 500 cycles."
    context, sentence = _one_sentence(world, text)
    claim = _claim(sentence, value=469.66, unit="mAh/g")
    assert verify_claim_detail(claim, context) == ("verified", "verified")


def test_another_propertys_unit_alone_is_not_a_different_unit_for_this_property(
    world: Any,
) -> None:
    """A voltage in a specific-capacity sentence is not a *different* unit for that property.

    The "different known unit" set is scoped to the claim property's registry unit and its
    declared equivalents, so a unit belonging to another property withholds ``unverifiable`` —
    the safe direction — instead of turning the claim contradicted.
    """
    text = "LiFePO4 shows a high specific capacity of 469.66 at 3.2 V after 500 cycles."
    context, sentence = _one_sentence(world, text)
    claim = _claim(sentence, value=469.66, unit="mAh/g")
    assert verify_claim_detail(claim, context) == ("unverifiable", "unit_not_stated")


def test_a_sentence_the_body_does_not_hold_is_unverifiable(world: Any) -> None:
    context = _context(world)
    claim = _claim(
        _sentence(world, CAPACITY, 1),
        source=ClaimSource(
            sentence_hash="f" * 64,
            span_id="spn_" + "0" * 32,
            page=1,
            section="results",
            origin="text",
        ),
    )
    assert verify_claim(claim, context) == "unverifiable"


def test_a_material_the_sentence_never_names_is_unverifiable(world: Any) -> None:
    context = _context(world)
    claim = _keyed(_sentence(world, CAPACITY, 1), material_mention="LiCoO2")
    assert verify_claim(claim, context) == "unverifiable"


def test_a_material_is_matched_as_a_token_sequence_not_a_substring(world: Any) -> None:
    text = "The alloy also shows a specific capacity of 150 mAh/g."
    sentence = Sentence(
        page=1,
        text=text,
        sentence_hash=sentence_hash(text),
        section="results",
        origin="text",
        span_id="spn_" + "1" * 32,
    )
    base = _context(world)
    context = ClaimContext(
        publication=base.publication,
        sidecar=base.sidecar,
        sentences={sentence.sentence_hash: (sentence,)},
        profile=base.profile,
        extraction=base.extraction,
        database=base.database,
    )
    claim = _claim(
        sentence,
        material_mention="Al",
        material_key="Al1",
        material_entity_id="mat_" + "2" * 32,
    )
    assert verify_claim(claim, context) == "unverifiable"


def test_a_surface_form_split_by_a_typographic_ligature_still_verifies(world: Any) -> None:
    """The claim lane reads limb 5d from the same normalised text as the extraction lane.

    The sentence spells ``fi`` as one codepoint (``U+FB01``), as a PDF text layer may. A raw-text
    surface-form match would drop the claim; both lanes route through ``surface_verdict``, which
    normalises, so the claim verifies.
    """
    text = "The speci\ufb01c capacity of LiFePO4 is 150 mAh/g."
    sentence = Sentence(
        page=1,
        text=text,
        sentence_hash=sentence_hash(text),
        section="results",
        origin="text",
        span_id="spn_" + "3" * 32,
    )
    base = _context(world)
    context = ClaimContext(
        publication=base.publication,
        sidecar=base.sidecar,
        sentences={sentence.sentence_hash: (sentence,)},
        profile=base.profile,
        extraction=base.extraction,
        database=base.database,
    )
    assert verify_claim(_keyed(sentence), context) == "verified"


def test_a_property_the_sentence_never_discusses_is_unverifiable(world: Any) -> None:
    context = _context(world)
    claim = _keyed(_sentence(world, CAPACITY, 1), property_id="density", value=None, unit=None)
    assert verify_claim(claim, context) == "unverifiable"


def test_a_sentence_that_states_no_value_at_all_is_unverifiable(world: Any) -> None:
    context = _context(world)
    claim = _keyed(
        _sentence(world, ANNEAL, 3),
        property_id="specific_capacity",
        value=150.0,
        unit="mAh/g",
        material_mention="LiFePO4",
    )
    assert verify_claim(claim, context) == "unverifiable"


# ---- provenance ----------------------------------------------------------------------------


def test_provenance_resolves_on_the_full_chain(world: Any) -> None:
    assert provenance_resolves(_keyed(_sentence(world, CAPACITY, 1)), _context(world))


def test_provenance_does_not_resolve_when_the_sidecar_and_row_disagree(world: Any) -> None:
    publication = Publication.model_validate(
        {**world.publication.model_dump(), "pdf_sha256": "d" * 64}
    )
    claim = _keyed(_sentence(world, CAPACITY, 1))
    assert not provenance_resolves(claim, _context(world, publication=publication))


def test_provenance_does_not_resolve_for_a_sentence_the_body_lacks(world: Any) -> None:
    claim = _claim(
        _sentence(world, CAPACITY, 1),
        source=ClaimSource(
            sentence_hash="f" * 64,
            span_id="spn_" + "0" * 32,
            page=1,
            section="results",
            origin="text",
        ),
    )
    assert not provenance_resolves(claim, _context(world))


# ---- the entity fence ----------------------------------------------------------------------


def test_a_deterministic_claim_is_entity_ok(world: Any) -> None:
    assert entity_ok(_keyed(_sentence(world, CAPACITY, 1)), database=world.database)


def test_a_claim_with_no_entity_is_not_entity_ok(world: Any) -> None:
    assert not entity_ok(_claim(_sentence(world, CAPACITY, 1)), database=world.database)


def test_a_merge_is_ok_only_once_review_confirms_it(world: Any) -> None:
    merge = propose_merge(
        [MATERIAL, "LFP"],
        rule_id="rule_m3",
        rule_version="1",
        prompt_id="martes.prompt.entity_merge",
        prompt_version="0.1.0",
        model_tag="glm-5.3-flash:cloud",
    )
    assert isinstance(merge, EntityIdentity)
    write_entity_identity(world.database, merge)
    claim = _claim(
        _sentence(world, CAPACITY, 1),
        material_key=None,
        material_entity_id=merge.entity_id,
    )
    assert not entity_ok(claim, database=world.database)
    confirmed = with_review_status(merge, "confirmed")
    write_entity_identity(world.database, confirmed)
    assert entity_ok(claim, database=world.database)


def test_resolve_claim_entity_adopts_a_confirmed_merge(world: Any) -> None:
    key, entity_id = resolve_claim_entity(MATERIAL, database=world.database)
    assert key is not None
    assert entity_id is not None
    merge = propose_merge(
        [MATERIAL, "LFP"],
        rule_id="rule_m3",
        rule_version="1",
        prompt_id="martes.prompt.entity_merge",
        prompt_version="0.1.0",
        model_tag="glm-5.3-flash:cloud",
        review_status="confirmed",
    )
    assert isinstance(merge, EntityIdentity)
    write_entity_identity(world.database, merge)
    merged_key, merged_entity = resolve_claim_entity(MATERIAL, database=world.database)
    assert merged_key == key
    assert merged_entity == merge.entity_id


def test_an_unresolved_mention_has_no_identity(world: Any) -> None:
    assert resolve_claim_entity("anatase", database=world.database) == (None, None)


# ---- the disputed source value -------------------------------------------------------------


def _with_disposition(world: Any, disposition: str) -> Extraction:
    item = world.extraction.items[0]
    values = {**item.model_dump(), "disposition": disposition}
    if disposition == "disputed":
        values["conflict_group_id"] = "cfg_" + "1" * 32
    return Extraction(
        profile_id="profile.m3.1",
        publication_id=PUBLICATION_ID,
        items=[ExtractedValue.model_validate(values)],
    )


def test_a_disputed_source_value_is_detected(world: Any) -> None:
    claim = _keyed(_sentence(world, CAPACITY, 1))
    disputed = _context(world, extraction=_with_disposition(world, "disputed"))
    assert source_value_disputed(claim, disputed)


def test_an_asserted_source_value_is_not_disputed(world: Any) -> None:
    claim = _keyed(_sentence(world, CAPACITY, 1))
    assert not source_value_disputed(claim, _context(world))


def test_a_different_value_is_not_this_claims_source(world: Any) -> None:
    claim = _keyed(_sentence(world, CAPACITY, 1), value=999.0)
    disputed = _context(world, extraction=_with_disposition(world, "disputed"))
    assert not source_value_disputed(claim, disputed)


# ---- conditions (Ruling 2) ------------------------------------------------------------------


SOURCE_TEXT = "The specific capacity of LiFePO4 is 150 mAh/g."


def _sentence_for(text: str) -> Sentence:
    return Sentence(
        page=1,
        text=text,
        sentence_hash=sentence_hash(text),
        section="results",
        origin="text",
        span_id="spn_" + "5" * 32,
    )


def _extracted(**over: Any) -> dict[str, Any]:
    key, entity_id = _resolved()
    text = over.get("quote", SOURCE_TEXT)
    values: dict[str, Any] = {
        "value_id": "val_" + "3" * 32,
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "quote": text,
        "confidence": "high",
        "material_mention": MATERIAL,
        "material_key": key,
        "material_entity_id": entity_id,
        "source": {
            "page": 1,
            "section": "results",
            "sentence_hash": _sentence_for(text).sentence_hash,
            "origin": "text",
            "span_id": "spn_" + "5" * 32,
        },
        "disposition": "asserted",
        "conflict_group_id": None,
        "prompt_id": "martes.prompt.extraction",
        "prompt_version": "0.3.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    values.update(over)
    return values


def _one_item(item: dict[str, Any]) -> Extraction:
    return Extraction(
        profile_id="profile.m3.1",
        publication_id=PUBLICATION_ID,
        items=[ExtractedValue.model_validate(item)],
    )


def _conditioned_extraction(world: Any) -> Extraction:
    """Two items of the same value under different rates; the 0.2 C one is disputed."""
    base = world.extraction.items[0].model_dump()
    disputed = {
        **base,
        "disposition": "disputed",
        "conflict_group_id": "cfg_" + "1" * 32,
        "conditions": [{"kind": "rate", "amount": 0.2, "unit": "C"}],
    }
    asserted = {
        **base,
        "value_id": "val_" + "2" * 32,
        "conditions": [{"kind": "rate", "amount": 1.0, "unit": "C"}],
    }
    return Extraction(
        profile_id="profile.m3.1",
        publication_id=PUBLICATION_ID,
        items=[ExtractedValue.model_validate(disputed), ExtractedValue.model_validate(asserted)],
    )


def test_a_conditioned_claim_matches_only_its_condition(world: Any) -> None:
    """The 0.2 C claim does not inherit the dispute of the 1 C value at the same number."""
    context = _context(world, extraction=_conditioned_extraction(world))
    at_rate = _keyed(
        _sentence(world, CAPACITY, 1),
        conditions=[{"kind": "rate", "amount": 0.2, "unit": "C"}],
    )
    assert source_value_disputed(at_rate, context)


def test_a_different_condition_does_not_make_the_claim_disputed(world: Any) -> None:
    context = _context(world, extraction=_conditioned_extraction(world))
    other_rate = _keyed(
        _sentence(world, CAPACITY, 1),
        conditions=[{"kind": "rate", "amount": 1.0, "unit": "C"}],
    )
    assert not source_value_disputed(other_rate, context)


def test_an_unconditioned_claim_matches_any_item(world: Any) -> None:
    """The withhold-only fallback: an unconditioned claim still matches a conditioned item."""
    context = _context(world, extraction=_conditioned_extraction(world))
    assert source_value_disputed(_keyed(_sentence(world, CAPACITY, 1)), context)


def test_inherit_conditions_copies_the_matched_item(world: Any) -> None:
    """Claim-side conditions are code-derived from the extraction item, not a model output."""
    item = _extracted(conditions=[{"kind": "rate", "amount": 0.2, "unit": "C"}])
    claim = _keyed(_sentence_for(SOURCE_TEXT))
    inherited = inherit_conditions(claim, _context(world, extraction=_one_item(item)))
    assert [condition.model_dump() for condition in inherited.conditions] == [
        {"kind": "rate", "amount": 0.2, "unit": "C", "qualifier": None}
    ]


def test_inherit_conditions_keeps_an_already_conditioned_claim(world: Any) -> None:
    condition = [Condition(kind="rate", amount=0.5, unit="C")]
    claim = _keyed(_sentence_for(SOURCE_TEXT), conditions=[c.model_dump() for c in condition])
    item = _extracted(conditions=[{"kind": "rate", "amount": 0.2, "unit": "C"}])
    assert inherit_conditions(claim, _context(world, extraction=_one_item(item))) is claim


def test_inherit_conditions_invents_nothing_without_a_matching_item(world: Any) -> None:
    other = "LiFePO4 shows a specific capacity of 100 mAh/g."
    item = _extracted(quote=other, conditions=[{"kind": "rate", "amount": 0.2, "unit": "C"}])
    claim = _keyed(_sentence_for(SOURCE_TEXT))
    assert inherit_conditions(claim, _context(world, extraction=_one_item(item))).conditions == []


def test_a_condition_the_sentence_states_verifies(world: Any) -> None:
    text = "The specific capacity of LiFePO4 is 150 mAh/g at 0.2 C."
    context, sentence = _one_sentence(world, text)
    claim = _claim(sentence, conditions=[{"kind": "rate", "amount": 0.2, "unit": "C"}])
    assert verify_claim_detail(claim, context) == ("verified", "verified")


def test_the_papers_degree_sign_rate_verifies_as_a_c_rate(world: Any) -> None:
    """The paper writes ``0.2°C``: the condition is the C-rate ``0.2 C`` and it is stated."""
    text = "The specific capacity of LiFePO4 is 150 mAh/g at 0.2°C."
    context, sentence = _one_sentence(world, text)
    claim = _claim(sentence, conditions=[{"kind": "rate", "amount": 0.2, "unit": "°C"}])
    assert claim.conditions[0].unit == "C"
    assert verify_claim_detail(claim, context) == ("verified", "verified")


def test_a_supplied_condition_the_sentence_does_not_state_is_unverifiable(world: Any) -> None:
    context = _context(world)
    claim = _keyed(
        _sentence(world, CAPACITY, 1),
        conditions=[{"kind": "rate", "amount": 0.2, "unit": "C"}],
    )
    assert verify_claim_detail(claim, context) == ("unverifiable", "condition_not_stated")


def test_an_unstated_condition_never_enters_the_publishability_conjunction(world: Any) -> None:
    """A verification failure carries no ``withheld_reason``: the claim is not publishable."""
    claim = _keyed(
        _sentence(world, CAPACITY, 1),
        conditions=[{"kind": "rate", "amount": 0.2, "unit": "C"}],
        verification="unverifiable",
    )
    assert claim_publishability(claim, _context(world)) == (False, None)


# ---- the publishability conjunction --------------------------------------------------------


def test_a_verified_claim_with_every_limb_publishes(world: Any) -> None:
    assert claim_publishability(_keyed(_sentence(world, CAPACITY, 1)), _context(world)) == (
        True,
        None,
    )


def test_an_unresolved_entity_withholds_entity_unreviewed(world: Any) -> None:
    claim = _claim(_sentence(world, CAPACITY, 1))
    assert claim_publishability(claim, _context(world)) == (False, "entity_unreviewed")


def test_a_disputed_source_value_withholds_source_disputed(world: Any) -> None:
    claim = _keyed(_sentence(world, CAPACITY, 1))
    context = _context(world, extraction=_with_disposition(world, "disputed"))
    assert claim_publishability(claim, context) == (False, "source_disputed")


def test_a_broken_provenance_chain_withholds_provenance_unresolved(world: Any) -> None:
    publication = Publication.model_validate(
        {**world.publication.model_dump(), "pdf_sha256": "d" * 64}
    )
    claim = _keyed(_sentence(world, CAPACITY, 1))
    assert claim_publishability(claim, _context(world, publication=publication)) == (
        False,
        "provenance_unresolved",
    )


def test_a_contradicted_claim_is_not_publishable_and_carries_no_withheld_reason(
    world: Any,
) -> None:
    claim = _keyed(_sentence(world, CAPACITY, 1), value=140.0, verification="contradicted")
    assert claim_publishability(claim, _context(world)) == (False, None)


# ---- claims-lane identity coherence (V14s-C3) -----------------------------------------------

# Invented generic table labels only (never corpus text). The row label parses to a composition
# key, so the conflict key and the claims lane resolve one identity through the shared leaf.
C3_HEADER = "Specific capacity (column header)"
C3_HEADER_SIBLING = "Other column (column header)"
C3_CELL = "42 mAh/g"
C3_ROW = "Fe2O3"
C3_ROLES = ("header", "header_sibling", "cell", "cell_b", "row", "row_b")
_C3_LINES = {1: [C3_HEADER, C3_HEADER_SIBLING, C3_CELL, "57 mAh/g", C3_ROW, "MnO2"]}
# The same grid the table-scope tests pin: the header sits above both cells in one x-band; each
# row label is directly left of its cell in the same y-band; two rows let the labels participate.
_C3_BBOXES = (
    (50.0, 100.0, 150.0, 110.0),
    (200.0, 100.0, 300.0, 110.0),
    (60.0, 130.0, 90.0, 140.0),
    (60.0, 160.0, 90.0, 170.0),
    (10.0, 130.0, 45.0, 140.0),
    (10.0, 160.0, 45.0, 170.0),
)


def _c3_world(world_factory: Any, root: Any) -> Any:
    empty = Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[])
    return world_factory(root, _C3_LINES, extraction=empty, bboxes=_C3_BBOXES)


def _c3_roles(world: Any) -> dict[str, Sentence]:
    candidates = list(claim_candidates(_body(world), world.sidecar))
    return {role: candidate.sentence for role, candidate in zip(C3_ROLES, candidates, strict=True)}


def _c3_context(world: Any, *, extraction: Extraction, with_geometry: bool = True) -> ClaimContext:
    sentences = [candidate.sentence for candidate in claim_candidates(_body(world), world.sidecar)]
    extras = (
        {"table_geometry": derive_table_geometry(sentences, world.sidecar)} if with_geometry else {}
    )
    return ClaimContext(
        publication=world.publication,
        sidecar=world.sidecar,
        sentences=sentences_index(sentences),
        profile=world.profile,
        extraction=extraction,
        database=world.database,
        **extras,
    )


def _c3_claim(sentence: Sentence, **over: Any) -> Claim:
    key, entity_id = _resolved(C3_ROW)
    return _claim(
        sentence,
        material_mention=C3_ROW,
        material_key=key,
        material_entity_id=entity_id,
        value=42.0,
        **over,
    )


def _c3_item(
    sentence: Sentence, *, disposition: str, conditions: list[Condition] | None = None
) -> ExtractedValue:
    """A row-label cell item: no key, no mention — its identity comes from the row label alone."""
    return ExtractedValue(
        value_id="val_" + "0" * 32,
        property_id="specific_capacity",
        value=42.0,
        unit="mAh/g",
        quote=sentence.text,
        confidence="high",
        material_mention=None,
        material_key=None,
        material_entity_id=None,
        source=SourceSpan(
            page=sentence.page,
            section=sentence.section,
            sentence_hash=sentence.sentence_hash,
            origin=sentence.origin,
            span_id=sentence.span_id,
        ),
        disposition=disposition,
        conflict_group_id="cfg_" + "1" * 32 if disposition == "disputed" else None,
        conditions=conditions or [],
        prompt_id="martes.prompt.extraction",
        prompt_version="0.3.0",
        model_tag="glm-5.3-flash:cloud",
    )


def _single_item(item: ExtractedValue) -> Extraction:
    return Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[item])


def test_a_claim_restating_a_disputed_row_label_cell_is_withheld(
    world_factory: Any, tmp_path: Any
) -> None:
    """C3-1: the claim lane reads the row-label identity the conflict key assigned the cell.

    Pre-fix the item's identity is ``""`` (no key, no mention) and never matches the claim, so the
    claim publishes against a disputed value. Post-fix the shared leaf gives the item the same
    identity as the claim, and the dispute withholds ``source_disputed``.
    """
    world = _c3_world(world_factory, tmp_path)
    roles = _c3_roles(world)
    claim = _c3_claim(roles["cell"])
    context = _c3_context(
        world, extraction=_single_item(_c3_item(roles["cell"], disposition="disputed"))
    )
    assert source_value_disputed(claim, context) is True
    assert claim_publishability(claim, context) == (False, "source_disputed")


def test_without_the_label_route_the_disputed_cell_is_not_matched(
    world_factory: Any, tmp_path: Any
) -> None:
    """C3-2 (red-on-remove): an empty table geometry reproduces the pre-fix silent half.

    Without the geometry the item-side label fallback has nothing to read, the item's identity is
    ``""``, and the claim publishes against the disputed value — exactly the outcome the widening
    removes. This is the checked-in proxy for reverting the widening.
    """
    world = _c3_world(world_factory, tmp_path)
    roles = _c3_roles(world)
    claim = _c3_claim(roles["cell"])
    context = _c3_context(
        world,
        extraction=_single_item(_c3_item(roles["cell"], disposition="disputed")),
        with_geometry=False,
    )
    assert source_value_disputed(claim, context) is False
    assert claim_publishability(claim, context) == (True, None)


def test_inherit_conditions_inherits_across_the_label_identity(
    world_factory: Any, tmp_path: Any
) -> None:
    """C3-3: ``inherit_conditions`` is widened exactly like ``source_value_disputed``.

    The row-label item carries a condition but no key or mention; the unconditioned claim must
    inherit it through the same label identity. Widening only ``source_value_disputed`` would leave
    this silent half.
    """
    world = _c3_world(world_factory, tmp_path)
    roles = _c3_roles(world)
    claim = _c3_claim(roles["cell"])
    item = _c3_item(
        roles["cell"],
        disposition="asserted",
        conditions=[Condition(kind="rate", amount=0.2, unit="C")],
    )
    inherited = inherit_conditions(claim, _c3_context(world, extraction=_single_item(item)))
    assert [condition.model_dump() for condition in inherited.conditions] == [
        {"kind": "rate", "amount": 0.2, "unit": "C", "qualifier": None}
    ]


def test_without_the_label_route_conditions_are_not_inherited(
    world_factory: Any, tmp_path: Any
) -> None:
    """C3-3 (red-on-remove for the second caller): no geometry, no inheritance."""
    world = _c3_world(world_factory, tmp_path)
    roles = _c3_roles(world)
    claim = _c3_claim(roles["cell"])
    item = _c3_item(
        roles["cell"],
        disposition="asserted",
        conditions=[Condition(kind="rate", amount=0.2, unit="C")],
    )
    context = _c3_context(world, extraction=_single_item(item), with_geometry=False)
    assert inherit_conditions(claim, context).conditions == []


def test_a_non_table_sentence_is_unchanged(world_factory: Any, tmp_path: Any) -> None:
    """C3-4: a table-free page yields no label, so the identity route is exactly as at HEAD."""
    text = "The specific capacity of Fe2O3 is 42 mAh/g."
    world = world_factory(
        tmp_path,
        {1: [text]},
        extraction=Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[]),
    )
    sentence = list(claim_candidates(_body(world), world.sidecar))[0].sentence
    claim = _c3_claim(sentence)
    context = _c3_context(
        world, extraction=_single_item(_c3_item(sentence, disposition="disputed"))
    )
    assert claim_table_scope(claim, context) is None
    assert source_value_disputed(claim, context) is False


def test_conflict_key_and_claims_identity_agree(world_factory: Any, tmp_path: Any) -> None:
    """C3-5 (guard): the conflict key and the claims lane resolve one identity for the cell.

    Both call the same leaf on the same row label: the item has no key or mention, so its identity
    is the label's, and the claim's own key resolves to the same composition key. This is the
    identity agreement the closure conjunction (catch 1) rests on, asserted rather than assumed.
    """
    world = _c3_world(world_factory, tmp_path)
    roles = _c3_roles(world)
    claim = _c3_claim(roles["cell"])
    item = _c3_item(roles["cell"], disposition="asserted")
    context = _c3_context(world, extraction=_single_item(item))
    scope = claim_table_scope(claim, context)
    assert scope is not None and scope.row_label is not None
    conflict_key_identity = label_material_identity(scope.row_label.text)
    assert conflict_key_identity is not None
    assert _item_material_identity(item, scope.row_label.text) == conflict_key_identity
    assert _claim_material_identity(claim, scope.row_label.text) == conflict_key_identity
