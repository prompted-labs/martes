"""The ``claimify`` stage end to end over a real body, sidecar, CAS and database (plan S16).

Only the model replies are scripted — a ``chat`` double that returns the three typed outputs.
Everything else is real: the body and sidecar come from CAS, the split runs, the code-owned
fields are derived, verification and the publishability conjunction run, the review rows are
written, and the sink receives the claim set.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import replace
from typing import Any, cast

import pytest

from martes.claims.sentences import claim_candidates
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
    ClaimsStage,
    InMemoryClaimSink,
)
from martes.claims.verification import ClaimContext, provenance_resolves
from martes.contracts._types import Condition
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceReply
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.contracts.inbox_job import DocumentOrigin, document_id_for_sha256
from martes.contracts.publish import Publication
from martes.egress import pass_scope
from martes.entity.key import ResolvedMaterial, resolve_mention
from martes.extraction.normalise import material_stated, unit_stated, value_stated
from martes.extraction.provenance import sentences_index
from martes.llm import ChatResult, DocumentPassRefused, TypedOutputFailed, gate
from martes.obs import run_scope
from martes.obs.counters import m3_counter
from martes.parse.worker import sentence_hash
from martes.state.review_schema import read_reviews_for_publication

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
PDF_SHA = "a" * 64
# A valid ``DocumentId`` that is deliberately not the one derived from ``PDF_SHA``.
WRONG_DOCUMENT_ID = "doc_" + "f" * 32
RUN_ID = "claims1"
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
ANNEAL = "The electrode was annealed at 700 C."

SELECT = CLAIMIFY_SELECT_PROMPT_ID
DISAMBIGUATE = CLAIMIFY_DISAMBIGUATE_PROMPT_ID
DECOMPOSE = CLAIMIFY_DECOMPOSE_PROMPT_ID
VERSIONS = {SELECT: "0.1.0", DISAMBIGUATE: "0.1.0", DECOMPOSE: "0.2.0"}


class ScriptedChat:
    """The ingestion call site's collaborator: one scripted reply per prompt id."""

    def __init__(self, replies: dict[str, Any]) -> None:
        self._replies = replies
        self.calls: list[tuple[str, str]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id))
        reply = self._replies[prompt_id]
        if isinstance(reply, list):
            # A queue: one reply per call, so a retried window can miss and then decide.
            reply = reply.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return ChatResult(
            output=reply,
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version=VERSIONS[prompt_id],
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )


def _body(world: Any) -> bytes:
    assert world.publication.markdown_sha256 is not None
    return cast(bytes, world.store.get(world.publication.markdown_sha256))


def _candidates(world: Any) -> list[Any]:
    return list(claim_candidates(_body(world), world.sidecar))


def _sentence(world: Any, text: str) -> Any:
    for candidate in _candidates(world):
        if candidate.sentence.text == text:
            return candidate.sentence
    raise AssertionError("the fixture body does not carry this sentence")


def _selection(entries: list[tuple[str, str | None]]) -> ClaimSelectionReply:
    """A scripted short-id selection/disambiguation reply (ids are positional ``s1..sN``)."""
    return ClaimSelectionReply(
        items=[
            SentenceReply(
                id=f"s{index}",
                decision="dropped" if reason is not None else "selected",
                reason_code=reason,
            )
            for index, (_sentence_hash, reason) in enumerate(entries, start=1)
        ],
    )


def _model_claim(
    sentence: Any,
    *,
    claim_id: str,
    property_id: str,
    value: float | None,
    unit: str | None,
    material_mention: str,
    index: int = 0,
    doi: str | None = DOI,
    document_id: str | None = None,
) -> Claim:
    """A decomposition reply with every code-owned field deliberately wrong."""
    return Claim(
        claim_id=claim_id,
        publication_id=PUBLICATION_ID,
        doi=doi,
        document_id=document_id,
        material_mention=material_mention,
        material_key=None,
        material_entity_id=None,
        property_id=property_id,
        value=value,
        unit=unit,
        statement=f"{material_mention} states {value} {unit}.",
        source=ClaimSource(
            sentence_hash=sentence.sentence_hash,
            span_id="spn_" + "0" * 32,
            page=sentence.page,
            section=sentence.section,
            origin=sentence.origin,
        ),
        decomposition_index=index,
        claimify=ClaimifyTrace(
            selection="dropped",
            disambiguation="ambiguous",
            stage_prompt_ids=["model.invented.prompt"],
        ),
        verification="unverifiable",
        withheld_reason=None,
        graph_node_id=None,
        qdrant_point_id=None,
        prompt_id="model.invented",
        prompt_version="9.9.9",
        model_tag="invented:tag",
    )


def _default_replies(world: Any, *, origin: str = "doi") -> dict[str, Any]:
    """Select the two stated values, drop the rest, and decompose the two claims.

    ``origin="document"`` makes each reply carry the DOI-less origin and a deliberately wrong
    ``document_id``, so the test proves the code-derived id replaces the model's value.
    """
    candidates = _candidates(world)
    kept = {sentence_hash(CAPACITY), sentence_hash(VOLTAGE)}
    dropped = "no_property_value"
    overrides: dict[str, Any] = (
        {} if origin == "doi" else {"doi": None, "document_id": WRONG_DOCUMENT_ID}
    )
    selection = _selection(
        [
            (c.sentence.sentence_hash, None if c.sentence.sentence_hash in kept else dropped)
            for c in candidates
        ]
    )
    selected = [c for c in candidates if c.sentence.sentence_hash in kept]
    disambiguation = _selection([(c.sentence.sentence_hash, None) for c in selected])
    decomposition = ClaimSet(
        publication_id=PUBLICATION_ID,
        claims=[
            _model_claim(
                _sentence(world, CAPACITY),
                claim_id="clm_" + "0" * 30 + "01",
                property_id="specific_capacity",
                value=150.0,
                unit="mAh/g",
                material_mention="LiFePO4",
                **overrides,
            ),
            _model_claim(
                _sentence(world, VOLTAGE),
                claim_id="clm_" + "0" * 30 + "02",
                property_id="average_voltage",
                value=3.45,
                unit="V",
                material_mention="LiFePO4",
                **overrides,
            ),
        ],
    )
    return {SELECT: selection, DISAMBIGUATE: disambiguation, DECOMPOSE: decomposition}


def _document_world(world: Any, *, pdf_sha256: str | None = PDF_SHA) -> Any:
    """The same publication re-shaped as a document-origin row, optionally with no PDF hash.

    The document id is still the one derived from ``PDF_SHA``; a ``pdf_sha256=None`` variant models
    the corrupt row the fail-closed branch must survive. The row is never written to the table —
    the stage reads the publication it is handed, so a replaced ``World`` is enough.
    """
    origin = DocumentOrigin(
        kind="synthetic",
        document_id=document_id_for_sha256(PDF_SHA),
        statement="synthetic-document-v1",
        authored_by="operator-1",
    )
    publication = Publication.model_validate(
        {
            **world.publication.model_dump(),
            "doi": None,
            "document_origin": origin.model_dump(),
            "pdf_sha256": pdf_sha256,
        }
    )
    return replace(world, publication=publication)


def _stage(
    world: Any, replies: dict[str, Any], *, extraction: Extraction | None = None
) -> tuple[ClaimsStage, InMemoryClaimSink, ScriptedChat]:
    chat = ScriptedChat(replies)
    sink = InMemoryClaimSink()
    stage = ClaimsStage(
        chat=chat,
        database=world.database,
        store=world.store,
        extraction=world.extraction if extraction is None else extraction,
        sink=sink,
    )
    return stage, sink, chat


def _run(world: Any, stage: ClaimsStage) -> Any:
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            return asyncio.run(stage.run(world.publication))


def _reasons(world: Any) -> list[str]:
    return [
        row.reason_code for row in read_reviews_for_publication(world.database, PUBLICATION_ID)
    ]


def _derived_claim_id(sentence: str, index: int) -> str:
    payload = json.dumps(
        {
            "publication_id": PUBLICATION_ID,
            "sentence_hash": sentence_hash(sentence),
            "decomposition_index": index,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "clm_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


# ---- the happy path ------------------------------------------------------------------------


def test_the_stage_selects_disambiguates_and_decomposes(world: Any) -> None:
    stage, sink, chat = _stage(world, _default_replies(world))
    row = _run(world, stage)

    assert row.stage == "claimify"
    assert row.state == "ok"
    assert chat.calls == [
        ("ingestion", SELECT),
        ("ingestion", DISAMBIGUATE),
        ("ingestion", DECOMPOSE),
    ]
    outcome = sink.latest
    assert outcome.counts.sentences == 5
    assert outcome.counts.selected == 2
    assert outcome.counts.disambiguated == 2
    assert outcome.counts.dropped == 3
    assert outcome.counts.atomic == 2
    assert [claim.claim_id for claim in outcome.claims] == [
        _derived_claim_id(CAPACITY, 0),
        _derived_claim_id(VOLTAGE, 0),
    ]
    assert outcome.publishable == tuple(claim.claim_id for claim in outcome.claims)
    assert outcome.withheld == ()
    assert outcome.review_rows == ()
    assert outcome.counts.verified == 2


def test_every_code_owned_field_is_overwritten(world: Any) -> None:
    stage, sink, _ = _stage(world, _default_replies(world))
    _run(world, stage)
    capacity = sink.latest.claims[0]
    assert capacity.prompt_id == DECOMPOSE
    assert capacity.prompt_version == "0.2.0"
    assert capacity.model_tag == "glm-5.3-flash:cloud"
    assert capacity.material_key == "Fe1|Li1|O4|P1"
    assert capacity.material_entity_id is not None
    assert capacity.source.span_id.startswith("spn_")
    assert capacity.source.span_id != "spn_" + "0" * 32
    assert capacity.claimify.selection == "selected"
    assert capacity.claimify.disambiguation == "resolved"
    assert capacity.claimify.stage_prompt_ids == [SELECT, DISAMBIGUATE, DECOMPOSE]
    assert capacity.verification == "verified"
    assert capacity.withheld_reason is None
    assert capacity.graph_node_id is None and capacity.qdrant_point_id is None

    # A DOI-bearing claim names the DOI origin and is not stamped with a document id.
    assert capacity.doi == DOI
    assert capacity.document_id is None

    # A DOI-less claim is stamped with the id derived from the admitted PDF — the fixture's wrong
    # model value is discarded, so the overwrite (not the model) is what the claim carries.
    document_world = _document_world(world)
    stage, sink, _ = _stage(document_world, _default_replies(world, origin="document"))
    _run(document_world, stage)
    stamped = sink.latest.claims[0]
    assert stamped.doi is None
    assert stamped.document_id == document_id_for_sha256(PDF_SHA)
    assert stamped.document_id != WRONG_DOCUMENT_ID
    assert stamped.verification == "verified"
    assert stamped.claim_id in sink.latest.publishable


def test_a_document_origin_claim_without_a_pdf_hash_fails_closed(world: Any) -> None:
    """A DOI-less publication with no PDF hash produces no document id — never ``doc_None``."""
    document_world = _document_world(world, pdf_sha256=None)
    stage, sink, _ = _stage(document_world, _default_replies(world, origin="document"))
    _run(document_world, stage)
    outcome = sink.latest
    claim = outcome.claims[0]
    assert claim.doi is None
    assert claim.document_id is None
    assert "doc_None" not in claim.model_dump_json()
    assert claim.verification == "verified"
    assert claim.withheld_reason == "provenance_unresolved"
    assert claim.claim_id not in outcome.publishable


def test_a_null_origin_claim_does_not_resolve_provenance(world: Any) -> None:
    """``provenance_resolves`` fails closed on an originless claim, not ``None == None``."""
    document_world = _document_world(world)
    context = ClaimContext(
        publication=document_world.publication,
        sidecar=world.sidecar,
        sentences=sentences_index([candidate.sentence for candidate in _candidates(world)]),
        profile=world.profile,
        extraction=world.extraction,
        database=world.database,
    )
    sentence = _sentence(world, CAPACITY)
    originless = _model_claim(
        sentence,
        claim_id="clm_" + "1" * 32,
        property_id="specific_capacity",
        value=150.0,
        unit="mAh/g",
        material_mention="LiFePO4",
        doi=None,
    )
    # ``_model_claim`` leaves a deliberately wrong span; the provenance chain needs the real one.
    originless = Claim.model_validate(
        {
            **originless.model_dump(),
            "source": ClaimSource(
                sentence_hash=sentence.sentence_hash,
                span_id=sentence.span_id,
                page=sentence.page,
                section=sentence.section,
                origin=sentence.origin,
            ).model_dump(),
        }
    )
    assert originless.document_id is None
    assert provenance_resolves(originless, context) is False

    stamped = Claim.model_validate(
        {
            **originless.model_dump(),
            "document_id": document_id_for_sha256(PDF_SHA),
        }
    )
    assert provenance_resolves(stamped, context) is True


def test_every_verified_claim_states_its_material_value_and_unit_in_the_source(
    world: Any,
) -> None:
    stage, sink, _ = _stage(world, _default_replies(world))
    _run(world, stage)
    by_hash = {
        candidate.sentence.sentence_hash: candidate.sentence
        for candidate in _candidates(world)
    }
    for claim in sink.latest.claims:
        sentence = by_hash[claim.source.sentence_hash]
        assert claim.verification == "verified"
        assert material_stated(sentence.text, claim.material_mention)
        assert claim.value is None or value_stated(sentence.text, claim.value)
        assert claim.unit is None or unit_stated(sentence.text, claim.unit)


def test_a_re_run_on_the_same_outputs_yields_the_same_claim_ids(world: Any) -> None:
    replies = _default_replies(world)
    stage, sink, _ = _stage(world, replies)
    _run(world, stage)
    _run(world, stage)
    first, second = sink.outcomes
    assert [c.claim_id for c in first.claims] == [c.claim_id for c in second.claims]


# ---- the verification gate -----------------------------------------------------------------


def test_a_contradicted_claim_is_recorded_and_not_publishable(world: Any) -> None:
    replies = _default_replies(world)
    decomposition = replies[DECOMPOSE]
    assert isinstance(decomposition, ClaimSet)
    first, second = decomposition.claims
    replies[DECOMPOSE] = ClaimSet(
        publication_id=PUBLICATION_ID,
        claims=[
            _model_claim(
                _sentence(world, CAPACITY),
                claim_id=first.claim_id,
                property_id="specific_capacity",
                value=140.0,
                unit="mAh/g",
                material_mention="LiFePO4",
            ),
            second,
        ],
    )
    stage, sink, _ = _stage(world, replies)
    _run(world, stage)
    contradicted = sink.latest.claims[0]
    assert contradicted.verification == "contradicted"
    assert contradicted.withheld_reason is None
    assert contradicted.claim_id not in sink.latest.publishable
    reasons = _reasons(world)
    assert "contradicted_claim" in reasons
    assert sink.latest.counts.contradicted == 1


def test_an_unverifiable_claim_is_recorded_and_not_publishable(world: Any) -> None:
    replies = _default_replies(world)
    decomposition = replies[DECOMPOSE]
    assert isinstance(decomposition, ClaimSet)
    claims = list(decomposition.claims)
    claims[0] = _model_claim(
        _sentence(world, CAPACITY),
        claim_id=claims[0].claim_id,
        property_id="specific_capacity",
        value=150.0,
        unit="mAh/g",
        material_mention="LiCoO2",
    )
    replies[DECOMPOSE] = ClaimSet(publication_id=PUBLICATION_ID, claims=claims)
    stage, sink, _ = _stage(world, replies)
    _run(world, stage)
    assert sink.latest.claims[0].verification == "unverifiable"
    assert sink.latest.counts.unverifiable == 1
    assert sink.latest.publishable == (sink.latest.claims[1].claim_id,)


# ---- the publishability limbs --------------------------------------------------------------


def test_a_verified_claim_with_an_unresolved_material_is_withheld(
    world_factory: Any, tmp_path: Any
) -> None:
    lines = {1: ["The specific capacity of anatase is 150 mAh/g."]}
    world = world_factory(
        tmp_path,
        lines,
        extraction=Extraction(
            profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[]
        ),
    )
    sentence = _sentence(world, lines[1][0])
    selection = _selection([(sentence.sentence_hash, None)])
    replies = {
        SELECT: selection,
        DISAMBIGUATE: _selection([(sentence.sentence_hash, None)]),
        DECOMPOSE: ClaimSet(
            publication_id=PUBLICATION_ID,
            claims=[
                _model_claim(
                    sentence,
                    claim_id="clm_" + "0" * 32,
                    property_id="specific_capacity",
                    value=150.0,
                    unit="mAh/g",
                    material_mention="anatase",
                )
            ],
        ),
    }
    stage, sink, _ = _stage(world, replies)
    _run(world, stage)
    outcome = sink.latest
    claim = outcome.claims[0]
    assert claim.verification == "verified"
    assert claim.withheld_reason == "entity_unreviewed"
    assert outcome.withheld == ((claim.claim_id, "entity_unreviewed"),)
    assert outcome.publishable == ()
    reasons = _reasons(world)
    assert "entity_unreviewed" in reasons
    world.database.close()


def test_a_disputed_source_value_withholds_the_claim(world: Any) -> None:
    item = world.extraction.items[0]
    disputed = ExtractedValue.model_validate(
        {
            **item.model_dump(),
            "disposition": "disputed",
            "conflict_group_id": "cfg_" + "1" * 32,
        }
    )
    extraction = Extraction(
        profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[disputed]
    )
    stage, sink, _ = _stage(world, _default_replies(world), extraction=extraction)
    _run(world, stage)
    outcome = sink.latest
    withheld = dict(outcome.withheld)
    capacity = outcome.claims[0]
    assert withheld[capacity.claim_id] == "source_disputed"
    assert capacity.claim_id not in outcome.publishable


def _conditioned_world(world_factory: Any, tmp_path: Any, text: str) -> Any:
    """One publication whose only value is measured at ``0.2 C`` and stated by its sentence."""
    world = world_factory(
        tmp_path,
        {1: [text]},
        extraction=Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[]),
    )
    span = next(span for span in world.sidecar.spans if span.sentence_hash == sentence_hash(text))
    resolution = resolve_mention("LiFePO4")
    assert isinstance(resolution, ResolvedMaterial)
    item = ExtractedValue(
        value_id="val_" + "1" * 32,
        property_id="specific_capacity",
        value=150.0,
        unit="mAh/g",
        conditions=[Condition(kind="rate", amount=0.2, unit="C")],
        quote=text,
        confidence="high",
        material_mention="LiFePO4",
        material_key=resolution.material_key,
        material_entity_id=resolution.entity_id,
        source=SourceSpan(
            page=1,
            section=span.section,
            sentence_hash=span.sentence_hash,
            origin=span.origin,
            span_id=span.span_id,
        ),
        disposition="asserted",
        conflict_group_id=None,
        prompt_id="martes.prompt.extraction",
        prompt_version="0.3.0",
        model_tag="glm-5.3-flash:cloud",
    )
    extraction = Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[item])
    return replace(world, extraction=extraction)


def test_a_claim_inherits_the_conditions_of_its_source_value(
    world_factory: Any, tmp_path: Any
) -> None:
    """Ruling 2: claim conditions are code-derived from the matched item, never a model output."""
    text = "The specific capacity of LiFePO4 is 150 mAh/g at 0.2 C."
    world = _conditioned_world(world_factory, tmp_path, text)
    sentence = _sentence(world, text)
    replies = {
        SELECT: _selection([(sentence.sentence_hash, None)]),
        DISAMBIGUATE: _selection([(sentence.sentence_hash, None)]),
        DECOMPOSE: ClaimSet(
            publication_id=PUBLICATION_ID,
            claims=[
                _model_claim(
                    sentence,
                    claim_id="clm_" + "0" * 31 + "1",
                    property_id="specific_capacity",
                    value=150.0,
                    unit="mAh/g",
                    material_mention="LiFePO4",
                )
            ],
        ),
    }
    stage, sink, _ = _stage(world, replies)
    _run(world, stage)
    claim = sink.latest.claims[0]
    assert [condition.model_dump() for condition in claim.conditions] == [
        {"kind": "rate", "amount": 0.2, "unit": "C", "qualifier": None}
    ]
    assert claim.verification == "verified"
    assert claim.claim_id in sink.latest.publishable
    world.database.close()


# ---- refusals and model errors ---------------------------------------------------------------


def test_a_claim_from_a_sentence_the_selection_dropped_is_refused(world: Any) -> None:
    replies = _default_replies(world)
    replies[DECOMPOSE] = ClaimSet(
        publication_id=PUBLICATION_ID,
        claims=[
            _model_claim(
                _sentence(world, ANNEAL),
                claim_id="clm_" + "0" * 32,
                property_id="specific_capacity",
                value=700.0,
                unit="K",
                material_mention="LiFePO4",
            )
        ],
    )
    stage, sink, _ = _stage(world, replies)
    _run(world, stage)
    outcome = sink.latest
    assert outcome.claims == ()
    assert ("claim_sentence_not_resolved", sentence_hash(ANNEAL)) in outcome.dropped
    assert outcome.counts.atomic == 0
    assert outcome.counts.dropped == 4
    reasons = _reasons(world)
    assert "claim_sentence_not_resolved" in reasons


def test_a_selection_that_omits_a_sentence_fails_the_stage(world: Any) -> None:
    replies = _default_replies(world)
    selection = replies[SELECT]
    assert isinstance(selection, ClaimSelectionReply)
    replies[SELECT] = ClaimSelectionReply(items=list(selection.items[:-1]))
    stage, _, _ = _stage(world, replies)
    row = _run(world, stage)
    assert row.state == "failed"
    assert row.reason_code == "selection_sentences_incomplete"


def test_a_refused_window_counts_its_misses_by_hash_not_by_refusal(world: Any) -> None:
    """Two missing and one extra hash in one refused window: each counter adds the miss's size.

    One increment per hash, not one per refusal: a ``add(1)`` emitter would leave both deltas at
    one, and the extra counter is exercised separately so a single shared increment cannot pass.
    """
    replies = _default_replies(world)
    selection = replies[SELECT]
    assert isinstance(selection, ClaimSelectionReply)
    undecided = {item.id for item in selection.items[:2]}
    kept = [item for item in selection.items if item.id not in undecided]
    replies[SELECT] = ClaimSelectionReply(
        items=[
            *kept,
            SentenceReply(id="s9999", decision="dropped", reason_code="no_property_value"),
        ]
    )

    missing_before = m3_counter("selection_missing_hash_count").value()
    extra_before = m3_counter("selection_extra_hash_count").value()
    stage, _, _ = _stage(world, replies)
    row = _run(world, stage)

    assert row.state == "failed"
    assert row.reason_code == "selection_sentences_incomplete"
    assert m3_counter("selection_missing_hash_count").value() - missing_before == 2
    assert m3_counter("selection_extra_hash_count").value() - extra_before == 1


def test_a_passing_window_increments_neither_refusal_counter(world: Any) -> None:
    """The control: a reply that decides its window exactly adds nothing to either counter."""
    missing_before = m3_counter("selection_missing_hash_count").value()
    extra_before = m3_counter("selection_extra_hash_count").value()
    stage, _, _ = _stage(world, _default_replies(world))
    row = _run(world, stage)

    assert row.state == "ok"
    assert m3_counter("selection_missing_hash_count").value() == missing_before
    assert m3_counter("selection_extra_hash_count").value() == extra_before


# ---- the one-retry response path (S50) -----------------------------------------------------


def test_a_clean_retry_is_accepted_and_counts_nothing(world: Any) -> None:
    """Attempt 1 misses, attempt 2 decides the slice exactly: the stage is ok, both deltas 0."""
    replies = _default_replies(world)
    exact = replies[SELECT]
    assert isinstance(exact, ClaimSelectionReply)
    replies[SELECT] = [ClaimSelectionReply(items=list(exact.items[:-1])), exact]

    missing_before = m3_counter("selection_missing_hash_count").value()
    extra_before = m3_counter("selection_extra_hash_count").value()
    stage, sink, chat = _stage(world, replies)
    row = _run(world, stage)

    assert row.state == "ok"
    # One window, asked twice: the first attempt's miss is not the terminal outcome.
    assert chat.calls.count(("ingestion", SELECT)) == 2
    assert chat.calls[:2] == [("ingestion", SELECT), ("ingestion", SELECT)]
    assert m3_counter("selection_missing_hash_count").value() == missing_before
    assert m3_counter("selection_extra_hash_count").value() == extra_before
    assert sink.latest.counts.selected == 2


def test_a_retried_extra_counts_once_and_the_end_gate_fails(world: Any) -> None:
    """Attempt 1 and attempt 2 both carry one extra: counted once (terminal only), gate fails."""
    replies = _default_replies(world)
    exact = replies[SELECT]
    assert isinstance(exact, ClaimSelectionReply)
    surplus = ClaimSelectionReply(
        items=[
            *exact.items,
            SentenceReply(id="s9999", decision="dropped", reason_code="no_property_value"),
        ]
    )
    replies[SELECT] = [surplus, surplus]

    extra_before = m3_counter("selection_extra_hash_count").value()
    stage, _, chat = _stage(world, replies)
    row = _run(world, stage)

    assert chat.calls.count(("ingestion", SELECT)) == 2
    assert row.state == "failed"
    assert row.reason_code == "selection_sentences_incomplete"
    # Once, not once per attempt.
    assert m3_counter("selection_extra_hash_count").value() - extra_before == 1


def _numbered_lines(count: int) -> dict[int, list[str]]:
    """``count`` distinct one-sentence lines across pages of 30, in body order."""
    lines: dict[int, list[str]] = {}
    for index in range(1, count + 1):
        page = (index - 1) // 30 + 1
        lines.setdefault(page, []).append(f"Synthetic result {index} reports a measured value.")
    return lines


def test_a_pure_surplus_window_completes_the_loop_and_fails_the_end_gate(
    world_factory: Any, tmp_path: Any
) -> None:
    """Two windows: the first decided, the second accepted with one surplus — then the gate fails.

    The loop reaches the last window (every window is asked) and only then fails closed, so the
    counters cover the whole set; the accepted surplus is counted once. Mutation: remove the end
    gate → the stage returns ``ok`` → red.
    """
    world = world_factory(
        tmp_path,
        _numbered_lines(61),
        extraction=Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[]),
    )
    candidates = _candidates(world)
    assert len(candidates) == 61
    first = ClaimSelectionReply(
        items=[
            SentenceReply(id=f"s{index}", decision="dropped", reason_code="no_property_value")
            for index in range(1, 61)
        ]
    )
    surplus = ClaimSelectionReply(
        items=[
            SentenceReply(id="s61", decision="dropped", reason_code="no_property_value"),
            SentenceReply(id="s9999", decision="dropped", reason_code="no_property_value"),
        ]
    )
    replies: dict[str, Any] = {SELECT: [first, surplus, surplus]}

    extra_before = m3_counter("selection_extra_hash_count").value()
    stage, _, chat = _stage(world, replies)
    row = _run(world, stage)

    # Window 1 once, window 2 twice: the loop asked every window before the gate refused.
    assert chat.calls == [("ingestion", SELECT)] * 3
    assert row.state == "failed"
    assert row.reason_code == "selection_sentences_incomplete"
    assert m3_counter("selection_extra_hash_count").value() - extra_before == 1
    world.database.close()


def test_a_pre_existing_global_increment_does_not_trigger_the_gate(world: Any) -> None:
    """The global extra counter is positive before a clean stage; the stage is still ok.

    Mutation: let the end gate read ``m3_counter(...).value()`` → the pre-existing total fails a
    clean run → red.
    """
    m3_counter("selection_extra_hash_count").add(5)
    stage, _, _ = _stage(world, _default_replies(world))
    row = _run(world, stage)
    assert row.state == "ok"


def test_a_typed_output_failure_is_a_failed_row(world: Any) -> None:
    replies = _default_replies(world)
    replies[SELECT] = TypedOutputFailed("claimify_select", "typed_output_failed")
    stage, _, _ = _stage(world, replies)
    row = _run(world, stage)
    assert row.state == "failed"
    assert row.reason_code == "typed_output_failed"


def test_a_missing_gate_pass_propagates(world: Any) -> None:
    stage, _, _ = _stage(world, _default_replies(world))
    with run_scope(RUN_ID):
        with pytest.raises(DocumentPassRefused) as caught:
            asyncio.run(stage.run(world.publication))
    assert caught.value.reason_code == "gate_pass_required"


def test_the_atomic_counter_counts_the_claims(world: Any) -> None:
    before = m3_counter("claimify_atomic_count").value()
    stage, _, _ = _stage(world, _default_replies(world))
    _run(world, stage)
    assert m3_counter("claimify_atomic_count").value() - before == 2
