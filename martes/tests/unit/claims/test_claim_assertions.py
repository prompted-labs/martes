"""The ``claim_assertions`` second document, appended inside ``claimify`` (V8; design §2, T33).

The sub-step is code, not a second model call: for each publishable claim it re-states the
vocabulary document's claim-side assertions onto the claim, keyed
``(publication_id, base_content_digest)``. These tests prove the append rule and the coverage
rule, and that the base document is never touched:

* the same key and inputs derive byte-identical bytes, so a re-run keeps one CAS object;
* a missing base (the row carries vocabulary stats but the stage was handed no record) refuses;
* a mismatched base (another publication, or the wrong document kind) refuses;
* the vocabulary document's bytes are identical before and after the stage;
* a ``claim`` term with no claim assertion refuses at the document that should ground it;
* the derivation adds no model call.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, cast

from martes.claims.sentences import claim_candidates
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
    ClaimOutcome,
    ClaimsStage,
    InMemoryClaimSink,
    build_claim_assertions,
)
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceReply
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.contracts.paper_vocabulary import (
    Assertion,
    AssertionSubject,
    Grounding,
    LiteralObject,
    PaperVocabulary,
    PaperVocabularyCounts,
    TermObject,
    VocabularyCoverage,
    VocabularyProvenance,
    VocabularyTerm,
    term_id_for,
)
from martes.egress import pass_scope
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.parse.worker import sentence_hash
from martes.state.publication_schema import VocabularyStats, write_vocabulary_stats

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
RUN_ID = "claimassertions1"
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
ANNEAL = "The electrode was annealed at 700 C."

SELECT = CLAIMIFY_SELECT_PROMPT_ID
DISAMBIGUATE = CLAIMIFY_DISAMBIGUATE_PROMPT_ID
DECOMPOSE = CLAIMIFY_DECOMPOSE_PROMPT_ID
VERSIONS = {SELECT: "0.1.0", DISAMBIGUATE: "0.1.0", DECOMPOSE: "0.2.0"}

CLASS_ID = term_id_for("class", "specific capacity", ["specific capacity"])
PRED_ID = term_id_for("predicate", "specific capacity of", ["specific capacity of"])
REL_ID = term_id_for("relation", "derived from", ["derived from"])
ANNEAL_TERM_ID = term_id_for("predicate", "annealed at", ["annealed at"])
UNIT_ID = term_id_for("unit", "mAh/g", ["mAh/g"])


class ScriptedChat:
    """One scripted reply per prompt id; records every call so the sub-step's cost is visible."""

    def __init__(self, replies: dict[str, Any]) -> None:
        self._replies = replies
        self.calls: list[tuple[str, str]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id))
        reply = self._replies[prompt_id]
        if isinstance(reply, list):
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


def _span(world: Any, text: str) -> Any:
    digest = sentence_hash(text)
    for span in world.sidecar.spans:
        if span.sentence_hash == digest:
            return span
    raise AssertionError("the fixture sidecar does not carry this sentence")


def _grounding(world: Any, text: str) -> Grounding:
    span = _span(world, text)
    return Grounding(
        sentence_hash=span.sentence_hash,
        span_id=span.span_id,
        page=span.page,
        origin=span.origin,
    )


def _selection(entries: list[tuple[str, str | None]]) -> ClaimSelectionReply:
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
    property_id: str,
    value: float,
    unit: str,
    index: int,
) -> Claim:
    """A decomposition reply with every code-owned field deliberately wrong."""
    return Claim(
        claim_id="clm_" + "0" * 30 + f"{index:02d}",
        publication_id=PUBLICATION_ID,
        doi=DOI,
        document_id=None,
        material_mention="LiFePO4",
        material_key=None,
        material_entity_id=None,
        property_id=property_id,
        value=value,
        unit=unit,
        statement=f"LiFePO4 states {value} {unit}.",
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


def _replies(world: Any) -> dict[str, Any]:
    candidates = _candidates(world)
    kept = {sentence_hash(CAPACITY), sentence_hash(VOLTAGE)}
    dropped = "no_property_value"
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
                property_id="specific_capacity",
                value=150.0,
                unit="mAh/g",
                index=1,
            ),
            _model_claim(
                _sentence(world, VOLTAGE),
                property_id="average_voltage",
                value=3.45,
                unit="V",
                index=2,
            ),
        ],
    )
    return {SELECT: selection, DISAMBIGUATE: disambiguation, DECOMPOSE: decomposition}


def _assertion_id(token: str) -> str:
    return "ast_" + hashlib.sha256(token.encode()).hexdigest()[:32]


def _terms(world: Any, *, anneal_term: bool = False) -> list[VocabularyTerm]:
    terms = [
        VocabularyTerm(
            term_id=CLASS_ID,
            kind="class",
            applies_to="value",
            canonical_label="specific capacity",
            canonical_surface_forms=["specific capacity"],
            definition=None,
            grounding=_grounding(world, CAPACITY),
            domain_class_term_id=None,
            spine_anchor=None,
        ),
        VocabularyTerm(
            term_id=PRED_ID,
            kind="predicate",
            applies_to="claim",
            canonical_label="specific capacity of",
            canonical_surface_forms=["specific capacity of"],
            definition=None,
            grounding=_grounding(world, CAPACITY),
            domain_class_term_id=CLASS_ID,
            spine_anchor=None,
        ),
        VocabularyTerm(
            term_id=REL_ID,
            kind="relation",
            applies_to="both",
            canonical_label="derived from",
            canonical_surface_forms=["derived from"],
            definition=None,
            grounding=_grounding(world, CAPACITY),
            domain_class_term_id=CLASS_ID,
            spine_anchor=None,
        ),
        VocabularyTerm(
            term_id=UNIT_ID,
            kind="unit",
            applies_to="value",
            canonical_label="mAh/g",
            canonical_surface_forms=["mAh/g"],
            definition=None,
            grounding=_grounding(world, CAPACITY),
            domain_class_term_id=None,
            spine_anchor=None,
        ),
    ]
    if anneal_term:
        terms.append(
            VocabularyTerm(
                term_id=ANNEAL_TERM_ID,
                kind="predicate",
                applies_to="claim",
                canonical_label="annealed at",
                canonical_surface_forms=["annealed at"],
                definition=None,
                grounding=_grounding(world, ANNEAL),
                domain_class_term_id=None,
                spine_anchor=None,
            )
        )
    return terms


def _record(
    world: Any,
    *,
    publication_id: str = PUBLICATION_ID,
    anneal_term: bool = False,
) -> PaperVocabulary:
    terms = _terms(world, anneal_term=anneal_term)
    evidence = _grounding(world, CAPACITY)
    assertions = [
        Assertion(
            assertion_id=_assertion_id("type-value"),
            triple="type",
            subject=AssertionSubject(kind="value", id="val_" + "0" * 31 + "1"),
            term_id=CLASS_ID,
            object=None,
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("predicate-value"),
            triple="predicate",
            subject=AssertionSubject(kind="value", id="val_" + "0" * 31 + "1"),
            term_id=PRED_ID,
            object=LiteralObject(type="literal", text="150 mAh/g", datatype="xsd:string"),
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("relation-publication"),
            triple="relation",
            subject=AssertionSubject(kind="publication", id=publication_id),
            term_id=REL_ID,
            object=TermObject(type="term", term_id=CLASS_ID),
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("predicate-unit"),
            triple="predicate",
            subject=AssertionSubject(kind="publication", id=publication_id),
            term_id=UNIT_ID,
            object=LiteralObject(type="literal", text="mAh/g", datatype="xsd:string"),
            evidence=evidence,
        ),
    ]
    counts = PaperVocabularyCounts(
        classes=sum(1 for term in terms if term.kind == "class"),
        predicates=sum(1 for term in terms if term.kind == "predicate"),
        relations=sum(1 for term in terms if term.kind == "relation"),
        units=sum(1 for term in terms if term.kind == "unit"),
        conditions=sum(1 for term in terms if term.kind == "condition"),
        refused=0,
    )
    coverage = VocabularyCoverage(
        value=sum(1 for term in terms if term.applies_to == "value"),
        claim=sum(1 for term in terms if term.applies_to == "claim"),
        both=sum(1 for term in terms if term.applies_to == "both"),
        assertions=len(assertions),
    )
    return PaperVocabulary(
        document_kind="vocabulary",
        publication_id=publication_id,
        vocabulary_version="1.0.0",
        base_content_digest=None,
        terms=terms,
        assertions=assertions,
        counts=counts,
        coverage=coverage,
        refused_by_reason={},
        provenance=VocabularyProvenance(
            prompt_id="martes.prompt.ontology",
            prompt_version="0.1.0",
            prompt_sha256="e" * 64,
            model_tag="glm-5.3-flash:cloud",
            model_digest="f" * 64,
        ),
        content_digest=hashlib.sha256(b"vocabulary-content").hexdigest(),
    )


def _stage(
    world: Any, replies: dict[str, Any], *, vocabulary: PaperVocabulary | None
) -> tuple[ClaimsStage, InMemoryClaimSink, ScriptedChat]:
    chat = ScriptedChat(replies)
    sink = InMemoryClaimSink()
    stage = ClaimsStage(
        chat=chat,
        database=world.database,
        store=world.store,
        extraction=world.extraction,
        sink=sink,
        vocabulary=vocabulary,
    )
    return stage, sink, chat


def _run(world: Any, stage: ClaimsStage) -> Any:
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            return asyncio.run(stage.run(world.publication))


def _success(world: Any, stage: ClaimsStage, sink: InMemoryClaimSink) -> ClaimOutcome:
    row = _run(world, stage)
    assert row.state == "ok", row.reason_code
    return sink.latest


def test_the_claim_document_is_appended_once_and_the_base_is_untouched(world: Any) -> None:
    vocabulary = _record(world)
    base_bytes = vocabulary.model_dump_json().encode("utf-8")
    base_sha = world.store.put(base_bytes, kind="paper_vocabulary", tainted=False)

    stage, sink, _chat = _stage(world, _replies(world), vocabulary=vocabulary)
    outcome = _success(world, stage, sink)
    record = outcome.claim_assertions
    assert record is not None
    assert record.document_kind == "claim_assertions"
    assert record.base_content_digest == vocabulary.content_digest
    digest = hashlib.sha256(record.model_dump_json().encode("utf-8")).hexdigest()
    assert world.store.get(digest) == record.model_dump_json().encode("utf-8")
    # The base document is never rewritten: its bytes are exactly what the test wrote.
    assert world.store.get(base_sha) == base_bytes

    # A second run with the same inputs derives the same bytes, so one content-addressed object.
    rerun, rerun_sink, _ = _stage(world, _replies(world), vocabulary=vocabulary)
    second = _success(world, rerun, rerun_sink)
    assert second.claim_assertions is not None
    assert second.claim_assertions.model_dump_json() == record.model_dump_json(), (
        "same key and inputs must re-derive the same document"
    )


def test_the_projection_is_code_and_makes_no_model_call(world: Any) -> None:
    vocabulary = _record(world)
    stage, sink, chat = _stage(world, _replies(world), vocabulary=vocabulary)
    outcome = _success(world, stage, sink)
    # One call per model stage; the claim_assertions sub-step adds none.
    assert [prompt_id for _role, prompt_id in chat.calls] == [SELECT, DISAMBIGUATE, DECOMPOSE]
    assert outcome.claim_assertions is not None
    applies = {term.term_id: term.applies_to for term in vocabulary.terms}
    for assertion in outcome.claim_assertions.assertions:
        assert assertion.subject.kind == "claim"
        assert applies[assertion.term_id] in ("claim", "both")
        assert assertion.evidence.sentence_hash == sentence_hash(CAPACITY)
    assert {assertion.term_id for assertion in outcome.claim_assertions.assertions} == {
        PRED_ID,
        REL_ID,
    }


def test_a_missing_base_is_refused(world: Any) -> None:
    # The row says a vocabulary exists; the stage was handed none.
    write_vocabulary_stats(
        world.database,
        PUBLICATION_ID,
        VocabularyStats(term_count=4, unmapped_count=0, conflicted_count=0, append_refused_count=0),
    )
    stage, sink, _chat = _stage(world, _replies(world), vocabulary=None)
    row = _run(world, stage)
    assert row.state == "failed"
    assert row.reason_code == "paper_vocabulary_refused"
    assert sink.outcomes == ()


def test_a_mismatched_base_is_refused(world: Any) -> None:
    other = "pub_" + "b" * 32
    stage, sink, _chat = _stage(
        world, _replies(world), vocabulary=_record(world, publication_id=other)
    )
    row = _run(world, stage)
    assert row.state == "failed"
    assert row.reason_code == "paper_vocabulary_refused"
    assert sink.outcomes == ()


def test_the_wrong_document_kind_is_refused(world: Any) -> None:
    base = _record(world)
    claims = [
        claim
        for claim in _replies(world)[DECOMPOSE].claims
        if claim.property_id == "specific_capacity"
    ]
    wrong = build_claim_assertions(publication_id=PUBLICATION_ID, vocabulary=base, claims=claims)
    stage, sink, _chat = _stage(world, _replies(world), vocabulary=wrong)
    row = _run(world, stage)
    assert row.state == "failed"
    assert row.reason_code == "paper_vocabulary_refused"
    assert sink.outcomes == ()


def test_a_claim_term_with_no_claim_assertion_refuses(world: Any) -> None:
    # ``annealed at`` applies to claims but is grounded on a sentence no claim cites.
    stage, sink, _chat = _stage(world, _replies(world), vocabulary=_record(world, anneal_term=True))
    row = _run(world, stage)
    assert row.state == "failed"
    assert row.reason_code == "paper_vocabulary_refused"
    assert sink.outcomes == ()


def test_build_claim_assertions_is_deterministic(world: Any) -> None:
    vocabulary = _record(world)
    claims = [
        claim
        for claim in _replies(world)[DECOMPOSE].claims
        if claim.property_id == "specific_capacity"
    ]
    first = build_claim_assertions(
        publication_id=PUBLICATION_ID, vocabulary=vocabulary, claims=claims
    )
    second = build_claim_assertions(
        publication_id=PUBLICATION_ID, vocabulary=vocabulary, claims=claims
    )
    assert first.model_dump_json() == second.model_dump_json()
