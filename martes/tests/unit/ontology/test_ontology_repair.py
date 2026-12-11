"""The split ontology generation and its bounded per-half repair loop (V14n/V14p).

The stage still runs over the real body, sidecar, CAS, database and audit chain; only the model
replies are scripted. Generation is **two calls**: the terms half on the
``martes.prompt.ontology_terms`` asset and the assertions half on the
``martes.prompt.ontology_assertions`` asset. Their two lists are merged into
one ``martes.vocabulary_reply/1`` document, where every cross-list validator runs exactly once. A
grounding refusal makes at most **two** repair calls **per half** -- the assertions half for an
assertion or coverage cause, the terms half for a terms cause -- the least-repaired half first, in
merged-validation order within a level, for at most four repairs and six calls in total; the stage
refuses after the last attempt. A merged contract failure is refused unrepaired with no extra call
(C1).

The metering tests use a real ``SpendMeter`` at the chat double's call site, which is what the real
``DaemonClient.chat`` does: every call bills one entry, which the orchestrator persists as one
``stage_spend`` row and aggregates into one ``StageSpend(stage="ontology")``.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from support import (
    AUDIT_KEY_TEXT,
    CAPACITY,
    PUBLICATION_ID,
    RUN_ID,
    VALUE_ID,
    VOLTAGE,
    World,
)

import martes.ontology.stage as ontology_stage
from martes.audit import AuditKey, read_rows
from martes.contracts.parse import Parse
from martes.contracts.stage import Stage as StageRow
from martes.contracts.vocabulary_assertions import (
    ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
    VocabularyAssertionsReply,
)
from martes.contracts.vocabulary_reply import ReplyTerm, VocabularyReply
from martes.contracts.vocabulary_terms import VocabularyTermsReply
from martes.egress import pass_scope
from martes.extraction.passages import read_sentences
from martes.llm import ChatResult, TypedOutputFailed, gate
from martes.obs import run_scope
from martes.obs.counters import counters_delta, counters_snapshot, series_total
from martes.ontology.debug import ONTOLOGY_DEBUG_ENV
from martes.ontology.split import partition_by_chars, subcall_count
from martes.ontology.stage import (
    ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ONTOLOGY_INPUT_FORMAT,
    ONTOLOGY_REFUSAL_DETAILS,
    ONTOLOGY_TERMS_PROMPT_ID,
    InMemoryOntologySink,
    OntologyRefused,
    OntologyStage,
    build_vocabulary,
    collect_ontology_causes,
    ontology_repair_document,
)
from martes.ontology.stage import (
    ONTOLOGY_LITERAL_SUBCODES as SUBCODE_CODES,
)
from martes.orchestrate.failure import exit_for_reason, status_for_exit
from martes.orchestrate.spend import SpendMeter, package_price_table
from martes.parse.worker import sentence_hash, span_id
from martes.state.crop_schema import read_crops_for_publication
from martes.state.stage_spend_schema import (
    StageSpendRow,
    ensure_stage_spend_schema,
    read_stage_spend,
    write_stage_spend,
)

BOX = [0.0, 0.0, 10.0, 10.0]
SENTENCES = {CAPACITY: 1, VOLTAGE: 2}
TERM_CLASS = "t1"
TERM_PREDICATE = "t2"
TERM_UNIT = "t3"
TERM_CONDITION = "t4"
MODEL_TAG = "glm-5.3-flash:cloud"
PROMPT_VERSION = "0.1.0"


class MeteredChat:
    """One scripted reply per call, in call order, billed through a real ``SpendMeter``.

    A call beyond the scripted replies is a bound violation and fails the test: generation is two
    calls and the repair loop adds at most four, so a seventh call is exactly what the plan forbids.
    """

    def __init__(self, replies: list[Any]) -> None:
        self._replies = list(replies)
        self.calls: list[tuple[str, str, Any]] = []
        self.meter = SpendMeter(10.0, package_price_table())

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id, granted))
        if not self._replies:
            raise AssertionError("a model call beyond the six-call bound was attempted")
        reply = self._replies.pop(0)
        self.meter.record(MODEL_TAG, 100, 20, stage="ontology", call_kind="chat")
        if isinstance(reply, BaseException):
            raise reply
        return ChatResult(
            output=reply,
            role=role,
            model_tag=MODEL_TAG,
            prompt_id=prompt_id,
            prompt_version=PROMPT_VERSION,
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )

    @property
    def prompt_ids(self) -> list[str]:
        return [prompt_id for _role, prompt_id, _granted in self.calls]


def _grounding(text: str) -> dict[str, Any]:
    digest = sentence_hash(text)
    return {
        "sentence_hash": digest,
        "span_id": span_id(PUBLICATION_ID, SENTENCES[text], BOX, digest),
        "page": SENTENCES[text],
        "origin": "text",
    }


def _term(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": TERM_CLASS,
        "kind": "class",
        "applies_to": "value",
        "canonical_label": "Olivine cathode",
        "canonical_surface_forms": ["olivine cathode"],
        "definition": None,
        "grounding": _grounding(CAPACITY),
        "domain_class": None,
        "spine_anchor": None,
    }
    base.update(over)
    return base


def _assertion(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "triple": "type",
        "subject": {"kind": "value", "id": VALUE_ID},
        "term": TERM_CLASS,
        "object": None,
        "evidence": _grounding(CAPACITY),
    }
    base.update(over)
    return base


def _terms() -> list[dict[str, Any]]:
    return [
        _term(),
        _term(
            id=TERM_PREDICATE,
            kind="predicate",
            canonical_label="Specific capacity",
            canonical_surface_forms=["specific capacity"],
            domain_class=TERM_CLASS,
        ),
        _term(
            id=TERM_UNIT,
            kind="unit",
            canonical_label="Milliampere hour per gram",
            canonical_surface_forms=["mAh/g"],
        ),
        _term(
            id=TERM_CONDITION,
            kind="condition",
            canonical_label="0.2 C charge",
            canonical_surface_forms=["0.2 C"],
            spine_anchor={"value_id": VALUE_ID, "condition_index": 0},
        ),
    ]


def _assertions() -> list[dict[str, Any]]:
    return [
        _assertion(),
        _assertion(
            triple="predicate",
            term=TERM_PREDICATE,
            object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
        ),
        _assertion(
            triple="predicate",
            term=TERM_UNIT,
            object={"type": "literal", "text": "mAh/g", "datatype": "xsd:string"},
        ),
        _assertion(
            triple="predicate",
            term=TERM_CONDITION,
            object={"type": "literal", "text": "0.2 C", "datatype": "xsd:string"},
        ),
    ]


def _terms_reply(terms: list[dict[str, Any]] | None = None) -> VocabularyTermsReply:
    return VocabularyTermsReply.model_validate(
        {
            "input": ONTOLOGY_INPUT_FORMAT,
            "publication_id": PUBLICATION_ID,
            "terms": _terms() if terms is None else terms,
        }
    )


def _assertions_reply(assertions: list[dict[str, Any]] | None = None) -> VocabularyAssertionsReply:
    return VocabularyAssertionsReply.model_validate(
        {
            "input": ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
            "publication_id": PUBLICATION_ID,
            "assertions": _assertions() if assertions is None else assertions,
        }
    )


def _merged(
    *, terms: list[dict[str, Any]] | None = None, assertions: list[dict[str, Any]] | None = None
) -> VocabularyReply:
    return VocabularyReply.model_validate(
        {
            "terms": _terms() if terms is None else terms,
            "assertions": _assertions() if assertions is None else assertions,
        }
    )


def _terms_surface_failure() -> list[dict[str, Any]]:
    """The terms half with a term whose surface form its cited sentence does not carry."""
    terms = _terms()
    terms[0] = _term(
        canonical_label="Olivine framework", canonical_surface_forms=["olivine framework"]
    )
    return terms


def _terms_grounding_failure() -> list[dict[str, Any]]:
    """The terms half with a term whose grounding hash resolves to no sentence (fabricated)."""
    terms = _terms()
    terms[0] = _term(grounding={**_grounding(CAPACITY), "sentence_hash": "0" * 64})
    return terms


def _assertions_literal_failure() -> list[dict[str, Any]]:
    """The assertions half plus one literal that is not a stated token run (the V14g class)."""
    assertions = _assertions()
    assertions.append(
        _assertion(
            triple="predicate",
            term=TERM_PREDICATE,
            object={"type": "literal", "text": "99 mAh/g", "datatype": "xsd:string"},
        )
    )
    return assertions


def _coverage_failure_terms() -> list[dict[str, Any]]:
    """A contract-valid terms half with one ``value``-used predicate no assertion instantiates."""
    terms = _terms()
    terms.append(
        _term(
            id="t5",
            kind="predicate",
            canonical_label="Delivers",
            canonical_surface_forms=["delivers"],
            domain_class=TERM_CLASS,
        )
    )
    return terms


def _coverage_repair_assertions() -> list[dict[str, Any]]:
    """The assertions half that also instantiates the coverage term ``t5``."""
    assertions = _assertions()
    assertions.append(
        _assertion(
            triple="predicate",
            term="t5",
            object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
        )
    )
    return assertions


def _terms_surface_failure_at_condition() -> list[dict[str, Any]]:
    """The terms half with its condition term (reply index 3) ungrounded by surface form."""
    terms = _terms()
    terms[3] = _term(
        id=TERM_CONDITION,
        kind="condition",
        canonical_label="0.2 C charge",
        canonical_surface_forms=["not stated"],
        spine_anchor={"value_id": VALUE_ID, "condition_index": 0},
    )
    return terms


def _live_shape_replies() -> list[Any]:
    """The V14o live shape, scripted (V14p).

    The assertions repair leaves one literal cause; the terms repair then prunes a **different**
    assertion (the one citing the dropped condition term), shifting the literal's reply index; the
    second assertions repair clears it. The two repair documents pin the shift (index 4 -> 3), which
    is what proves a terms repair cannot create or remove a literal cause.
    """
    return [
        _terms_reply(_terms_surface_failure_at_condition()),
        _assertions_reply(_assertions_literal_failure()),
        _assertions_reply(_assertions_literal_failure()),  # assertions repair 1: literal survives
        _terms_reply(_terms()[:3]),  # terms repair 1: drops the condition, prunes its assertion
        _assertions_reply(_assertions()[:3]),  # assertions repair 2: clears the surviving literal
    ]


def _unrepairable_replies() -> list[Any]:
    """Both halves fail on every attempt: the run reaches the hard bound and refuses."""
    return [
        _terms_reply(_terms_surface_failure()),
        _assertions_reply(_assertions_literal_failure()),
        _assertions_reply(_assertions_literal_failure()),  # assertions repair 1
        _terms_reply(_terms_surface_failure()),  # terms repair 1
        _assertions_reply(_assertions_literal_failure()),  # assertions repair 2
        _terms_reply(_terms_surface_failure()),  # terms repair 2
    ]


def _stage(world: World, chat: MeteredChat) -> tuple[OntologyStage, InMemoryOntologySink]:
    sink = InMemoryOntologySink()
    stage = OntologyStage(
        chat=chat,
        database=world.database,
        store=world.store,
        audit=world.audit,
        extraction=world.extraction,
        sink=sink,
    )
    return stage, sink


def _run(world: World, stage: OntologyStage) -> StageRow:
    with run_scope(RUN_ID), pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
        return asyncio.run(stage.run(world.publication))


def _sentences(world: World) -> list[Any]:
    markdown_sha256 = world.publication.markdown_sha256
    parse_sha256 = world.publication.parse_sha256
    assert markdown_sha256 is not None and parse_sha256 is not None
    body = world.store.get(markdown_sha256)
    sidecar = Parse.from_untrusted_json(world.store.get(parse_sha256))
    return read_sentences(body, sidecar)


def _crops(world: World) -> list[Any]:
    return read_crops_for_publication(world.database, PUBLICATION_ID)


def _asserted(world: World) -> list[Any]:
    return [item for item in world.extraction.items if item.disposition == "asserted"]


def _records(dump_path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in dump_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _repair_records(dump_path: Path) -> list[dict[str, Any]]:
    return [record for record in _records(dump_path) if record["record"] == "ontology_repair"]


def _persist_stage_spend(world: World, chat: MeteredChat) -> list[Any]:
    """Persist one ``stage_spend`` row per billed call and read the rows back."""
    ensure_stage_spend_schema(world.database)
    write_stage_spend(
        world.database,
        [
            StageSpendRow(
                run_id=RUN_ID,
                publication_id=PUBLICATION_ID,
                stage=entry.stage,
                call_kind=entry.call_kind,
                model_tag=entry.model_tag,
                input_tokens=entry.input_tokens,
                output_tokens=entry.output_tokens,
                usd=entry.usd,
                created_at="2026-12-10T00:00:00Z",
            )
            for entry in chat.meter.entries
        ],
    )
    return read_stage_spend(world.database, PUBLICATION_ID)


# --- generation shape, merge identity, and the two metered calls -------------------------------


def test_generation_is_the_two_assets_and_the_document_is_stored_once(world: World) -> None:
    chat = MeteredChat([_terms_reply(), _assertions_reply()])
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert chat.prompt_ids == [ONTOLOGY_TERMS_PROMPT_ID, ONTOLOGY_ASSERTIONS_PROMPT_ID]
    assert chat.calls[0][0] == "ingestion" and chat.calls[1][0] == "ingestion"
    # Provenance names the terms asset (the hashed content's producer).
    provenance = sink.latest.vocabulary.provenance
    assert (provenance.prompt_id, provenance.prompt_version) == (
        ONTOLOGY_TERMS_PROMPT_ID,
        PROMPT_VERSION,
    )
    assert [audit.kind for audit in read_rows(world.database, AuditKey(AUDIT_KEY_TEXT))] == [
        "paper_vocabulary"
    ]
    # One metered entry per call.
    assert len(chat.meter.entries) == 2
    assert [total.calls for total in chat.meter.stage_totals()] == [2]


def test_the_assertions_document_carries_the_terms_half_verbatim(world: World) -> None:
    terms = _terms_reply()
    chat = MeteredChat([terms, _assertions_reply()])
    stage, _ = _stage(world, chat)
    _run(world, stage)

    document = json.loads(chat.calls[1][2].payload[0])
    assert document["input"] == ONTOLOGY_ASSERTIONS_INPUT_FORMAT
    assert document["publication_id"] == PUBLICATION_ID
    # The terms ride with their short ids verbatim; the assertions reply echoes that format id.
    assert [term["id"] for term in document["terms"]] == ["t1", "t2", "t3", "t4"]
    assert document["spine"]["values"][0]["unit"] == "mAh/g"


def test_the_merge_is_identical_to_one_reply_over_the_same_content(world: World) -> None:
    """A single-call reply over the same content produces the same stored document (V14n)."""
    sentences = _sentences(world)
    crops = _crops(world)
    result = ChatResult(
        output=_terms_reply(),
        role="ingestion",
        model_tag=MODEL_TAG,
        prompt_id=ONTOLOGY_TERMS_PROMPT_ID,
        prompt_version=PROMPT_VERSION,
        prompt_sha256="f" * 64,
        output_mode="tool",
        requests=1,
        input_tokens=100,
        output_tokens=20,
        call_ids=(1,),
        persist_text="never",
    )
    direct = _merged()
    merged = VocabularyReply.model_validate(
        {"terms": _terms_reply().terms, "assertions": _assertions_reply().assertions}
    )
    direct_record = build_vocabulary(
        direct,
        publication_id=PUBLICATION_ID,
        sentences=sentences,
        extraction=world.extraction,
        crops=crops,
        result=result,
    )
    merged_record = build_vocabulary(
        merged,
        publication_id=PUBLICATION_ID,
        sentences=sentences,
        extraction=world.extraction,
        crops=crops,
        result=result,
    )
    assert direct_record == merged_record


def test_every_cross_list_check_runs_once_on_the_merge(world: World) -> None:
    """A half carrying a cross-list-only violation validates alone; the merge refuses it unread."""
    terms = _terms() + [
        _term(
            id="t5",
            kind="class",
            canonical_label="Anode",
            canonical_surface_forms=["anode"],
        )
    ]
    # Both halves validate alone: the class term's missing ``type`` assertion is invisible to them.
    terms_half = _terms_reply(terms)
    assertions_half = _assertions_reply()
    assert terms_half.contract_id == "martes.vocabulary_terms/1"
    assert assertions_half.contract_id == "martes.vocabulary_assertions/1"

    chat = MeteredChat([terms_half, assertions_half])
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert sink.outcomes == ()
    # The contract class is refused unrepaired: exactly the two generation calls, no repair.
    assert chat.prompt_ids == [ONTOLOGY_TERMS_PROMPT_ID, ONTOLOGY_ASSERTIONS_PROMPT_ID]


def test_a_dangling_assertion_is_refused_unrepaired(world: World) -> None:
    """An assertion naming no term is cross-list: both halves validate, the merge refuses."""
    assertions = _assertions() + [
        _assertion(
            triple="predicate",
            term="t9",
            object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
        )
    ]
    chat = MeteredChat([_terms_reply(), _assertions_reply(assertions)])
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert sink.outcomes == ()
    assert len(chat.calls) == 2  # no repair call for a cross-list contract failure


# --- the bounded per-half repair loop ----------------------------------------------------------


def test_assertions_half_repairs_and_provenance_stays_the_terms_asset(world: World) -> None:
    """Red-on-remove: drop the assertions repair and the run refuses instead of succeeding."""
    chat = MeteredChat(
        [
            _terms_reply(),
            _assertions_reply(_assertions_literal_failure()),
            _assertions_reply(),
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ]
    provenance = sink.latest.vocabulary.provenance
    assert provenance.prompt_id == ONTOLOGY_TERMS_PROMPT_ID
    assert len(chat.meter.entries) == 3
    assert [total.calls for total in chat.meter.stage_totals()] == [3]


def test_terms_half_repairs_and_carries_the_repair_provenance(world: World) -> None:
    """Red-on-remove: drop the terms repair and the run refuses instead of succeeding."""
    chat = MeteredChat(
        [
            _terms_reply(_terms_surface_failure()),
            _assertions_reply(),
            _terms_reply(),
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_TERMS_PROMPT_ID,
    ]
    # The last terms-half call (the repair) is the stored provenance's producer.
    provenance = sink.latest.vocabulary.provenance
    assert (provenance.prompt_id, provenance.prompt_version) == (
        ONTOLOGY_TERMS_PROMPT_ID,
        PROMPT_VERSION,
    )
    assert len(sink.latest.vocabulary.terms) == 4


def test_two_repairs_succeed_within_the_bound(world: World) -> None:
    """Both halves fail, both are repaired once, and the run succeeds in four calls."""
    chat = MeteredChat(
        [
            _terms_reply(_terms_surface_failure()),
            _assertions_reply(_assertions_literal_failure()),
            _assertions_reply(),
            _terms_reply(),
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    # Merged-validation order: an assertion cause sorts before a terms cause.
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_TERMS_PROMPT_ID,
    ]
    assert sink.latest.vocabulary.provenance.prompt_id == ONTOLOGY_TERMS_PROMPT_ID


def test_assertions_second_attempt_clears_the_literal(world: World) -> None:
    """Red-on-remove: revert the assertions bound to one and the run refuses at three calls."""
    chat = MeteredChat(
        [
            _terms_reply(),
            _assertions_reply(_assertions_literal_failure()),
            _assertions_reply(_assertions_literal_failure()),  # the first repair still fails
            _assertions_reply(),  # the second repair clears it
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ]
    assert sink.latest.vocabulary.provenance.prompt_id == ONTOLOGY_TERMS_PROMPT_ID


def test_assertions_second_attempt_refusal_still_refuses(world: World) -> None:
    """Two assertions repairs that both leave the literal refuse with the unchanged code."""
    chat = MeteredChat(
        [
            _terms_reply(),
            _assertions_reply(_assertions_literal_failure()),
            _assertions_reply(_assertions_literal_failure()),
            _assertions_reply(_assertions_literal_failure()),
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert len(chat.calls) == 4  # generation (2) + two assertions repairs, then refusal
    assert sink.outcomes == ()


def test_terms_second_attempt_clears_the_surface_failure(world: World) -> None:
    """Red-on-remove: revert the terms bound to one and the run refuses at three calls."""
    chat = MeteredChat(
        [
            _terms_reply(_terms_surface_failure()),
            _assertions_reply(),
            _terms_reply(_terms_surface_failure()),  # the first repair still fails
            _terms_reply(),  # the second repair clears it
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_TERMS_PROMPT_ID,
    ]
    assert len(sink.latest.vocabulary.terms) == 4


def test_terms_second_attempt_refusal_still_refuses(world: World) -> None:
    """Two terms repairs that both leave the surface failure refuse with the unchanged code."""
    chat = MeteredChat(
        [
            _terms_reply(_terms_surface_failure()),
            _assertions_reply(),
            _terms_reply(_terms_surface_failure()),
            _terms_reply(_terms_surface_failure()),
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert len(chat.calls) == 4  # generation (2) + two terms repairs, then refusal
    assert sink.outcomes == ()


def test_the_live_shape_shift_converges_on_the_second_assertions_repair(world: World) -> None:
    """The V14o live shape (V14p §2): a terms repair shifts the literal, the next attempt clears it.

    Red-on-remove: revert the bound to one repair per half and the second assertions repair is
    never made, so the run refuses at four calls. The two repair documents pin the shift itself:
    the surviving literal is at reply index 4 before the terms repair and at index 3 after it,
    because the terms repair pruned a *different* assertion that sat before it.
    """
    chat = MeteredChat(_live_shape_replies())
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    # assertions repair 1 (index 4) -> terms repair -> assertions repair 2 (index 3)
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ]
    first = json.loads(chat.calls[2][2].payload[0])["repair"]
    assert [(item["collection"], item["detail"], item["index"]) for item in first["failing"]] == [
        ("assertions", "assertion_literal_unmatched", 4)
    ]
    second = json.loads(chat.calls[4][2].payload[0])["repair"]
    assert [(item["collection"], item["detail"], item["index"]) for item in second["failing"]] == [
        ("assertions", "assertion_literal_unmatched", 3)
    ]
    # The terms repair dropped the condition term and pruned the assertion that cited it.
    assert len(sink.latest.vocabulary.terms) == 3
    assert len(sink.latest.vocabulary.assertions) == 3


def test_a_terms_repair_that_drops_a_term_prunes_the_dangling_assertions(world: World) -> None:
    """A terms repair may drop a cited term; those assertions are pruned, not fatal."""
    repaired_terms = _terms()[:3]  # the condition term is removed by the repair

    chat = MeteredChat(
        [
            _terms_reply(_terms_surface_failure_at_condition()),
            _assertions_reply(),
            _terms_reply(repaired_terms),
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_TERMS_PROMPT_ID,
    ]
    # The assertion that cited the removed condition term is dropped; the rest remain consistent.
    assert len(sink.latest.vocabulary.terms) == 3
    assert len(sink.latest.vocabulary.assertions) == 3


def test_a_half_cannot_repair_three_times(world: World) -> None:
    """Red-on-remove: drop the per-half cap and a seventh call is attempted.

    Both halves fail on every attempt, so the loop spends its full allowance -- two repairs per
    half, four in total, six calls -- and then refuses. The seventh call is exactly what the hard
    bound forbids, so an empty reply script is itself the assertion.
    """
    chat = MeteredChat(_unrepairable_replies())
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state, row.reason_code) == (
        "ontology",
        "failed",
        "paper_vocabulary_refused",
    )
    assert len(chat.calls) == 6  # generation (2) + two repairs per half (4), then refusal
    assert sink.outcomes == ()


def test_terminal_refusal_moves_the_counter_once(world: World) -> None:
    before = counters_snapshot()
    chat = MeteredChat(_unrepairable_replies())
    stage, _ = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    delta = counters_delta(before, counters_snapshot())
    assert series_total(delta, "vocabulary_refused_count", reason="paper_vocabulary_refused") == 1
    assert len(chat.meter.entries) == 6


def test_coverage_cause_repairs_the_assertions_half(world: World) -> None:
    """A coverage cause maps to the assertions half, which already receives the terms."""
    chat = MeteredChat(
        [
            _terms_reply(_coverage_failure_terms()),
            _assertions_reply(),
            _assertions_reply(_coverage_repair_assertions()),
        ]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ]
    assert len(sink.latest.vocabulary.terms) == 5
    assert "Delivers" in {term.canonical_label for term in sink.latest.vocabulary.terms}


# --- repair document shape ---------------------------------------------------------------------


def test_terms_repair_document_reuses_the_terms_input_and_has_no_passages_for_surface_failure(
    world: World,
) -> None:
    previous = _merged(terms=_terms_surface_failure())
    sentences = _sentences(world)
    causes = (("terms", "term_surface_form_unmatched", 0),)

    document = json.loads(
        ontology_repair_document(
            half="terms",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=sentences,
            previous_reply=previous,
            causes=causes,
        )
    )

    assert document["input"] == ONTOLOGY_INPUT_FORMAT
    assert document["publication_id"] == PUBLICATION_ID
    assert "terms" not in document  # the terms half's own document has no terms input key
    repair = document["repair"]
    assert repair["previous_reply"] == previous.model_dump(mode="json")["terms"]
    assert [(item["collection"], item["index"], item["detail"]) for item in repair["failing"]] == [
        ("terms", 0, "term_surface_form_unmatched")
    ]
    assert repair["failing"][0]["item"] == {"id": "t1", "kind": "class"}
    assert "passages" not in repair  # a surface-form failure is not the coverage/anchor class


def test_terms_repair_document_carries_passages_for_an_anchor_failure(world: World) -> None:
    causes = (("terms", "term_anchor_unresolved", 3),)
    document = json.loads(
        ontology_repair_document(
            half="terms",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=_merged(),
            causes=causes,
        )
    )
    assert "passages" in document["repair"]


def test_assertions_repair_document_carries_the_terms_and_the_cited_sentence(world: World) -> None:
    previous = _merged(assertions=_assertions_literal_failure())
    causes = (("assertions", "assertion_literal_unmatched", 4),)

    document = json.loads(
        ontology_repair_document(
            half="assertions",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=previous,
            causes=causes,
        )
    )

    assert document["input"] == ONTOLOGY_ASSERTIONS_INPUT_FORMAT
    # The assertions half repairs against the terms it must reference.
    assert [term["id"] for term in document["terms"]] == ["t1", "t2", "t3", "t4"]
    repair = document["repair"]
    assert repair["previous_reply"] == previous.model_dump(mode="json")["assertions"]
    assert repair["failing"][0]["item"] is None  # an assertion failure carries no term identity
    assert repair["cited"] == [{"sentence_hash": sentence_hash(CAPACITY), "text": CAPACITY}]
    # V14p: a literal repair can re-cite, so it carries the paper's passages.
    assert "passages" in repair


def test_every_assertion_literal_detail_selects_passages(world: World) -> None:
    """The literal-mismatch class is handed ``passages`` on every code it can record (V14p/V14v)."""
    literals = sorted(
        detail for detail in ONTOLOGY_REFUSAL_DETAILS if detail.startswith("assertion_literal_")
    )
    # The family is widened, never bypassed: the two original codes plus every relation sub-code.
    assert set(literals) == SUBCODE_CODES | {
        "assertion_literal_unmatched",
        "assertion_literal_whitespace_only",
    }
    for detail in literals:
        document = json.loads(
            ontology_repair_document(
                half="assertions",
                publication_id=PUBLICATION_ID,
                values=_asserted(world),
                crops=_crops(world),
                sentences=_sentences(world),
                previous_reply=_merged(assertions=_assertions_literal_failure()),
                causes=(("assertions", detail, 4),),
            )
        )
        texts = {
            sentence["text"]
            for passage in document["repair"]["passages"]
            for sentence in passage["sentences"]
        }
        assert texts == {CAPACITY, VOLTAGE}


def test_every_literal_sub_code_normalises_to_the_document_code(world: World) -> None:
    """A relation sub-code is a trace value only: the document carries the original code (V14v)."""
    previous = _merged(assertions=_assertions_literal_failure())
    for sub_code in sorted(SUBCODE_CODES):
        document = json.loads(
            ontology_repair_document(
                half="assertions",
                publication_id=PUBLICATION_ID,
                values=_asserted(world),
                crops=_crops(world),
                sentences=_sentences(world),
                previous_reply=previous,
                causes=(("assertions", sub_code, 4),),
            )
        )
        assert document["repair"]["failing"][0]["detail"] == "assertion_literal_unmatched"
        assert "passages" in document["repair"]


def test_a_literal_rejection_document_is_byte_identical(world: World) -> None:
    """A sub-code cause yields the exact earlier document bytes, by assertion."""
    previous = _merged(assertions=_assertions_literal_failure())

    def document(detail: str) -> str:
        return ontology_repair_document(
            half="assertions",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=previous,
            causes=(("assertions", detail, 4),),
        )

    baseline = document("assertion_literal_unmatched")
    for sub_code in sorted(SUBCODE_CODES):
        assert document(sub_code) == baseline
    # The whitespace-only code is not a sub-code; it passes through unchanged.
    whitespace = json.loads(document("assertion_literal_whitespace_only"))
    assert whitespace["repair"]["failing"][0]["detail"] == "assertion_literal_whitespace_only"


def test_an_assertions_evidence_repair_document_has_no_passages(world: World) -> None:
    """A non-literal, non-coverage assertions cause does not carry ``passages`` (V14p)."""
    document = json.loads(
        ontology_repair_document(
            half="assertions",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=_merged(),
            causes=(("assertions", "assertion_evidence_unmatched", 0),),
        )
    )
    assert "passages" not in document["repair"]


def test_a_terms_grounding_repair_document_carries_passages(world: World) -> None:
    """A ``term_grounding_unmatched`` cause is handed the paper's passages (V14s, B1)."""
    previous = _merged(terms=_terms_grounding_failure())
    document = json.loads(
        ontology_repair_document(
            half="terms",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=previous,
            causes=(("terms", "term_grounding_unmatched", 0),),
        )
    )
    repair = document["repair"]
    assert "passages" in repair
    texts = {
        sentence["text"] for passage in repair["passages"] for sentence in passage["sentences"]
    }
    assert texts == {CAPACITY, VOLTAGE}


def test_a_fabricated_grounding_hash_gets_passages_but_no_cited_sentence(world: World) -> None:
    """The hash resolves to no sentence: ``cited`` stays empty, ``passages`` still ride (V14s)."""
    document = json.loads(
        ontology_repair_document(
            half="terms",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=_merged(terms=_terms_grounding_failure()),
            causes=(("terms", "term_grounding_unmatched", 0),),
        )
    )
    assert document["repair"]["cited"] == []
    assert "passages" in document["repair"]


def test_the_old_selector_reddens_a_grounding_repair_document(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Old-selector-red / new-selector-green: the pre-V14s selector withholds ``passages``."""

    def _old_selector(causes: Any) -> bool:
        # The pre-V14s selector: coverage/anchor and literal classes only, no grounding class.
        return any(
            collection == "coverage"
            or detail in {"term_not_covered", "term_anchor_unresolved"}
            or detail in {"assertion_literal_unmatched", "assertion_literal_whitespace_only"}
            for collection, detail, _index in causes
        )

    monkeypatch.setattr("martes.ontology.stage._needs_passages", _old_selector)
    document = json.loads(
        ontology_repair_document(
            half="terms",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=_merged(terms=_terms_grounding_failure()),
            causes=(("terms", "term_grounding_unmatched", 0),),
        )
    )
    assert "passages" not in document["repair"]


def test_the_old_passages_selector_reddens_a_literal_repair_document(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Old-selector-red / new-selector-green: the pre-V14p selector withholds ``passages``.

    The unpatched document is the green case exercised above; reinstating the coverage-only
    selector makes the same literal repair document carry no ``passages`` -- the exact blindness
    V14p closes.
    """

    coverage_anchor = {"term_not_covered", "term_anchor_unresolved"}

    def _old_selector(causes: Any) -> bool:
        # The pre-V14p selector: the coverage/anchor class only.
        return any(
            collection == "coverage" or detail in coverage_anchor
            for collection, detail, _index in causes
        )

    monkeypatch.setattr("martes.ontology.stage._needs_passages", _old_selector)
    document = json.loads(
        ontology_repair_document(
            half="assertions",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=_merged(assertions=_assertions_literal_failure()),
            causes=(("assertions", "assertion_literal_unmatched", 4),),
        )
    )
    assert "passages" not in document["repair"]


def test_a_coverage_repair_document_carries_passages(world: World) -> None:
    previous = _merged(terms=_coverage_failure_terms())
    causes = (("coverage", "term_not_covered", 4),)
    document = json.loads(
        ontology_repair_document(
            half="assertions",
            publication_id=PUBLICATION_ID,
            values=_asserted(world),
            crops=_crops(world),
            sentences=_sentences(world),
            previous_reply=previous,
            causes=causes,
        )
    )
    assert document["repair"]["failing"][0]["item"] == {"id": "t5", "kind": "predicate"}
    texts = {
        sentence["text"]
        for passage in document["repair"]["passages"]
        for sentence in passage["sentences"]
    }
    assert texts == {CAPACITY, VOLTAGE}


def test_the_repair_document_is_never_persisted(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass payload never reaches the CAS, the debug sink or an artifact."""
    dump_path = tmp_path / "repair.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    chat = MeteredChat(
        [
            _terms_reply(_coverage_failure_terms()),
            _assertions_reply(),
            _assertions_reply(_coverage_repair_assertions()),
        ]
    )
    stage, _ = _stage(world, chat)
    row = _run(world, stage)
    assert row.state == "ok"

    repair_payload = chat.calls[2][2].payload[0]
    assert ONTOLOGY_ASSERTIONS_INPUT_FORMAT in repair_payload
    assert '"repair"' in repair_payload
    for path in world.store.root.rglob("*"):
        if path.is_file() and len(path.name) == 64:
            assert b'"repair"' not in world.store.get(path.name)
    assert '"repair"' not in dump_path.read_text(encoding="utf-8")


# --- failure list, debug records, and off-path inertness ----------------------------------------


def test_failure_list_is_sorted_and_deterministic(world: World) -> None:
    sentences = _sentences(world)
    crops = _crops(world)
    failure = _merged(assertions=_assertions_literal_failure())
    result = ChatResult(
        output=_terms_reply(),
        role="ingestion",
        model_tag=MODEL_TAG,
        prompt_id=ONTOLOGY_TERMS_PROMPT_ID,
        prompt_version=PROMPT_VERSION,
        prompt_sha256="f" * 64,
        output_mode="tool",
        requests=1,
        input_tokens=100,
        output_tokens=20,
        call_ids=(1,),
        persist_text="never",
    )

    def causes() -> tuple[tuple[str, str, int | None], ...]:
        return collect_ontology_causes(
            failure,
            publication_id=PUBLICATION_ID,
            sentences=sentences,
            extraction=world.extraction,
            crops=crops,
            result=result,
        )

    first = causes()
    second = causes()
    assert first == second == (("assertions", "assertion_literal_no_overlap", 4),)
    assert list(first) == sorted(first)


def test_repair_record_is_written_and_text_free(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pre-repair record carries attempt/causes/counts and no paper text (sentinels)."""
    dump_path = tmp_path / "repair.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    chat = MeteredChat(
        [
            _terms_reply(_coverage_failure_terms()),
            _assertions_reply(),
            _assertions_reply(_coverage_repair_assertions()),
        ]
    )
    stage, _ = _stage(world, chat)
    _run(world, stage)

    records = _repair_records(dump_path)
    assert len(records) == 1
    repair = records[0]
    # The closed field set of a repair record (V14s extends it with ``groundings``). Deliberate
    # check-asset pin, never a weakening: a new field must be added here, by hand.
    assert set(repair) == {
        "record",
        "publication_id",
        "reason_code",
        "attempt",
        "causes",
        "counts",
        "groundings",
    }
    assert repair["reason_code"] == "paper_vocabulary_refused"
    assert repair["attempt"] == 1
    assert repair["causes"] == [
        {"collection": "coverage", "detail": "term_not_covered", "index": 4}
    ]
    assert repair["counts"] == {
        "assertions": 4,
        "asserted_values": 1,
        "crops": 0,
        "sentences": 2,
        "terms": 5,
    }
    # A coverage cause carries no grounding tuple; the field is still present as an empty list.
    assert repair["groundings"] == []
    text = dump_path.read_text(encoding="utf-8")
    assert "Delivers" not in text
    assert "delivers" not in text
    assert CAPACITY not in text
    assert VOLTAGE not in text
    assert "olivine cathode" not in text


def test_repair_record_is_silent_when_sink_unset(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ONTOLOGY_DEBUG_ENV, raising=False)
    chat = MeteredChat(
        [
            _terms_reply(_terms_surface_failure()),
            _assertions_reply(),
            _terms_reply(_terms_surface_failure()),  # terms repair 1 still fails
            _terms_reply(_terms_surface_failure()),  # terms repair 2 still fails -> refusal
        ]
    )
    stage, _ = _stage(world, chat)
    row = _run(world, stage)
    assert row.state == "failed"
    assert list(tmp_path.rglob("*.jsonl")) == []


def test_typed_output_failure_makes_one_call(world: World) -> None:
    """A typed-output failure has no conforming reply to resend, so it never repairs."""
    chat = MeteredChat([TypedOutputFailed("ontology", "typed_output_wrong_contract")])
    stage, _ = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "typed_output_wrong_contract")
    assert len(chat.calls) == 1


def test_contract_refusal_makes_two_calls_and_writes_no_partial_vocabulary(world: World) -> None:
    before_files = set(world.store.root.rglob("*"))
    terms = _terms() + [
        _term(id="t5", kind="class", canonical_label="Anode", canonical_surface_forms=["anode"])
    ]
    chat = MeteredChat([_terms_reply(terms), _assertions_reply()])
    stage, _ = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert len(chat.calls) == 2
    assert set(world.store.root.rglob("*")) == before_files
    assert read_rows(world.database, AuditKey(AUDIT_KEY_TEXT)) == []


def test_the_contract_detail_is_unchanged(world: World) -> None:
    """C1: the merged cross-list failure keeps the closed code and refuses unrepaired."""
    terms = _terms() + [
        _term(id="t5", kind="class", canonical_label="Anode", canonical_surface_forms=["anode"])
    ]
    chat = MeteredChat([_terms_reply(terms), _assertions_reply()])
    stage, _ = _stage(world, chat)
    with run_scope(RUN_ID), pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
        with pytest.raises(OntologyRefused) as caught:
            asyncio.run(stage.build(world.publication))

    assert caught.value.reason_code == "paper_vocabulary_refused"
    assert (caught.value.detail, caught.value.collection) == (
        "vocabulary_contract_invalid",
        "contract",
    )


def test_off_path_refusal_has_no_detail_and_writes_no_file(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the debug env unset the refusal stays bare and no file appears (two-pass discipline)."""
    monkeypatch.delenv(ONTOLOGY_DEBUG_ENV, raising=False)
    sentences = _sentences(world)
    crops = _crops(world)
    result = ChatResult(
        output=_terms_reply(),
        role="ingestion",
        model_tag=MODEL_TAG,
        prompt_id=ONTOLOGY_TERMS_PROMPT_ID,
        prompt_version=PROMPT_VERSION,
        prompt_sha256="f" * 64,
        output_mode="tool",
        requests=1,
        input_tokens=100,
        output_tokens=20,
        call_ids=(1,),
        persist_text="never",
    )

    with pytest.raises(OntologyRefused) as caught:
        build_vocabulary(
            _merged(assertions=_assertions_literal_failure()),
            publication_id=PUBLICATION_ID,
            sentences=sentences,
            extraction=world.extraction,
            crops=crops,
            result=result,
        )
    # The production first pass is fail-fast: no detail and no collected causes.
    assert caught.value.detail is None
    assert caught.value.causes == ()

    chat = MeteredChat(
        [
            _terms_reply(_terms_surface_failure()),
            _assertions_reply(),
            _terms_reply(_terms_surface_failure()),  # terms repair 1 still fails
            _terms_reply(_terms_surface_failure()),  # terms repair 2 still fails -> refusal
        ]
    )
    stage, _ = _stage(world, chat)
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert list(tmp_path.rglob("*.jsonl")) == []


def test_one_stage_spend_row_per_call(world: World) -> None:
    """Three metered calls persist as three ``stage_spend`` rows and aggregate to one stage."""
    chat = MeteredChat(
        [
            _terms_reply(),
            _assertions_reply(_assertions_literal_failure()),
            _assertions_reply(),
        ]
    )
    stage, _ = _stage(world, chat)
    row = _run(world, stage)
    assert row.state == "ok"

    totals = chat.meter.stage_totals()
    assert len(totals) == 1
    assert (totals[0].stage, totals[0].calls) == ("ontology", 3)
    assert (totals[0].input_tokens, totals[0].output_tokens) == (300, 60)
    assert len(_persist_stage_spend(world, chat)) == 3


def test_every_call_in_the_extended_loop_is_metered_once(world: World) -> None:
    """The five-call live shape bills five entries and persists five ``stage_spend`` rows (V14p)."""
    chat = MeteredChat(_live_shape_replies())
    stage, _ = _stage(world, chat)
    row = _run(world, stage)
    assert row.state == "ok"

    totals = chat.meter.stage_totals()
    assert len(totals) == 1
    assert (totals[0].stage, totals[0].calls) == ("ontology", 5)
    assert (totals[0].input_tokens, totals[0].output_tokens) == (500, 100)
    assert len(_persist_stage_spend(world, chat)) == 5


# --- V14s-L: bounded split-and-merge -----------------------------------------------------------

_SUBCALL_BUDGET_S = 240.0


class _Clock:
    """A deterministic clock the split tests advance by a fixed wall per call."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TimedChat(MeteredChat):
    """A ``MeteredChat`` that advances an injected clock by ``wall`` on every call."""

    def __init__(self, replies: list[Any], clock: _Clock, wall: float) -> None:
        super().__init__(replies)
        self._clock = clock
        self._wall = wall

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        result = await super().chat(role, prompt_id, granted)
        self._clock.advance(self._wall)
        return result


def _unit_term(index: int, *, grounded: bool) -> dict[str, Any]:
    """A large, validly-groundable ``unit`` term; ``grounded`` controls the grounding hash."""
    surfaces = ["mAh/g"] + [f"{'z' * 100}-{index:03d}-{slot:02d}" for slot in range(15)]
    grounding = (
        _grounding(CAPACITY)
        if grounded
        else {**_grounding(CAPACITY), "sentence_hash": "0" * 64}
    )
    return {
        "id": f"t{index + 1}",
        "kind": "unit",
        "applies_to": "claim",
        "canonical_label": f"Unit {index:03d}",
        "canonical_surface_forms": surfaces,
        "definition": "y" * 1000,
        "grounding": grounding,
        "domain_class": None,
        "spine_anchor": None,
    }


def _big_terms(
    count: int, *, failing: int | None = None, grounded: bool = True
) -> list[dict[str, Any]]:
    return [
        _unit_term(index, grounded=grounded and index != failing) for index in range(count)
    ]


def _previous_chars(term_dicts: list[dict[str, Any]]) -> int:
    terms = [ReplyTerm.model_validate(item) for item in term_dicts]
    return len(json.dumps([t.model_dump(mode="json") for t in terms], separators=(",", ":")))


def _ranges_for(term_dicts: list[dict[str, Any]], count: int) -> list[tuple[int, int]]:
    sized = [
        (term, len(json.dumps(term.model_dump(mode="json"), separators=(",", ":"))))
        for term in (ReplyTerm.model_validate(item) for item in term_dicts)
    ]
    return partition_by_chars(sized, count)


def test_a_repair_under_budget_is_one_unsplit_call(world: World) -> None:
    """``N == 1`` dispatches the unsplit repair document exactly as before the split existed."""
    chat = MeteredChat(
        [_terms_reply(_terms_surface_failure()), _assertions_reply(), _terms_reply()]
    )
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert row.state == "ok"
    assert chat.prompt_ids == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
        ONTOLOGY_TERMS_PROMPT_ID,
    ]
    merged = _merged(terms=_terms_surface_failure(), assertions=_assertions())
    expected = ontology_repair_document(
        half="terms",
        publication_id=PUBLICATION_ID,
        values=_asserted(world),
        crops=_crops(world),
        sentences=_sentences(world),
        previous_reply=merged,
        causes=(("terms", "term_surface_form_unmatched", 0),),
    )
    assert chat.calls[2][2].payload[0] == expected


def test_an_over_budget_repair_splits_and_merges(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 45-term half projects to N=2: two sub-calls merge to one validated vocabulary."""
    big = _big_terms(45, failing=10)
    assert subcall_count(_previous_chars(big)) == 2
    ranges = _ranges_for(big, 2)
    assert len(ranges) == 2
    slice_replies: list[Any] = []
    for start, stop in ranges:
        rows: list[dict[str, Any]] = []
        for position in range(start, stop):
            item = dict(big[position])
            if position == 10:
                item["grounding"] = _grounding(CAPACITY)  # the sub-call repairs its own slice
            rows.append(item)
        slice_replies.append(_terms_reply(rows))
    chat = MeteredChat([_terms_reply(big), _assertions_reply([]), *slice_replies])

    merged_calls: list[int] = []
    build_calls: list[int] = []
    original_merged = ontology_stage._merged_reply
    original_build = ontology_stage.build_vocabulary

    def merged_wrapper(*args: Any, **kwargs: Any) -> Any:
        merged_calls.append(1)
        return original_merged(*args, **kwargs)

    def build_wrapper(*args: Any, **kwargs: Any) -> Any:
        if not kwargs.get("collect", False):
            build_calls.append(1)
        return original_build(*args, **kwargs)

    monkeypatch.setattr(ontology_stage, "_merged_reply", merged_wrapper)
    monkeypatch.setattr(ontology_stage, "build_vocabulary", build_wrapper)

    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state) == ("ontology", "ok")
    assert len(chat.calls) == 2 + len(ranges)  # two generation + one per slice, no extra
    assert len(sink.latest.vocabulary.terms) == 45
    # One cross-list validation and one successful build per attempt: the merge adds none.
    assert len(merged_calls) == 2
    assert len(build_calls) == 2


def test_a_repair_subcall_wall_stops_the_stage(world: World) -> None:
    """A sub-call >= 240 s stops before the merge: failed row, exit 4, one sub-call, no counter."""
    big = _big_terms(45, grounded=False)
    assert subcall_count(_previous_chars(big)) == 2
    clock = _Clock()
    before = counters_snapshot()
    chat = TimedChat(
        [_terms_reply(big), _assertions_reply([]), _terms_reply(big[:1])],
        clock,
        _SUBCALL_BUDGET_S + 0.001,
    )
    stage = OntologyStage(
        chat=chat,
        database=world.database,
        store=world.store,
        audit=world.audit,
        extraction=world.extraction,
        sink=InMemoryOntologySink(),
        clock=clock,
    )
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "ontology_subcall_latency_exceeded")
    assert exit_for_reason("ontology_subcall_latency_exceeded") == 4
    assert status_for_exit(4) == "failed"
    assert len(chat.calls) == 3  # two generation + exactly one sub-call, no retry
    delta = counters_delta(before, counters_snapshot())
    assert (
        series_total(delta, "vocabulary_refused_count", reason="ontology_subcall_latency_exceeded")
        == 0
    )


def test_a_document_needing_more_than_eight_subcalls_stops_before_dispatch(world: World) -> None:
    """N > 8 is an input-reduction problem: the stage stops before the first sub-call."""
    big = _big_terms(380, grounded=False)
    assert subcall_count(_previous_chars(big)) > 8
    chat = MeteredChat([_terms_reply(big), _assertions_reply([])])
    stage, _ = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "ontology_subcall_latency_exceeded")
    assert len(chat.calls) == 2  # generation only; no repair sub-call was dispatched


def test_a_terms_subcall_returning_an_outside_id_refuses(world: World) -> None:
    """A returned id outside its slice is the contract class, never an accepted term."""
    big = _big_terms(45, grounded=False)
    assert subcall_count(_previous_chars(big)) == 2
    ranges = _ranges_for(big, 2)
    start, stop = ranges[1]
    chat = MeteredChat(
        [
            _terms_reply(big),
            _assertions_reply([]),
            _terms_reply([_unit_term(998, grounded=True)]),  # t999 is not in slice 0
            _terms_reply(big[start:stop]),
        ]
    )
    stage, _ = _stage(world, chat)
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert len(chat.calls) == 4  # both slices dispatched, then the merge refused
