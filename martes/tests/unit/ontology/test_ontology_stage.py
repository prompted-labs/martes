"""The ``ontology`` stage end to end over a real body, sidecar, CAS, database and audit chain (V7).

Only the model reply is scripted — a ``chat`` double that returns a typed
``martes.vocabulary_reply/1`` and a ``ChatResult``; no network, no paid call. Everything else is
real: the body and sidecar are read from CAS, the reply is grounded against the paper's own
sentences, the record is validated and written, the occurrence rows and the four stats are
persisted, and the audit row's ``row_hash`` is the run's ``vocabulary_digest``.

The refusal tests are the red-on-revert witnesses the plan asks for: each pins one grounding or
coverage limb, and removing that limb turns the refusal green (the stage would write a
vocabulary it could not support).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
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
    make_world,
)

from martes.audit import AuditKey, read_rows
from martes.contracts.paper_vocabulary import PaperVocabulary, term_id_for
from martes.contracts.vocabulary_assertions import (
    ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
    VocabularyAssertionsReply,
)
from martes.contracts.vocabulary_reply import VocabularyReply
from martes.contracts.vocabulary_terms import VocabularyTermsReply
from martes.egress import pass_scope
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.obs.counters import counters_delta, counters_snapshot, series_by, series_total
from martes.ontology.stage import (
    ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ONTOLOGY_INPUT_FORMAT,
    ONTOLOGY_TERMS_PROMPT_ID,
    InMemoryOntologySink,
    OntologyRefused,
    OntologyStage,
)
from martes.parse.worker import sentence_hash, span_id
from martes.state import read_vocabulary_stats
from martes.state.term_occurrence_schema import read_publications_for_term

BOX = [0.0, 0.0, 10.0, 10.0]
SENTENCES = {CAPACITY: 1, VOLTAGE: 2}
TERM_CLASS = "t1"
TERM_PREDICATE = "t2"
TERM_UNIT = "t3"
TERM_CONDITION = "t4"


class ScriptedChat:
    """The ingestion call site's collaborator: the two half replies, and a record of the calls.

    A scripted full ``VocabularyReply`` is split into the terms half (on the terms prompt id) and
    the assertions half (on the assertions prompt id), so every test keeps expressing one grounded
    document while the stage makes its two generation calls (V14n). A scripted exception is raised
    on the first call.
    """

    def __init__(self, reply: VocabularyReply | BaseException) -> None:
        self._reply = reply
        self.calls: list[tuple[str, str, Any]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id, granted))
        if isinstance(self._reply, BaseException):
            raise self._reply
        if prompt_id == ONTOLOGY_TERMS_PROMPT_ID:
            output: Any = VocabularyTermsReply.model_validate(
                {
                    "input": ONTOLOGY_INPUT_FORMAT,
                    "publication_id": PUBLICATION_ID,
                    "terms": self._reply.terms,
                }
            )
        else:
            output = VocabularyAssertionsReply.model_validate(
                {
                    "input": ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
                    "publication_id": PUBLICATION_ID,
                    "assertions": self._reply.assertions,
                }
            )
        return ChatResult(
            output=output,
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.1.0",
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )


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


def _reply(
    *, terms: list[dict[str, Any]] | None = None, assertions: list[dict[str, Any]] | None = None
) -> VocabularyReply:
    return VocabularyReply.model_validate(
        {
            "terms": _terms() if terms is None else terms,
            "assertions": _assertions() if assertions is None else assertions,
        }
    )


def _stage(world: World, chat: ScriptedChat) -> tuple[OntologyStage, InMemoryOntologySink]:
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


def _run(world: World, stage: OntologyStage) -> Any:
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            return asyncio.run(stage.run(world.publication))


def _stored_files(world: World) -> set[Path]:
    return set(world.store.root.rglob("*"))


def test_the_stage_runs_at_seq_six_and_writes_the_grounded_document(world: World) -> None:
    chat = ScriptedChat(_reply())
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state, row.seq) == ("ontology", "ok", 6)
    outcome = sink.latest
    record = outcome.vocabulary
    assert record.contract_id == "martes.paper_vocabulary/1"
    assert record.document_kind == "vocabulary"
    assert record.publication_id == PUBLICATION_ID
    assert len(record.terms) == 4 and len(record.assertions) == 4
    assert outcome.term_count == 4
    # Every assertion names a term the document carries.
    assert {assertion.term_id for assertion in record.assertions} == {
        term.term_id for term in record.terms
    }
    # The document in CAS is byte-identical to the record the sink received.
    stored = world.store.get(outcome.document_sha256)
    assert hashlib.sha256(stored).hexdigest() == outcome.document_sha256
    assert PaperVocabulary.model_validate_json(stored) == record


def test_the_vocabulary_counters_move_with_a_successful_run(world: World) -> None:
    """FU-M3-86 red-on-remove: a success moves ``vocabulary_term_count`` by kind."""
    before = counters_snapshot()
    stage, _ = _stage(world, ScriptedChat(_reply()))
    row = _run(world, stage)

    assert row.state == "ok"
    delta = counters_delta(before, counters_snapshot())
    assert series_total(delta, "vocabulary_term_count") == 4
    assert series_by(delta, "vocabulary_term_count", "kind") == {
        "class": 1,
        "predicate": 1,
        "unit": 1,
        "condition": 1,
    }


def test_a_refused_run_moves_the_refused_counter(world: World) -> None:
    """FU-M3-86 red-on-remove: a refusal moves ``vocabulary_refused_count`` by its reason."""
    terms = _terms()
    terms[0] = _term(
        canonical_label="Olivine framework", canonical_surface_forms=["olivine framework"]
    )
    before = counters_snapshot()
    stage, _ = _stage(world, ScriptedChat(_reply(terms=terms)))
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    delta = counters_delta(before, counters_snapshot())
    assert series_total(delta, "vocabulary_refused_count", reason="paper_vocabulary_refused") == 1


def test_a_label_illegal_reason_still_writes_the_failed_row(world: World) -> None:
    """FU-M3-88: an increment error must not mask the refusal and lose the failed row.

    ``"a_"`` passes the row's ``ReasonCode`` shape (``^[a-z][a-z0-9_]{0,63}$``) but fails the
    counter's stricter label shape (``^[a-z][a-z0-9]*(_[a-z0-9]+)*$``). The increment is
    non-fatal, so the failed row is still written and the counter simply does not move.
    """
    before = counters_snapshot()
    stage, _ = _stage(world, ScriptedChat(OntologyRefused("a_")))
    row = _run(world, stage)

    assert (row.state, row.reason_code) == ("failed", "a_")
    delta = counters_delta(before, counters_snapshot())
    assert series_total(delta, "vocabulary_refused_count") == 0


def test_the_occurrences_and_stats_and_audit_row_are_written(world: World) -> None:
    chat = ScriptedChat(_reply())
    stage, sink = _stage(world, chat)
    row = _run(world, stage)
    assert row.state == "ok"

    outcome = sink.latest
    for term in outcome.vocabulary.terms:
        assert read_publications_for_term(world.database, term.term_id) == (PUBLICATION_ID,)

    assert read_vocabulary_stats(world.database, PUBLICATION_ID) == _stats(term_count=4)

    rows = read_rows(world.database, AuditKey(AUDIT_KEY_TEXT))
    vocabulary_rows = [row for row in rows if row.kind == "paper_vocabulary"]
    assert len(vocabulary_rows) == 1
    audit_row = vocabulary_rows[0]
    assert dict(audit_row.fields) == {
        "publication_id": PUBLICATION_ID,
        "term_count": 4,
    }
    # The design's export (round 3 §6.4): the audit row's HMAC row hash is the vocabulary digest.
    assert outcome.vocabulary_digest == audit_row.row_hash


def test_the_chat_is_the_ingestion_role_and_the_document_carries_the_asserted_spine(
    world: World,
) -> None:
    chat = ScriptedChat(_reply())
    stage, _ = _stage(world, chat)
    _run(world, stage)

    role, prompt_id, granted = chat.calls[0]
    assert (role, prompt_id) == ("ingestion", ONTOLOGY_TERMS_PROMPT_ID)
    assert [call[1] for call in chat.calls] == [
        ONTOLOGY_TERMS_PROMPT_ID,
        ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ]
    document = json.loads(granted.payload[0])
    assert document["input"] == "martes.prompt_input.ontology/0"
    assert document["publication_id"] == PUBLICATION_ID
    values = document["spine"]["values"]
    assert [value["id"] for value in values] == [VALUE_ID]
    assert values[0]["unit"] == "mAh/g"
    assert values[0]["conditions"] == [
        {"kind": "rate", "amount": 0.2, "unit": "C", "qualifier": None}
    ]
    sentences = {
        sentence["text"]: sentence
        for passage in document["passages"]
        for sentence in passage["sentences"]
    }
    assert sentences[CAPACITY]["span_id"] == _grounding(CAPACITY)["span_id"]
    assert sentences[CAPACITY]["sentence_hash"] == sentence_hash(CAPACITY)
    # The second call is the assertions half, on its own document, carrying the terms' short ids.
    assertions_document = json.loads(chat.calls[1][2].payload[0])
    assert assertions_document["input"] == ONTOLOGY_ASSERTIONS_INPUT_FORMAT
    assert [term["id"] for term in assertions_document["terms"]] == [
        TERM_CLASS,
        TERM_PREDICATE,
        TERM_UNIT,
        TERM_CONDITION,
    ]


def test_an_unsupported_term_refuses_the_run_before_any_write(world: World) -> None:
    """Red-on-revert: delete the surface-form grounding limb and the row becomes ``ok``."""
    before = _stored_files(world)
    terms = _terms()
    terms[0] = _term(
        canonical_label="Olivine framework", canonical_surface_forms=["olivine framework"]
    )
    stage, sink = _stage(world, ScriptedChat(_reply(terms=terms)))
    row = _run(world, stage)

    assert (row.stage, row.state, row.reason_code) == (
        "ontology",
        "failed",
        "paper_vocabulary_refused",
    )
    assert sink.outcomes == ()
    assert _stored_files(world) == before  # no CAS object
    assert (
        read_publications_for_term(
            world.database, term_id_for("class", "Olivine framework", ["olivine framework"])
        )
        == ()
    )
    assert read_vocabulary_stats(world.database, PUBLICATION_ID) == _stats(term_count=0)
    assert read_rows(world.database, AuditKey(AUDIT_KEY_TEXT)) == []


@pytest.mark.parametrize(
    "literal",
    [
        # ``50`` sits inside the stated ``150 mAh/g``: a raw substring test grounds it silently.
        "50 mAh/g",
        # The right value in one token is not the stated two-token run (exact token equality).
        "150mAh/g",
    ],
)
def test_a_literal_must_be_a_stated_token_run(world: World, literal: str) -> None:
    """Red-on-revert: restore the raw substring test and ``50 mAh/g`` is silently grounded."""
    before = _stored_files(world)
    assertions = _assertions()
    assertions.append(
        _assertion(
            triple="predicate",
            term=TERM_PREDICATE,
            object={"type": "literal", "text": literal, "datatype": "xsd:string"},
        )
    )
    stage, sink = _stage(world, ScriptedChat(_reply(assertions=assertions)))

    row = _run(world, stage)

    assert (row.stage, row.state, row.reason_code) == (
        "ontology",
        "failed",
        "paper_vocabulary_refused",
    )
    assert sink.outcomes == ()
    assert _stored_files(world) == before  # refused before a single write


# V14f (D2): the token-edge strip is asymmetric and never removes a value-bearing mark. Each row
# puts its sentence on page 2 and cites it from one added literal assertion.
_LITERAL_EDGE_CASES: tuple[tuple[str, str, bool], ...] = (
    # Qualified, signed or rescaled values must stay refused: the stated value is not the plain one.
    ("capacity > 150 mAh/g.", "150 mAh/g", False),
    ("capacity >150 mAh/g.", "150 mAh/g", False),
    ("capacity < 150 mAh/g.", "150 mAh/g", False),
    ("below <0.1 %.", "0.1 %", False),
    ("the temperature was –150 degrees.", "150 degrees", False),
    ("the temperature was —150 degrees.", "150 degrees", False),
    ("a strain of .5 %.", "5 %", False),
    # Sentence punctuation off the edges still grounds the value the sentence does state.
    ("measured at 0.2 C.", "0.2 C", True),
    ("the value (150 mAh/g) is high", "150 mAh/g", True),
    ('the value "150 mAh/g" is high', "150 mAh/g", True),
)


@pytest.mark.parametrize(("sentence", "literal", "accepted"), _LITERAL_EDGE_CASES)
def test_a_literal_edge_never_strips_a_value(
    tmp_path: Path, sentence: str, literal: str, accepted: bool
) -> None:
    """Red-on-revert: a symmetric `strip` of ``< > – — .`` grounds a qualified value (V14f)."""
    world = make_world(tmp_path, {1: [CAPACITY], 2: [sentence]})
    try:
        digest = sentence_hash(sentence)
        assertions = _assertions()
        assertions.append(
            _assertion(
                # ``TERM_UNIT`` (not the predicate) keeps the added assertion off the valid reply's
                # assertion id, so the refusal under test is the literal grounding, never a
                # contract-level duplicate.
                triple="predicate",
                term=TERM_UNIT,
                evidence={
                    "sentence_hash": digest,
                    "span_id": span_id(PUBLICATION_ID, 2, BOX, digest),
                    "page": 2,
                    "origin": "text",
                },
                object={"type": "literal", "text": literal, "datatype": "xsd:string"},
            )
        )
        stage, sink = _stage(world, ScriptedChat(_reply(assertions=assertions)))
        row = _run(world, stage)
        if accepted:
            assert (row.stage, row.state, row.reason_code) == ("ontology", "ok", None)
        else:
            assert (row.stage, row.state, row.reason_code) == (
                "ontology",
                "failed",
                "paper_vocabulary_refused",
            )
            assert sink.outcomes == ()
    finally:
        world.database.close()


@pytest.mark.parametrize(
    "broken",
    [
        # An unknown sentence hash: the reply cites a sentence the paper does not carry.
        {"sentence_hash": "0" * 64},
        # A real hash with a span from nowhere: the grounding is fabricated.
        {"span_id": "spn_" + "0" * 32},
        # A real hash and span with the wrong page.
        {"page": 9},
    ],
)
def test_an_ungrounded_assertion_refuses_the_run(world: World, broken: dict[str, Any]) -> None:
    """Red-on-revert: drop the hash/span/page/origin check and these rows become ``ok``."""
    assertions = _assertions()
    evidence = {**_grounding(CAPACITY), **broken}
    assertions[1] = _assertion(
        triple="predicate",
        evidence=evidence,
        term=TERM_PREDICATE,
        object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
    )
    stage, sink = _stage(world, ScriptedChat(_reply(assertions=assertions)))
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert sink.outcomes == ()


@pytest.mark.parametrize(
    "anchor",
    [
        # A value the run never asserted.
        {"value_id": "val_" + "d" * 32, "condition_index": 0},
        # A condition position the value does not carry.
        {"value_id": VALUE_ID, "condition_index": 5},
    ],
)
def test_a_condition_term_must_anchor_on_a_spine_condition(
    world: World, anchor: dict[str, Any]
) -> None:
    """Red-on-revert: drop the anchor resolution and an unsupported condition term persists."""
    terms = _terms()
    terms[3] = _term(
        id=TERM_CONDITION,
        kind="condition",
        canonical_label="0.2 C charge",
        canonical_surface_forms=["0.2 C"],
        spine_anchor=anchor,
    )
    stage, sink = _stage(world, ScriptedChat(_reply(terms=terms)))
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert sink.outcomes == ()


def test_a_unit_term_must_spell_a_spine_unit(world: World) -> None:
    """Red-on-revert: drop the spine-unit limb and a unit the values never carry persists.

    ``g`` occurs in the cited sentence (so grounding passes) but is not a unit the asserted
    value or its typed condition carries; the spine limb is the one under test.
    """
    terms = _terms()
    terms[2] = _term(
        id=TERM_UNIT,
        kind="unit",
        canonical_label="Gram",
        canonical_surface_forms=["g"],
    )
    stage, sink = _stage(world, ScriptedChat(_reply(terms=terms)))
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert sink.outcomes == ()


def test_a_value_term_without_an_assertion_is_refused(world: World) -> None:
    """Red-on-revert: drop the coverage limb and a term no instance grounds is written."""
    terms = _terms()
    terms.append(
        _term(
            id="t5",
            kind="predicate",
            canonical_label="Specific capacity value",
            canonical_surface_forms=["specific capacity"],
            domain_class=TERM_CLASS,
        )
    )
    stage, sink = _stage(world, ScriptedChat(_reply(terms=terms)))
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert sink.outcomes == ()


def test_the_stage_logs_no_paper_text(world: World, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    stage, _ = _stage(world, ScriptedChat(_reply()))
    _run(world, stage)
    assert CAPACITY not in caplog.text
    assert VOLTAGE not in caplog.text
    assert "olivine cathode" not in caplog.text
    assert "150 mAh/g" not in caplog.text
    # The control: the paper-derived text is in the stored record, so the assertions above are
    # not passing because no write carried the text at all.
    stored = world.store.get(_latest_document(world)).decode("utf-8")
    assert "olivine cathode" in stored
    assert "150 mAh/g" in stored


def _latest_document(world: World) -> str:
    """The one ``paper_vocabulary`` object this world holds (the stage writes exactly one)."""
    candidates = [
        path.name for path in _stored_files(world) if path.is_file() and len(path.name) == 64
    ]
    stored = [name for name in candidates if _is_vocabulary_object(world, name)]
    assert len(stored) == 1
    return stored[0]


def _is_vocabulary_object(world: World, digest: str) -> bool:
    try:
        record = PaperVocabulary.model_validate_json(world.store.get(digest))
    except ValueError:
        return False
    return record.contract_id == "martes.paper_vocabulary/1"


def _stats(*, term_count: int) -> Any:
    from martes.state import VocabularyStats

    return VocabularyStats(
        term_count=term_count,
        unmapped_count=0,
        conflicted_count=0,
        append_refused_count=0,
    )
