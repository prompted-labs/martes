"""The ``extract`` stage end to end over a real body, sidecar, CAS and database (plan S11).

Only the model reply is scripted — a ``chat`` double that returns a typed
``martes.extraction_reply/1`` and a ``ChatResult``. Everything else is real: the body and sidecar
are read from CAS, the stage resolves each ``sentence_id`` to its sentence, the code-owned fields
are derived, the limbs run, the review rows are written, and the sink receives the unchanged
``martes.extraction/2`` record.

Body order in the shared world is ``s1`` = the page-1 capacity line, ``s2`` = the page-2 voltage
line; a reply cites those ids and carries content only.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from martes.contracts import ExtractionReply
from martes.contracts._types import Condition
from martes.contracts.extraction import Extraction
from martes.contracts.extraction_reply import ReplyItem
from martes.contracts.inbox_job import (
    SYNTHETIC_DOCUMENT_STATEMENT,
    DocumentOrigin,
    InboxJob,
    document_id_for_sha256,
)
from martes.contracts.publish import Publication
from martes.egress import pass_scope
from martes.extraction.stage import (
    EXTRACTION_PROMPT_ID,
    ExtractionStage,
    InMemoryExtractionSink,
)
from martes.graph.iri import publication_id_for_document
from martes.llm import ChatResult, DocumentPassRefused, TypedOutputFailed, gate
from martes.obs import run_scope
from martes.obs.counters import m3_counter
from martes.parse.worker import sentence_hash
from martes.state import insert_inbox_job, read_inbox_job
from martes.state.review_schema import read_reviews_for_publication

RUN_ID = "extract1"
CAPACITY = "The specific capacity is 150 mAh/g."
VOLTAGE = "LiFePO4 operates at an average voltage of 3.45 V versus Li/Li+."
CAPACITY_ID = "s1"
VOLTAGE_ID = "s2"


class ScriptedChat:
    """The ingestion call site's collaborator: one scripted reply, and a record of the calls."""

    def __init__(self, reply: ExtractionReply | Extraction | BaseException) -> None:
        self._reply = reply
        self.calls: list[tuple[str, str, Any]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id, granted))
        if isinstance(self._reply, BaseException):
            raise self._reply
        return ChatResult(
            output=self._reply,
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.3.0",
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )


def _model_item(
    *,
    sentence_id: str,
    value: float | None,
    unit: str,
    property_id: str = "specific_capacity",
    material_mention: str | None = None,
    conditions: list[Condition] | None = None,
) -> ReplyItem:
    """One reply item: content only, pointed at a sentence by its stage-global short id."""
    return ReplyItem(
        sentence_id=sentence_id,
        property_id=property_id,
        value=value,
        unit=unit,
        conditions=conditions or [],
        confidence="high",
        material_mention=material_mention,
    )


def _reply(*items: ReplyItem) -> ExtractionReply:
    return ExtractionReply(
        input="martes.prompt_input.extraction/1",
        profile_id="profile.m3.1",
        publication_id="pub_" + "a" * 32,
        items=list(items),
    )


def _stage(world: Any, chat: ScriptedChat) -> tuple[ExtractionStage, InMemoryExtractionSink]:
    sink = InMemoryExtractionSink()
    stage = ExtractionStage(chat=chat, database=world.database, store=world.store, sink=sink)
    return stage, sink


def _run(world: Any, stage: ExtractionStage, publication: Publication | None = None) -> Any:
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            return asyncio.run(stage.run(publication or world.publication))


def _four_item_reply() -> ExtractionReply:
    return _reply(
        _model_item(sentence_id=CAPACITY_ID, value=150.0, unit="mAh/g"),
        _model_item(
            sentence_id=VOLTAGE_ID,
            value=9.99,
            unit="V",
            property_id="average_voltage",
            material_mention="LiFePO4",
        ),
        _model_item(
            sentence_id=VOLTAGE_ID,
            value=3.45,
            unit="V",
            property_id="average_voltage",
            material_mention="LiFePO4",
        ),
        _model_item(sentence_id=CAPACITY_ID, value=150.0, unit="mAh/g"),
    )


def test_the_stage_extracts_validates_and_hands_the_record_on(world: Any) -> None:
    chat = ScriptedChat(_four_item_reply())
    stage, sink = _stage(world, chat)
    row = _run(world, stage)

    assert (row.stage, row.state, row.seq) == ("extract", "ok", 5)
    outcome = sink.latest
    assert outcome.publication_id == world.publication.publication_id
    assert outcome.extraction.profile_id == "profile.m3.1"
    assert sorted(item.disposition for item in outcome.extraction.items) == [
        "asserted",
        "asserted",
        "duplicate",
    ]
    assert [reason for reason, _ in outcome.dropped] == ["value_not_in_sentence"]
    surviving = {item.value_id for item in outcome.extraction.items}
    assert outcome.dropped[0][1] not in surviving
    assert outcome.dropped[0][1].startswith("val_")


def test_the_code_owns_every_field_the_prompt_defers(world: Any) -> None:
    chat = ScriptedChat(
        _reply(
            _model_item(sentence_id=CAPACITY_ID, value=150.0, unit="mAh/g"),
            _model_item(
                sentence_id=VOLTAGE_ID,
                value=3.45,
                unit="V",
                property_id="average_voltage",
                material_mention="LiFePO4",
            ),
        )
    )
    stage, sink = _stage(world, chat)
    _run(world, stage)
    capacity, voltage = sink.latest.extraction.items
    assert capacity.value_id.startswith("val_")
    assert capacity.prompt_id == EXTRACTION_PROMPT_ID
    assert capacity.prompt_version == "0.3.0"
    assert capacity.model_tag == "glm-5.3-flash:cloud"
    assert capacity.source.span_id.startswith("spn_")
    assert capacity.source.span_id != "spn_" + "0" * 32
    assert voltage.material_key is not None
    assert voltage.material_entity_id is not None
    assert voltage.material_entity_id.startswith("mat_")


def test_quote_and_source_come_from_the_resolved_sentence(world: Any) -> None:
    """The reply names the sentence; code copies the quote, page, section, hash, origin and span."""
    chat = ScriptedChat(
        _reply(
            _model_item(
                sentence_id=VOLTAGE_ID,
                value=3.45,
                unit="V",
                property_id="average_voltage",
                material_mention="LiFePO4",
            )
        )
    )
    stage, sink = _stage(world, chat)
    _run(world, stage)
    (value,) = sink.latest.extraction.items
    assert value.quote == VOLTAGE
    assert value.source.page == 2
    assert value.source.section == "results"
    assert value.source.origin == "text"
    assert value.source.sentence_hash == sentence_hash(VOLTAGE)
    assert value.source.span_id.startswith("spn_")


def test_an_unknown_sentence_id_refuses_the_stage(world: Any) -> None:
    """``sentence_hash_unresolved`` is the resolver's refusal for an unknown sentence id."""
    chat = ScriptedChat(_reply(_model_item(sentence_id="s99", value=150.0, unit="mAh/g")))
    stage, sink = _stage(world, chat)
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "sentence_hash_unresolved")
    assert sink.outcomes == ()


def test_a_swapped_sentence_id_fails_closed(world: Any) -> None:
    """A transposed id points a value at the wrong line; the semantic limbs drop, never repair."""
    chat = ScriptedChat(
        _reply(
            _model_item(sentence_id=VOLTAGE_ID, value=150.0, unit="mAh/g"),
            _model_item(
                sentence_id=CAPACITY_ID,
                value=3.45,
                unit="V",
                property_id="average_voltage",
            ),
        )
    )
    stage, sink = _stage(world, chat)
    _run(world, stage)
    assert sink.latest.extraction.items == []
    assert [reason for reason, _ in sink.latest.dropped] == [
        "value_not_in_sentence",
        "value_not_in_sentence",
    ]


def test_a_sentence_over_the_quote_bound_is_a_closed_named_drop(
    world_factory: Any, tmp_path: Any
) -> None:
    """A resolved sentence over 1,000 chars cannot be a quote: drop ``quote_too_long``, counted."""
    long_line = "The specific capacity is 150 mAh/g. " + ("filler " * 160)
    assert len(long_line) > 1000
    world = world_factory(tmp_path, {1: [long_line]})
    item = _model_item(sentence_id="s1", value=150.0, unit="mAh/g")
    stage, sink = _stage(world, ScriptedChat(_reply(item)))
    before = m3_counter("provenance_drop_count").value(reason="quote_too_long")
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("ok", None)
    assert sink.latest.extraction.items == []
    assert [reason for reason, _ in sink.latest.dropped] == ["quote_too_long"]
    rows = read_reviews_for_publication(world.database, world.publication.publication_id)
    assert [row.reason_code for row in rows] == ["quote_too_long"]
    assert m3_counter("provenance_drop_count").value(reason="quote_too_long") == before + 1
    world.database.close()


def test_the_superseded_full_extraction_reply_is_refused(world: Any) -> None:
    """The old full-`Extraction` reply shape fails the new pin; code never re-reads a model id."""
    legacy = Extraction(
        profile_id="profile.m3.1",
        publication_id=world.publication.publication_id,
        items=[],
    )
    stage, sink = _stage(world, ScriptedChat(legacy))
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "typed_output_wrong_contract")
    assert sink.outcomes == ()


def test_the_same_reply_yields_a_byte_identical_record(world: Any) -> None:
    """Determinism: the same resolved values produce the same record, ids and provenance."""
    chat = ScriptedChat(_four_item_reply())
    stage, sink = _stage(world, chat)
    _run(world, stage)
    _run(world, stage)
    first, second = sink.outcomes
    assert first.extraction.model_dump_json() == second.extraction.model_dump_json()
    assert [item.value_id for item in first.extraction.items] == [
        item.value_id for item in second.extraction.items
    ]


def test_a_drop_writes_its_review_row(world: Any) -> None:
    chat = ScriptedChat(_reply(_model_item(sentence_id=CAPACITY_ID, value=200.0, unit="mAh/g")))
    stage, sink = _stage(world, chat)
    _run(world, stage)
    rows = read_reviews_for_publication(world.database, world.publication.publication_id)
    assert [row.reason_code for row in rows] == ["value_not_in_sentence"]
    assert rows[0].member_count == 1
    assert sink.latest.extraction.items == []


CONDITIONED = "The specific capacity is 150 mAh/g at 0.2 C."


def test_a_stated_condition_is_carried_onto_the_value(world_factory: Any, tmp_path: Any) -> None:
    """Ruling 2: a condition the sentence states persists on the value, not the empty default."""
    world = world_factory(tmp_path, {1: [CONDITIONED]})
    item = _model_item(
        sentence_id="s1",
        value=150.0,
        unit="mAh/g",
        conditions=[Condition(kind="rate", amount=0.2, unit="C")],
    )
    stage, sink = _stage(world, ScriptedChat(_reply(item)))
    row = _run(world, stage)
    assert (row.stage, row.state) == ("extract", "ok")
    value = sink.latest.extraction.items[0]
    assert [condition.model_dump() for condition in value.conditions] == [
        {"kind": "rate", "amount": 0.2, "unit": "C", "qualifier": None}
    ]
    world.database.close()


def test_an_unstated_condition_refuses_the_value(world: Any) -> None:
    """A condition the sentence does not state is a refused value, never a persisted wildcard."""
    item = _model_item(
        sentence_id=CAPACITY_ID,
        value=150.0,
        unit="mAh/g",
        conditions=[Condition(kind="rate", amount=0.2, unit="C")],
    )
    stage, sink = _stage(world, ScriptedChat(_reply(item)))
    _run(world, stage)
    assert sink.latest.extraction.items == []
    rows = read_reviews_for_publication(world.database, world.publication.publication_id)
    assert [row.reason_code for row in rows] == ["condition_not_in_sentence"]


def test_the_chat_receives_the_extraction_document_under_the_gate_pass(world: Any) -> None:
    item = _model_item(sentence_id=CAPACITY_ID, value=150.0, unit="mAh/g")
    chat = ScriptedChat(_reply(item))
    stage, _ = _stage(world, chat)
    _run(world, stage)
    role, prompt_id, granted = chat.calls[0]
    assert (role, prompt_id) == ("ingestion", EXTRACTION_PROMPT_ID)
    document = granted.payload[0]
    assert world.publication.publication_id in document
    assert "martes.prompt_input.extraction/1" in document
    assert CAPACITY in document


def test_a_typed_output_failure_is_a_failed_row(world: Any) -> None:
    chat = ScriptedChat(TypedOutputFailed("extraction", "typed_output_failed"))
    stage, sink = _stage(world, chat)
    row = _run(world, stage)
    assert (row.state, row.reason_code) == ("failed", "typed_output_failed")
    assert sink.outcomes == ()


def test_a_publication_without_a_body_is_a_failed_row(world: Any) -> None:
    item = _model_item(sentence_id=CAPACITY_ID, value=150.0, unit="mAh/g")
    chat = ScriptedChat(_reply(item))
    stage, _ = _stage(world, chat)
    row = _run(world, stage, world.publication.model_copy(update={"markdown_sha256": None}))
    assert (row.state, row.reason_code) == ("failed", "markdown_unavailable")


def test_the_stage_refuses_to_call_without_a_gate_pass(world: Any) -> None:
    item = _model_item(sentence_id=CAPACITY_ID, value=150.0, unit="mAh/g")
    chat = ScriptedChat(_reply(item))
    stage, _ = _stage(world, chat)
    with run_scope(RUN_ID):
        with pytest.raises(DocumentPassRefused) as caught:
            asyncio.run(stage.run(world.publication))
    assert caught.value.reason_code == "gate_pass_required"
    assert chat.calls == []


def test_a_document_row_refuses_a_gate_pass(world: Any) -> None:
    """F-D9 extended: the stage boundary reads the row and names the document-row refusal.

    Hardcoding ``gate_pass_required`` (or reverting to ``type(granted) is not GatePass``) would
    let this case refuse under the wrong code or stop refusing at all.
    """
    sha = "d" * 64
    document_id = document_id_for_sha256(sha)
    seeded = read_inbox_job(world.database, world.publication.inbox_job_id)
    assert seeded is not None
    row = InboxJob(
        job_id="inbox:run1:9",
        doi=None,
        doi_verified_by=None,
        resolver=None,
        oa_status=None,
        license=None,
        oa_location=None,
        document_origin=DocumentOrigin(
            kind="synthetic",
            document_id=document_id,
            statement=SYNTHETIC_DOCUMENT_STATEMENT,
            authored_by="operator-1",
        ),
        location_query_stripped=False,
        sha256=sha,
        byte_length=1,
        digest_source="operator_local",
        fetch_run_id=seeded.fetch_run_id,
        evidence_id="ev-document-s88",
        created_at="2026-12-07T00:00:00Z",
        contract_version="martes.inbox/2",
    )
    insert_inbox_job(world.database, row)
    publication = world.publication.model_copy(
        update={
            "publication_id": publication_id_for_document(document_id),
            "doi": None,
            "inbox_job_id": row.job_id,
        }
    )
    item = _model_item(sentence_id=CAPACITY_ID, value=150.0, unit="mAh/g")
    chat = ScriptedChat(_reply(item))
    stage, _ = _stage(world, chat)
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            with pytest.raises(DocumentPassRefused) as caught:
                asyncio.run(stage.run(publication))
    assert caught.value.reason_code == "document_pass_required"
    assert chat.calls == []


def test_a_re_run_writes_no_second_review_row(world: Any) -> None:
    chat = ScriptedChat(_reply(_model_item(sentence_id=CAPACITY_ID, value=200.0, unit="mAh/g")))
    stage, _ = _stage(world, chat)
    _run(world, stage)
    _run(world, stage)
    rows = read_reviews_for_publication(world.database, world.publication.publication_id)
    assert len(rows) == 1
