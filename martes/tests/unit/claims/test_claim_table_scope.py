"""The claims-lane table scope: the cited cell's header and row label widen two limbs (V14r-C').

The synthetic table uses **invented generic labels only** (never corpus text). The claim cites the
data cell, whose own sentence states neither the property nor the material: the property lives in
the column header and the material in the row label, exactly the shape the paper-2 drop-set shows.

* Red on the old code (no geometry): the property limb fails ``property_surface_mismatch``.
* Green on the new: ``verified`` and ``claim_publishability -> (True, None)``.
* Red-on-remove: an empty ``ClaimContext.table_geometry`` returns the pre-fix outcome.

Value, unit and condition stay on the cited sentence. The negative guards are a header that does
not declare the property, a row label that does not state the material and the sentence, a
non-table sentence that is unchanged, and a cell that states its own tuple (the union is not a
replacement). No model call is made; the stage test scripts only the three replies.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import pytest

from martes.claims.debug import CLAIM_DEBUG_ENV
from martes.claims.sentences import claim_candidates
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
    ClaimsStage,
    InMemoryClaimSink,
)
from martes.claims.verification import (
    ClaimContext,
    _material_check,
    claim_publishability,
    claim_table_scope,
    verify_claim_detail,
)
from martes.contracts import ExtractionReply
from martes.contracts._types import Condition
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceReply
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.contracts.extraction import Extraction
from martes.contracts.extraction_reply import ReplyItem
from martes.egress import pass_scope
from martes.entity.key import ResolvedMaterial, resolve_mention
from martes.extraction.debug import EXTRACTION_DEBUG_ENV
from martes.extraction.passages import Sentence
from martes.extraction.provenance import sentences_index
from martes.extraction.stage import ExtractionStage, InMemoryExtractionSink
from martes.extraction.table import TableScope, derive_table_geometry
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.parse.worker import sentence_hash

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
RUN_ID = "claimscope"

# Invented generic table labels: one declaring header, one non-declaring sibling, two data cells
# with a registry unit and no property word, and two distinct row labels that resolve a material.
TABLE_HEADER = "Specific capacity (column header)"
TABLE_HEADER_SIBLING = "Other column (column header)"
TABLE_CELL_A = "42 mAh/g"
TABLE_CELL_B = "57 mAh/g"
TABLE_ROW_A = "Fe2O3"
TABLE_ROW_B = "MnO2"
TABLE_ROLES = ("header", "header_sibling", "cell_a", "cell_b", "row_a", "row_b")

# A grid: the declaring header sits above both cells in the same narrow x-band; each row label is
# directly left of its cell in the same y-band; every span is single-line and participates.
_BBOXES: tuple[tuple[float, float, float, float], ...] = (
    (50.0, 100.0, 150.0, 110.0),
    (200.0, 100.0, 300.0, 110.0),
    (60.0, 130.0, 90.0, 140.0),
    (60.0, 160.0, 90.0, 170.0),
    (10.0, 130.0, 45.0, 140.0),
    (10.0, 160.0, 45.0, 170.0),
)

SELECT = CLAIMIFY_SELECT_PROMPT_ID
DISAMBIGUATE = CLAIMIFY_DISAMBIGUATE_PROMPT_ID
DECOMPOSE = CLAIMIFY_DECOMPOSE_PROMPT_ID
VERSIONS = {SELECT: "0.1.0", DISAMBIGUATE: "0.1.0", DECOMPOSE: "0.2.0"}


class _Chat:
    """The ingestion call site's collaborator: one scripted reply per prompt id."""

    def __init__(self, replies: dict[str, Any]) -> None:
        self._replies = replies

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        return ChatResult(
            output=self._replies[prompt_id],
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


def _table_world(
    world_factory: Any,
    root: Any,
    *,
    header_text: str = TABLE_HEADER,
    cell_a_text: str = TABLE_CELL_A,
    row_a_text: str = TABLE_ROW_A,
) -> Any:
    """A one-page table world with the same grid; only the named cell text may vary."""
    lines = {
        1: [header_text, TABLE_HEADER_SIBLING, cell_a_text, TABLE_CELL_B, row_a_text, TABLE_ROW_B]
    }
    extraction = Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[])
    return world_factory(root, lines, extraction=extraction, bboxes=_BBOXES)


def _prose_world(world_factory: Any, root: Any, text: str) -> Any:
    extraction = Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[])
    return world_factory(root, {1: [text]}, extraction=extraction)


# A headerless two-row grid: a left label and its cell per row, and nothing above the first row.
# The label supplies each cell's same-baseline, different-column sibling; the second row supplies
# the column sibling each cell needs to participate. No column header resolves.
_HEADERLESS_BBOXES: tuple[tuple[float, float, float, float], ...] = (
    (10.0, 130.0, 45.0, 140.0),
    (60.0, 130.0, 90.0, 140.0),
    (10.0, 160.0, 45.0, 170.0),
    (60.0, 160.0, 90.0, 170.0),
)
_HEADERLESS_ROLES = ("row_a", "cell_a", "row_b", "cell_b")

# A headerless, label-free grid: each cell's right-hand annotation is its baseline sibling and the
# other row is its column sibling, so both cells participate but neither has a left label.
_UNLABELLED_BBOXES: tuple[tuple[float, float, float, float], ...] = (
    (60.0, 130.0, 90.0, 140.0),
    (100.0, 130.0, 130.0, 140.0),
    (60.0, 160.0, 90.0, 170.0),
    (100.0, 160.0, 130.0, 170.0),
)


def _headerless_world(world_factory: Any, root: Any, *, cell_text: str, row_text: str) -> Any:
    lines = {1: [row_text, cell_text, TABLE_ROW_B, TABLE_CELL_B]}
    extraction = Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[])
    return world_factory(root, lines, extraction=extraction, bboxes=_HEADERLESS_BBOXES)


def _unlabelled_world(world_factory: Any, root: Any, *, cell_text: str) -> Any:
    lines = {1: [cell_text, "note a", TABLE_CELL_B, "note b"]}
    extraction = Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=[])
    return world_factory(root, lines, extraction=extraction, bboxes=_UNLABELLED_BBOXES)


def _roles(world: Any, order: tuple[str, ...]) -> dict[str, Sentence]:
    return {
        role: candidate.sentence for role, candidate in zip(order, _candidates(world), strict=True)
    }


def _body(world: Any) -> bytes:
    body: bytes = world.store.get(world.publication.markdown_sha256)
    return body


def _candidates(world: Any) -> list[Any]:
    return list(claim_candidates(_body(world), world.sidecar))


def _by_role(world: Any) -> dict[str, Sentence]:
    return {
        role: candidate.sentence
        for role, candidate in zip(TABLE_ROLES, _candidates(world), strict=True)
    }


def _context(world: Any, *, with_geometry: bool) -> ClaimContext:
    sentences = [candidate.sentence for candidate in _candidates(world)]
    geometry = derive_table_geometry(sentences, world.sidecar) if with_geometry else None
    return ClaimContext(
        publication=world.publication,
        sidecar=world.sidecar,
        sentences=sentences_index(sentences),
        profile=world.profile,
        extraction=world.extraction,
        database=world.database,
        **({} if geometry is None else {"table_geometry": geometry}),
    )


def _identity(mention: str) -> tuple[str, str]:
    resolution = resolve_mention(mention)
    assert isinstance(resolution, ResolvedMaterial)
    return resolution.material_key, resolution.entity_id


def _claim(sentence: Sentence, **over: Any) -> Claim:
    mention = over.get("material_mention", TABLE_ROW_A)
    key, entity_id = _identity(mention)
    values: dict[str, Any] = {
        "claim_id": "clm_" + "1" * 32,
        "publication_id": PUBLICATION_ID,
        "doi": DOI,
        "material_mention": mention,
        "material_key": key,
        "material_entity_id": entity_id,
        "property_id": "specific_capacity",
        "value": 42.0,
        "unit": "mAh/g",
        "statement": "Synthetic table cell claim.",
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


def _stamped(claim: Claim, outcome: str) -> Claim:
    return Claim.model_validate({**claim.model_dump(), "verification": outcome})


# ---- red on the old code / green on the new -------------------------------------------------


@pytest.mark.parametrize(
    ("cell_role", "value", "mention"),
    [("cell_a", 42.0, TABLE_ROW_A), ("cell_b", 57.0, TABLE_ROW_B)],
)
def test_the_cited_cell_verifies_through_its_scope_and_publishes(
    world_factory: Any, tmp_path: Any, cell_role: str, value: float, mention: str
) -> None:
    world = _table_world(world_factory, tmp_path)
    roles = _by_role(world)
    claim = _claim(roles[cell_role], value=value, material_mention=mention)

    without = _context(world, with_geometry=False)
    outcome, reason = verify_claim_detail(claim, without)
    assert (outcome, reason) == ("unverifiable", "property_surface_mismatch")
    assert claim_publishability(_stamped(claim, outcome), without) == (False, None)

    with_scope = _context(world, with_geometry=True)
    assert verify_claim_detail(claim, with_scope) == ("verified", "verified")
    assert claim_publishability(_stamped(claim, "verified"), with_scope) == (True, None)


def test_red_on_remove_returns_the_pre_fix_outcome(world_factory: Any, tmp_path: Any) -> None:
    """An empty ``table_geometry`` (the wiring removed) is exactly the old behaviour."""
    world = _table_world(world_factory, tmp_path)
    claim = _claim(_by_role(world)["cell_a"], value=42.0)
    assert verify_claim_detail(claim, _context(world, with_geometry=False)) == (
        "unverifiable",
        "property_surface_mismatch",
    )


# ---- negative guards -------------------------------------------------------------------------


def test_a_header_that_does_not_declare_the_property_stays_fail_closed(
    world_factory: Any, tmp_path: Any
) -> None:
    world = _table_world(world_factory, tmp_path, header_text=TABLE_HEADER_SIBLING)
    claim = _claim(_by_role(world)["cell_a"], value=42.0)
    outcome, reason = verify_claim_detail(claim, _context(world, with_geometry=True))
    assert (outcome, reason) == ("unverifiable", "property_surface_mismatch")
    assert claim_publishability(_stamped(claim, outcome), _context(world, with_geometry=True)) == (
        False,
        None,
    )


def test_a_row_label_that_does_not_state_the_material_stays_fail_closed(
    world_factory: Any, tmp_path: Any
) -> None:
    """The cell's row label names another material; neither it nor the cell states the claim's."""
    world = _table_world(world_factory, tmp_path)
    claim = _claim(_by_role(world)["cell_a"], value=42.0, material_mention=TABLE_ROW_B)
    assert verify_claim_detail(claim, _context(world, with_geometry=True)) == (
        "unverifiable",
        "material_not_stated",
    )


def test_a_non_table_sentence_is_unchanged(world_factory: Any, tmp_path: Any) -> None:
    """A table-free page yields no scope, so the cited sentence alone decides, as at HEAD."""
    world = _prose_world(world_factory, tmp_path, "The specific capacity of Fe2O3 is 42 mAh/g.")
    geometry = derive_table_geometry([c.sentence for c in _candidates(world)], world.sidecar)
    assert dict(geometry) == {}
    claim = _claim(_candidates(world)[0].sentence, value=42.0)
    assert verify_claim_detail(claim, _context(world, with_geometry=True)) == (
        "verified",
        "verified",
    )


def test_a_cell_stating_its_own_tuple_is_unchanged(world_factory: Any, tmp_path: Any) -> None:
    """The cited sentence stays authoritative: a self-stating cell verifies even where its row
    label names a different material (the union is not a replacement)."""
    world = _table_world(
        world_factory,
        tmp_path,
        cell_a_text="Specific capacity of Fe2O3 is 42 mAh/g.",
        row_a_text=TABLE_ROW_B,
    )
    claim = _claim(_by_role(world)["cell_a"], value=42.0, material_mention=TABLE_ROW_A)
    assert verify_claim_detail(claim, _context(world, with_geometry=True)) == (
        "verified",
        "verified",
    )


def test_an_empty_or_blank_mention_supplies_no_sentence_route() -> None:
    """The vacuity pin: no non-empty mention means no (3b) route; the row side fails closed."""
    assert _material_check("", "42 mAh/g") is None
    assert _material_check("   ", "42 mAh/g") is None
    stated = _material_check(TABLE_ROW_A, TABLE_ROW_A)
    assert stated is not None and stated() is True


# ---- header-unresolved parity (V14t F-1/F-5; the lens's E16/E17 and P13 shapes) ---------------


def test_a_headerless_cell_reads_its_own_row_label(world_factory: Any, tmp_path: Any) -> None:
    """E16/P7: no header above; the cell states the property and its own row label the material.

    The claim gate must admit on the row side alone, exactly as the extraction lane's
    ``row_scope_text`` does — the header side is not an admission gate.
    """
    world = _headerless_world(
        world_factory, tmp_path, cell_text="Specific capacity 42 mAh/g", row_text=TABLE_ROW_A
    )
    roles = _roles(world, _HEADERLESS_ROLES)
    claim = _claim(roles["cell_a"], value=42.0, material_mention=TABLE_ROW_A)
    context = _context(world, with_geometry=True)

    scope = claim_table_scope(claim, context)
    assert isinstance(scope, TableScope)
    assert scope.header_code == "no_header_above" and scope.column_header is None
    assert scope.row_code is None and scope.row_label is not None
    assert verify_claim_detail(claim, context) == ("verified", "verified")


def test_a_non_declaring_header_does_not_gate_the_row_label(
    world_factory: Any, tmp_path: Any
) -> None:
    """E17/P8: a header resolves as a band but declares no property; the row label still admits."""
    world = _table_world(
        world_factory,
        tmp_path,
        header_text=TABLE_HEADER_SIBLING,
        cell_a_text="Specific capacity 42 mAh/g",
    )
    claim = _claim(_by_role(world)["cell_a"], value=42.0, material_mention=TABLE_ROW_A)
    context = _context(world, with_geometry=True)

    scope = claim_table_scope(claim, context)
    assert isinstance(scope, TableScope)
    assert scope.header_code == "no_header_above" and scope.column_header is None
    assert verify_claim_detail(claim, context) == ("verified", "verified")


def test_a_condition_in_the_own_row_label_passes_without_a_header(
    world_factory: Any, tmp_path: Any
) -> None:
    """P13: headerless, the condition lives only in the cell's own row label; the gate admits it."""
    world = _headerless_world(
        world_factory,
        tmp_path,
        cell_text="Specific capacity 42 mAh/g",
        row_text="Fe2O3 at 0.2 C",
    )
    claim = _claim(
        _roles(world, _HEADERLESS_ROLES)["cell_a"],
        value=42.0,
        material_mention=TABLE_ROW_A,
        conditions=[Condition(kind="rate", amount=0.2, unit="C")],
    )
    assert verify_claim_detail(claim, _context(world, with_geometry=True)) == (
        "verified",
        "verified",
    )


def test_a_headerless_cell_with_no_row_label_still_withholds(
    world_factory: Any, tmp_path: Any
) -> None:
    """The negative: row-side admission does not fire without the cell's own resolved label."""
    world = _unlabelled_world(world_factory, tmp_path, cell_text="Specific capacity 42 mAh/g")
    claim = _claim(
        _roles(world, ("cell_a", "note_a", "cell_b", "note_b"))["cell_a"],
        value=42.0,
        material_mention=TABLE_ROW_A,
    )
    context = _context(world, with_geometry=True)
    assert claim_table_scope(claim, context) is None
    assert verify_claim_detail(claim, context) == ("unverifiable", "material_not_stated")


# ---- the evidence carrier -------------------------------------------------------------------


def test_the_scope_hashes_resolve_and_are_within_the_cited_sentences_scope(
    world_factory: Any, tmp_path: Any
) -> None:
    world = _table_world(world_factory, tmp_path)
    context = _context(world, with_geometry=True)
    roles = _by_role(world)
    scope = claim_table_scope(_claim(roles["cell_a"], value=42.0), context)
    assert isinstance(scope, TableScope)
    assert scope.column_header is not None and scope.row_label is not None
    assert re.fullmatch(r"[0-9a-f]{64}", scope.column_header.sentence_hash)
    assert re.fullmatch(r"[0-9a-f]{64}", scope.row_label.sentence_hash)
    assert scope.column_header.sentence_hash == sentence_hash(TABLE_HEADER)
    assert scope.row_label.sentence_hash == sentence_hash(TABLE_ROW_A)

    geometry = context.table_geometry[roles["cell_a"].span_id]
    assert scope.column_header in {sentence for band in geometry.header_rows for sentence in band}
    assert scope.row_label is geometry.row_label


# ---- the stage wiring end to end ------------------------------------------------------------


def test_the_stage_derives_the_scope_once_and_records_its_hashes(
    world_factory: Any, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _table_world(world_factory, tmp_path)
    dump_path = tmp_path / "scope.jsonl"
    monkeypatch.setenv(CLAIM_DEBUG_ENV, str(dump_path))

    calls: list[int] = []

    def spy(sentences: Any, sidecar: Any) -> Any:
        calls.append(len(list(sentences)))
        return derive_table_geometry(sentences, sidecar)

    # Patch the stage module's imported name (the reference its ``_finish`` calls) with the string
    # form so this stays a test-only double, not an annotation the module must export.
    monkeypatch.setattr("martes.claims.stage.derive_table_geometry", spy)

    roles = _by_role(world)
    cell = roles["cell_a"]
    candidates = _candidates(world)
    replies = {
        SELECT: _selection(
            [
                (
                    candidate.sentence.sentence_hash,
                    None
                    if candidate.sentence.sentence_hash == cell.sentence_hash
                    else "no_property_value",
                )
                for candidate in candidates
            ]
        ),
        DISAMBIGUATE: _selection([(cell.sentence_hash, None)]),
        DECOMPOSE: ClaimSet(
            publication_id=PUBLICATION_ID,
            claims=[
                Claim(
                    claim_id="clm_" + "2" * 32,
                    publication_id=PUBLICATION_ID,
                    doi=DOI,
                    document_id=None,
                    material_mention=TABLE_ROW_A,
                    material_key=None,
                    material_entity_id=None,
                    property_id="specific_capacity",
                    value=42.0,
                    unit="mAh/g",
                    statement="Synthetic table cell claim.",
                    source=ClaimSource(
                        sentence_hash=cell.sentence_hash,
                        span_id="spn_" + "0" * 32,
                        page=cell.page,
                        section=cell.section,
                        origin=cell.origin,
                    ),
                    decomposition_index=0,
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
            ],
        ),
    }
    sink = InMemoryClaimSink()
    stage = ClaimsStage(
        chat=_Chat(replies),
        database=world.database,
        store=world.store,
        extraction=world.extraction,
        sink=sink,
    )
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            row = asyncio.run(stage.run(world.publication))

    assert row.state == "ok"
    # One derivation per publication, over the full indexed sentence set.
    assert calls == [len(candidates)]
    outcome = sink.latest
    assert outcome.counts.verified == 1
    assert len(outcome.publishable) == 1

    claim_lines = [r for r in _records(dump_path) if "claim_id" in r]
    assert len(claim_lines) == 1
    line = claim_lines[0]
    assert line["column_header_sentence_hash"] == sentence_hash(TABLE_HEADER)
    assert line["row_label_sentence_hash"] == sentence_hash(TABLE_ROW_A)
    assert line["outcome"] == "verified"


# ---- cross-lane behavioural parity (V14t F-5) ------------------------------------------------


class _ExtractionChat:
    """One scripted ``martes.extraction_reply/1`` for the extraction seam."""

    def __init__(self, reply: ExtractionReply) -> None:
        self._reply = reply

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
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


def test_a_row_label_condition_passes_extraction_and_the_claim_gate(
    world_factory: Any, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-5: the same row-label-supplied condition is asserted at extraction and verified here.

    The cited cell states the value and unit but neither the material nor the condition; both are
    supplied by the cell's own resolved row label. The extraction lane and the claim gate must
    agree — reverting either operand independently reddens this test (see the step evidence).
    """
    world = _table_world(world_factory, tmp_path, row_a_text="Fe2O3 at 0.2 C")
    roles = _by_role(world)
    condition = Condition(kind="rate", amount=0.2, unit="C")
    dump_path = tmp_path / "extract_scope.jsonl"
    monkeypatch.setenv(EXTRACTION_DEBUG_ENV, str(dump_path))

    reply = ExtractionReply(
        input="martes.prompt_input.extraction/1",
        profile_id="profile.m3.1",
        publication_id=PUBLICATION_ID,
        items=[
            ReplyItem(
                sentence_id="s3",
                property_id="specific_capacity",
                value=42.0,
                unit="mAh/g",
                conditions=[condition],
                confidence="high",
                material_mention=TABLE_ROW_A,
            )
        ],
    )
    sink = InMemoryExtractionSink()
    stage = ExtractionStage(
        chat=_ExtractionChat(reply),
        database=world.database,
        store=world.store,
        sink=sink,
    )
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            row = asyncio.run(stage.run(world.publication))
    assert (row.stage, row.state, row.reason_code) == ("extract", "ok", None)
    assert [item.disposition for item in sink.latest.extraction.items] == ["asserted"]

    claim = _claim(roles["cell_a"], value=42.0, conditions=[condition])
    assert verify_claim_detail(claim, _context(world, with_geometry=True)) == (
        "verified",
        "verified",
    )

    # F-3: the supplying sentence is the already-persisted row-label hash, with a null row code.
    (line,) = [item for item in _records(dump_path) if "disposition" in item]
    assert line["disposition"] == "asserted"
    assert line["row_code"] is None
    assert line["row_label_sentence_hash"] == sentence_hash("Fe2O3 at 0.2 C")


# ---- scripted-reply helpers -----------------------------------------------------------------


def _selection(entries: list[tuple[str, str | None]]) -> ClaimSelectionReply:
    return ClaimSelectionReply(
        items=[
            SentenceReply(
                id=f"s{index}",
                decision="dropped" if reason is not None else "selected",
                reason_code=reason,
            )
            for index, (_hash, reason) in enumerate(entries, start=1)
        ]
    )


def _records(dump_path: Any) -> list[dict[str, Any]]:
    return [json.loads(line) for line in dump_path.read_text(encoding="utf-8").splitlines()]
