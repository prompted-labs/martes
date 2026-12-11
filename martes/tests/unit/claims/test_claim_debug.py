"""The opt-in claim-lane dump (S9e, S9j): off by default, text-free, path-bounded when on.

The stage runs over the real fixture body, sidecar, CAS and database; only the model replies are
scripted. With ``MARTES_CLAIM_DEBUG_PATH`` set, one JSON line per claim records the verification
outcome and the limb that decided it (S9e), and one line per claimify run plus one per-publication
summary records the selection/disambiguation/decomposition counts and closed codes (S9j). With the
variable unset, nothing is written and the run is unchanged.

Mutation: remove the ``record_claim_debug`` call → the per-claim test reads no claim line → red.
Remove the ``record_claimify_run`` call → the empty-selection, empty-decomposition and
validation-failure tests read no run record → red. Remove a ``path is None`` guard → the unset test
crashes on ``None.open`` → red.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest

from martes.claims.debug import CLAIM_DEBUG_ENV, claim_debug_path, record_claim_debug
from martes.claims.sentences import claim_candidates
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
    ClaimsStage,
    InMemoryClaimSink,
)
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceReply
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.egress import pass_scope
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.parse.worker import sentence_hash

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
RUN_ID = "claimsdebug"
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
# The closed codes the scripted replies and the stage's claim validation can produce here.
SELECTION_DROP = "no_property_value"
VALIDATION_DROP = "claim_sentence_not_resolved"
_CLOSED_CODES = {"claimify_run", "publication_summary", SELECTION_DROP, VALIDATION_DROP}

SELECT = CLAIMIFY_SELECT_PROMPT_ID
DISAMBIGUATE = CLAIMIFY_DISAMBIGUATE_PROMPT_ID
DECOMPOSE = CLAIMIFY_DECOMPOSE_PROMPT_ID
VERSIONS = {SELECT: "0.1.0", DISAMBIGUATE: "0.1.0", DECOMPOSE: "0.2.0"}

# The exact field set the dump line carries: identifiers, value/unit, decisions — never source text.
EXPECTED_FIELDS = {
    "publication_id",
    "claim_id",
    "property_id",
    "material_mention",
    "value",
    "unit",
    "page",
    "sentence_hash",
    "outcome",
    "reason",
    # The table-scope sentences the verifier read (V14r-C'), as 64-hex hashes or ``null``. The
    # declared check-asset extension: two text-free keys, never a weakening.
    "column_header_sentence_hash",
    "row_label_sentence_hash",
}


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


def _candidates(world: Any) -> list[Any]:
    body = world.store.get(world.publication.markdown_sha256)
    return list(claim_candidates(body, world.sidecar))


def _sentence(world: Any, text: str) -> Any:
    for candidate in _candidates(world):
        if candidate.sentence.text == text:
            return candidate.sentence
    raise AssertionError("the fixture body does not carry this sentence")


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


def _replies(world: Any) -> dict[str, Any]:
    """Select only the capacity sentence, then assert a value it does not state (140 vs 150)."""
    candidates = _candidates(world)
    kept = {sentence_hash(CAPACITY)}
    selection = _selection(
        [
            (
                c.sentence.sentence_hash,
                None if c.sentence.sentence_hash in kept else "no_property_value",
            )
            for c in candidates
        ]
    )
    sentence = _sentence(world, CAPACITY)
    disambiguation = _selection([(sentence.sentence_hash, None)])
    decomposition = ClaimSet(
        publication_id=PUBLICATION_ID,
        claims=[
            Claim(
                claim_id="clm_" + "0" * 32,
                publication_id=PUBLICATION_ID,
                doi=DOI,
                document_id=None,
                material_mention="LiFePO4",
                material_key=None,
                material_entity_id=None,
                property_id="specific_capacity",
                value=140.0,
                unit="mAh/g",
                statement="LiFePO4 states 140 mAh/g.",
                source=ClaimSource(
                    sentence_hash=sentence.sentence_hash,
                    span_id="spn_" + "0" * 32,
                    page=sentence.page,
                    section=sentence.section,
                    origin=sentence.origin,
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
    )
    return {SELECT: selection, DISAMBIGUATE: disambiguation, DECOMPOSE: decomposition}


def _run(world: Any, replies: dict[str, Any]) -> None:
    stage = ClaimsStage(
        chat=_Chat(replies),
        database=world.database,
        store=world.store,
        extraction=world.extraction,
        sink=InMemoryClaimSink(),
    )
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            row = asyncio.run(stage.run(world.publication))
    assert row.state == "ok"


def _records(dump_path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in dump_path.read_text(encoding="utf-8").splitlines()]


def _record(dump_path: Path, kind: str) -> dict[str, Any]:
    for record in _records(dump_path):
        if record.get("record") == kind:
            return record
    raise AssertionError(f"no {kind!r} record was written")


def _claim(sentence: Any) -> Claim:
    """A valid decomposition claim citing ``sentence``; every code-owned field is overwritten."""
    return Claim(
        claim_id="clm_" + "0" * 32,
        publication_id=PUBLICATION_ID,
        doi=DOI,
        document_id=None,
        material_mention="LiFePO4",
        material_key=None,
        material_entity_id=None,
        property_id="specific_capacity",
        value=150.0,
        unit="mAh/g",
        statement="LiFePO4 states 150 mAh/g.",
        source=ClaimSource(
            sentence_hash=sentence.sentence_hash,
            span_id="spn_" + "0" * 32,
            page=sentence.page,
            section=sentence.section,
            origin=sentence.origin,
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


def _assert_text_free(value: Any) -> None:
    """Every string value is an id, a 64-hex hash or a closed code — never paper text."""
    if isinstance(value, str):
        allowed = (
            value == PUBLICATION_ID
            or re.fullmatch(r"[0-9a-f]{64}", value) is not None
            or value in _CLOSED_CODES
        )
        assert allowed, value
    elif isinstance(value, dict):
        for item in value.values():
            _assert_text_free(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_text_free(item)


def test_the_dump_writes_one_text_free_line_per_claim(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_dir = tmp_path / "dump"
    dump_dir.mkdir()
    dump_path = dump_dir / "claims.jsonl"
    monkeypatch.setenv(CLAIM_DEBUG_ENV, str(dump_path))

    _run(world, _replies(world))

    # The file mixes per-claim lines (S9e) with the run and summary lines (S9j); a claim line is
    # the only kind that carries ``claim_id``.
    claim_lines = [record for record in _records(dump_path) if "claim_id" in record]
    assert len(claim_lines) == 1
    record = claim_lines[0]
    assert set(record) == EXPECTED_FIELDS
    assert record["publication_id"] == PUBLICATION_ID
    assert record["claim_id"].startswith("clm_")
    assert record["property_id"] == "specific_capacity"
    assert record["material_mention"] == "LiFePO4"
    assert record["value"] == 140.0
    assert record["unit"] == "mAh/g"
    assert record["page"] == 1
    assert record["sentence_hash"] == sentence_hash(CAPACITY)
    assert record["outcome"] == "contradicted"
    assert record["reason"] == "value_contradicted"

    # The fixture body has no table geometry, so neither scope side resolves; the fields exist and
    # are ``null`` — never text and never a fabricated hash.
    for field in ("column_header_sentence_hash", "row_label_sentence_hash"):
        value = record[field]
        assert value is None or re.fullmatch(r"[0-9a-f]{64}", value) is not None
    assert record["column_header_sentence_hash"] is None
    assert record["row_label_sentence_hash"] is None

    # No paper text: the source sentence never appears in the dump.
    assert CAPACITY not in dump_path.read_text(encoding="utf-8")
    # Path-bounded: the only file written is the one the variable named.
    assert [p.name for p in dump_dir.iterdir()] == ["claims.jsonl"]


@pytest.mark.parametrize("value", [None, ""])
def test_the_dump_is_absent_when_the_variable_is_unset_or_empty(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    if value is None:
        monkeypatch.delenv(CLAIM_DEBUG_ENV, raising=False)
    else:
        monkeypatch.setenv(CLAIM_DEBUG_ENV, value)
    dump_path = tmp_path / "unset_dump.jsonl"

    _run(world, _replies(world))

    assert claim_debug_path() is None
    assert not dump_path.exists()


def test_an_empty_selection_is_visible_in_the_run_record(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "empty_selection.jsonl"
    monkeypatch.setenv(CLAIM_DEBUG_ENV, str(dump_path))
    candidates = _candidates(world)
    selection = _selection(
        [(c.sentence.sentence_hash, SELECTION_DROP) for c in candidates],
    )

    _run(world, {SELECT: selection})

    record = _record(dump_path, "claimify_run")
    assert record["sentences_in_body"] == len(candidates)
    assert record["selection_calls"] == 1
    assert record["selected_sentence_hashes"] == []
    assert {entry["reason_code"] for entry in record["dropped_at_selection"]} == {SELECTION_DROP}
    assert {entry["sentence_hash"] for entry in record["dropped_at_selection"]} == {
        c.sentence.sentence_hash for c in candidates
    }
    assert record["disambiguation_calls"] == 0
    assert record["resolved_sentence_hashes"] == []
    assert record["decomposition_input_count"] == 0
    assert record["claims_parsed"] == 0
    assert record["claims_dropped_by_validation"] == {}
    assert record["claims_reaching_verification"] == 0
    _assert_text_free(record)


def test_an_empty_decomposition_is_visible_in_the_run_record(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "empty_decomposition.jsonl"
    monkeypatch.setenv(CLAIM_DEBUG_ENV, str(dump_path))
    candidates = _candidates(world)
    kept = {sentence_hash(CAPACITY)}
    selection = _selection(
        [
            (c.sentence.sentence_hash, None if c.sentence.sentence_hash in kept else SELECTION_DROP)
            for c in candidates
        ],
    )
    disambiguation = _selection([(sentence_hash(CAPACITY), None)])
    decomposition = ClaimSet(publication_id=PUBLICATION_ID, claims=[])

    _run(world, {SELECT: selection, DISAMBIGUATE: disambiguation, DECOMPOSE: decomposition})

    record = _record(dump_path, "claimify_run")
    # Selection and disambiguation kept one sentence, so the empty reply is the distinguishing fact.
    assert record["selection_calls"] == 1
    assert record["selected_sentence_hashes"] == [sentence_hash(CAPACITY)]
    assert record["disambiguation_calls"] == 1
    assert record["resolved_sentence_hashes"] == [sentence_hash(CAPACITY)]
    assert record["decomposition_input_count"] == 1
    assert record["claims_parsed"] == 0
    assert record["claims_dropped_by_validation"] == {}
    assert record["claims_reaching_verification"] == 0
    _assert_text_free(record)


def test_a_claim_dropped_by_validation_is_visible_in_the_run_record(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "validation_failure.jsonl"
    monkeypatch.setenv(CLAIM_DEBUG_ENV, str(dump_path))
    candidates = _candidates(world)
    kept = {sentence_hash(CAPACITY)}
    selection = _selection(
        [
            (c.sentence.sentence_hash, None if c.sentence.sentence_hash in kept else SELECTION_DROP)
            for c in candidates
        ],
    )
    disambiguation = _selection([(sentence_hash(CAPACITY), None)])
    # The reply cites a body sentence selection kept out, so code drops it with a closed code.
    decomposition = ClaimSet(
        publication_id=PUBLICATION_ID, claims=[_claim(_sentence(world, VOLTAGE))]
    )

    _run(world, {SELECT: selection, DISAMBIGUATE: disambiguation, DECOMPOSE: decomposition})

    record = _record(dump_path, "claimify_run")
    assert record["claims_parsed"] == 1
    assert record["claims_dropped_by_validation"] == {VALIDATION_DROP: 1}
    assert record["claims_reaching_verification"] == 0
    _assert_text_free(record)


def test_a_per_publication_summary_line_is_written(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "summary.jsonl"
    monkeypatch.setenv(CLAIM_DEBUG_ENV, str(dump_path))

    _run(world, _replies(world))

    summary = _record(dump_path, "publication_summary")
    assert summary["publication_id"] == PUBLICATION_ID
    assert summary["sentences"] == 5
    assert summary["selected"] == 1
    assert summary["disambiguated"] == 1
    assert summary["claims"] == 1
    assert summary["verified"] + summary["contradicted"] + summary["unverifiable"] == 1
    _assert_text_free(summary)


def test_a_claim_record_carries_the_scope_sentence_hashes(tmp_path: Path) -> None:
    """The two scope fields serialise the 64-hex sentences the verifier read (V14r-C')."""
    dump_path = tmp_path / "scope.jsonl"
    column_header = "a" * 64
    row_label = "b" * 64
    record_claim_debug(
        dump_path,
        publication_id=PUBLICATION_ID,
        claim_id="clm_" + "1" * 32,
        property_id="specific_capacity",
        material_mention="LiFePO4",
        value=150.0,
        unit="mAh/g",
        page=1,
        sentence_hash=sentence_hash(CAPACITY),
        outcome="verified",
        reason="verified",
        column_header_sentence_hash=column_header,
        row_label_sentence_hash=row_label,
    )
    line = json.loads(dump_path.read_text(encoding="utf-8").strip())
    assert set(line) == EXPECTED_FIELDS
    assert line["column_header_sentence_hash"] == column_header
    assert line["row_label_sentence_hash"] == row_label
