"""The opt-in, text-free extraction carrier (V14r-C).

The dump is off unless ``MARTES_EXTRACTION_DEBUG_PATH`` names a file. When on, ``_reconcile`` writes
exactly one JSON line per reply item, keyed by ``value_id``, with exactly the ten pinned fields and
no source text. These tests pin the off-by-default byte-identical path, the field set, the text-free
shape and the recorded scope's ``⊆``-check against the shipped derivation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from martes.contracts import ExtractionReply
from martes.contracts.extraction_reply import ReplyItem
from martes.extraction.debug import (
    EXTRACTION_DEBUG_ENV,
    extraction_debug_path,
    record_item_disposition,
)
from martes.extraction.stage import ExtractionStage
from martes.extraction.table import derive_table_geometry, resolve_table_scope
from martes.llm import ChatResult

PROFILE_ID = "profile.m3.1"
FIELDS = {
    "publication_id",
    "value_id",
    "property_id",
    "span_id",
    "sentence_hash",
    "disposition",
    "column_header_sentence_hash",
    "row_label_sentence_hash",
    "header_code",
    "row_code",
}

_DEFAULT_RECORD: dict[str, Any] = {
    "publication_id": "pub_" + "a" * 32,
    "value_id": "val_" + "b" * 32,
    "property_id": "specific_capacity",
    "span_id": "spn_" + "c" * 32,
    "sentence_hash": "d" * 64,
    "disposition": "asserted",
    "column_header_sentence_hash": None,
    "row_label_sentence_hash": None,
    "header_code": None,
    "row_code": "no_row_label",
}


class _UnusedChat:
    """``_reconcile`` never calls the chat; the stage still needs a protocol-shaped collaborator."""

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        raise AssertionError("the chat is not called by _reconcile")


def _record(path: Path, **over: Any) -> None:
    record = dict(_DEFAULT_RECORD)
    record.update(over)
    record_item_disposition(path, **record)


def test_the_dump_is_off_by_default(monkeypatch: Any, tmp_path: Path) -> None:
    monkeypatch.delenv(EXTRACTION_DEBUG_ENV, raising=False)
    assert extraction_debug_path() is None
    monkeypatch.setenv(EXTRACTION_DEBUG_ENV, "   ")
    assert extraction_debug_path() is None

    path = tmp_path / "items.jsonl"
    record_item_disposition(None, **_DEFAULT_RECORD)
    assert not path.exists()


def test_a_record_has_exactly_the_pinned_ten_fields(monkeypatch: Any, tmp_path: Path) -> None:
    path = tmp_path / "items.jsonl"
    monkeypatch.setenv(EXTRACTION_DEBUG_ENV, str(path))
    assert extraction_debug_path() == path
    _record(path)
    lines = path.read_text("utf-8").splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert set(parsed) == FIELDS
    assert parsed["disposition"] == "asserted"
    assert len(parsed["sentence_hash"]) == 64
    assert parsed["row_code"] == "no_row_label"


def test_the_record_carries_no_source_text(monkeypatch: Any, tmp_path: Path) -> None:
    path = tmp_path / "items.jsonl"
    monkeypatch.setenv(EXTRACTION_DEBUG_ENV, str(path))
    _record(path, disposition="surface_form_unmatched", row_code="no_scope")
    text = path.read_text("utf-8")
    for value in json.loads(text).values():
        assert isinstance(value, (str, type(None)))
    assert " " not in text  # ids, 64-hex hashes, closed codes and null only


def test_an_unwritable_path_is_swallowed(tmp_path: Path) -> None:
    missing = tmp_path / "no-such-dir" / "items.jsonl"
    record_item_disposition(missing, **_DEFAULT_RECORD)
    assert not missing.exists()


def _reply(items: list[ReplyItem]) -> ExtractionReply:
    return ExtractionReply(
        input="martes.prompt_input.extraction/1",
        profile_id=PROFILE_ID,
        publication_id="pub_" + "b" * 32,
        items=items,
    )


def _item(sentence_id: str, value: float) -> ReplyItem:
    return ReplyItem(
        sentence_id=sentence_id,
        property_id="specific_capacity",
        value=value,
        unit="mAh/g",
        conditions=[],
        confidence="high",
        material_mention=None,
    )


def _result(reply: ExtractionReply) -> ChatResult:
    return ChatResult(
        output=reply,
        role="ingestion",
        model_tag="glm-5.3-flash:cloud",
        prompt_id="martes.prompt.extraction",
        prompt_version="0.3.0",
        prompt_sha256="e" * 64,
        output_mode="tool",
        requests=1,
        input_tokens=0,
        output_tokens=0,
        call_ids=(1,),
        persist_text="never",
    )


def test_the_stage_writes_one_line_per_item_and_none_when_off(
    table_fixture: Any, world: Any, monkeypatch: Any, tmp_path: Path
) -> None:
    stage = ExtractionStage(chat=_UnusedChat(), database=world.database, store=world.store)
    numbered = {
        "s1": table_fixture.by_role["cell_a"],
        "s2": table_fixture.by_role["cell_b"],
    }
    geometry = derive_table_geometry(table_fixture.sentences, table_fixture.sidecar)
    reply = _reply([_item("s1", 42.0), _item("s2", 57.0)])

    monkeypatch.delenv(EXTRACTION_DEBUG_ENV, raising=False)
    off = stage._reconcile(
        reply,
        context=world.publication,
        result=_result(reply),
        numbered=numbered,
        table_geometry=geometry,
    )

    path = tmp_path / "items.jsonl"
    monkeypatch.setenv(EXTRACTION_DEBUG_ENV, str(path))
    on = stage._reconcile(
        reply,
        context=world.publication,
        result=_result(reply),
        numbered=numbered,
        table_geometry=geometry,
    )

    # Off leaves the pipeline record byte-identical; only the file differs.
    assert off.extraction.model_dump_json() == on.extraction.model_dump_json()
    lines = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    assert len(lines) == 2
    assert {line["value_id"] for line in lines} == {item.value_id for item in on.extraction.items}
    assert all(line["disposition"] == "asserted" for line in lines)
    assert all(set(line) == FIELDS for line in lines)


def test_a_recorded_scope_resolves_and_is_subset_of_the_cell_scope(
    table_fixture: Any, world: Any, monkeypatch: Any, tmp_path: Path
) -> None:
    path = tmp_path / "items.jsonl"
    monkeypatch.setenv(EXTRACTION_DEBUG_ENV, str(path))
    stage = ExtractionStage(chat=_UnusedChat(), database=world.database, store=world.store)
    cell = table_fixture.by_role["cell_a"]
    numbered = {"s1": cell}
    geometry = derive_table_geometry(table_fixture.sentences, table_fixture.sidecar)
    reply = _reply([_item("s1", 42.0)])
    stage._reconcile(
        reply,
        context=world.publication,
        result=_result(reply),
        numbered=numbered,
        table_geometry=geometry,
    )

    (line,) = [json.loads(raw) for raw in path.read_text("utf-8").splitlines()]
    scope = resolve_table_scope(
        geometry[cell.span_id], declares=lambda text: True, material_check=None
    )
    assert scope.column_header is not None and scope.row_label is not None
    assert line["sentence_hash"] == cell.sentence_hash
    assert line["span_id"] == cell.span_id
    assert line["column_header_sentence_hash"] == scope.column_header.sentence_hash
    assert line["row_label_sentence_hash"] == scope.row_label.sentence_hash
    assert (line["header_code"], line["row_code"]) == (None, None)

    sidecar_hashes = {span.sentence_hash for span in table_fixture.sidecar.spans}
    recorded = {
        line["sentence_hash"],
        line["column_header_sentence_hash"],
        line["row_label_sentence_hash"],
    }
    assert recorded <= sidecar_hashes
    for digest in recorded:
        assert len(digest) == 64


def test_a_span_outside_the_geometry_records_no_scope(
    table_fixture: Any, world: Any, monkeypatch: Any, tmp_path: Path
) -> None:
    path = tmp_path / "items.jsonl"
    monkeypatch.setenv(EXTRACTION_DEBUG_ENV, str(path))
    stage = ExtractionStage(chat=_UnusedChat(), database=world.database, store=world.store)
    cell = table_fixture.by_role["cell_a"]
    reply = _reply([_item("s1", 42.0)])
    stage._reconcile(
        reply,
        context=world.publication,
        result=_result(reply),
        numbered={"s1": cell},
        table_geometry={},
    )
    (line,) = [json.loads(raw) for raw in path.read_text("utf-8").splitlines()]
    assert (line["header_code"], line["row_code"]) == ("no_scope", "no_scope")
    assert line["column_header_sentence_hash"] is None
    assert line["row_label_sentence_hash"] is None
