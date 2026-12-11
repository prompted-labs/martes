"""FU-M3-105: the extract stage's delivered asserted count survives a later stage's failure.

The count is written on the ``extract`` row itself (``_PipelineRecord._advance``), so a run that
fails afterwards leaves it readable on the abandoned row instead of losing it with the in-memory
state. The tests below drive the record seat with a real staged row and a real database:

* a run that fails after extract reads the count back from the abandoned row;
* a failed extract row writes no count (the branch requires ``state == "ok"``);
* ``_abandoned_row`` preserves a count the row already carries;
* the count equals the number of ``disposition == "asserted"`` items, not the record length.

Red-on-remove: deleting the extract branch in ``_advance`` makes the first test read ``0``.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.stage import STAGE_ORDER, StageName, StageState
from martes.contracts.stage import Stage as StageRow
from martes.extraction.predicates import asserted_items
from martes.extraction.stage import ExtractionOutcome
from martes.graph.publish import _abandoned_row
from martes.graph.store import GraphStore
from martes.orchestrate.ingest import (
    _PipelineRecord,
    _staged_publication,
    _WireState,
)
from martes.state import (
    Database,
    ensure_publication_schema,
    ensure_stage_schema,
    prepare_data_directory,
    read_publication,
    write_publication,
)

PUBLICATION_ID = "pub_" + "a" * 32
PDF_SHA = "a" * 64
STAGED_AT = "2026-12-07T00:00:00Z"
JOB_ID = "inbox:run1:1"
ASSERTED = 3
DUPLICATE = 1


def _inbox_job() -> InboxJob:
    """The DOI job the staged row names; only its identity fields reach the publication row."""
    return InboxJob(
        job_id=JOB_ID,
        doi="10.1234/example",
        doi_verified_by="crossref",
        resolver="unpaywall",
        oa_status="gold",
        license="cc-by-4.0",
        oa_location=InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        location_query_stripped=False,
        sha256=PDF_SHA,
        byte_length=1,
        digest_source="oa_location",
        fetch_run_id="run1",
        evidence_id="ev-acquire-9f2c1e",
        created_at=STAGED_AT,
        contract_version="martes.inbox/2",
    )


def _item(**over: Any) -> ExtractedValue:
    index = over.pop("index", 0)
    values: dict[str, Any] = {
        "value_id": "val_" + f"{index:032x}",
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "quote": "The specific capacity is 150 mAh/g.",
        "confidence": "high",
        "material_mention": None,
        "material_key": None,
        "material_entity_id": None,
        "source": SourceSpan(
            page=1,
            section="results",
            sentence_hash=f"{index:064x}",
            origin="text",
            span_id="spn_" + "a" * 32,
        ),
        "disposition": "asserted",
        "conflict_group_id": None,
        "prompt_id": "martes.prompt.extraction",
        "prompt_version": "0.3.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    values.update(over)
    return ExtractedValue(**values)


def _outcome(asserted: int = ASSERTED) -> ExtractionOutcome:
    """One delivery: ``asserted`` asserted values plus one duplicate the count must not include."""
    items = [_item(index=index) for index in range(asserted)]
    items.extend(
        _item(index=asserted + offset, disposition="duplicate") for offset in range(DUPLICATE)
    )
    return ExtractionOutcome(
        publication_id=PUBLICATION_ID,
        extraction=Extraction(
            profile_id="profile.m3.1", publication_id=PUBLICATION_ID, items=items
        ),
        review_rows=(),
        dropped=(),
        attestation_grade=(),
    )


def _row(stage: StageName, state: StageState, reason_code: str | None = None) -> StageRow:
    return StageRow(
        publication_id=PUBLICATION_ID,
        stage=stage,
        seq=STAGE_ORDER.index(stage) + 1,
        state=state,
        reason_code=reason_code,
        duration_ms=1,
        started_at=STAGED_AT,
    )


@dataclass(frozen=True)
class _World:
    database: Database
    record: _PipelineRecord
    state: _WireState


def _build_world(tmp_path: Path) -> _World:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    ensure_publication_schema(database)
    ensure_stage_schema(database)
    job = _inbox_job()
    staged = _staged_publication(job, PUBLICATION_ID)
    write_publication(database, staged)
    state = _WireState(publication=staged, inbox_job=job)
    record = _PipelineRecord(
        state=state,
        database=database,
        graph_store=GraphStore(directory),
        delete_points=None,
    )
    return _World(database=database, record=record, state=state)


@pytest.fixture
def record_world(tmp_path: Path) -> Iterator[_World]:
    built = _build_world(tmp_path)
    try:
        yield built
    finally:
        built.database.close()


def test_a_later_failure_leaves_the_delivered_count_on_the_abandoned_row(
    record_world: _World,
) -> None:
    record_world.state.extraction = _outcome()
    record_world.record(_row("extract", "ok"))

    after_extract = read_publication(record_world.database, PUBLICATION_ID)
    assert after_extract is not None
    assert after_extract.state == "staged"
    assert after_extract.value_count == ASSERTED

    record_world.record(_row("ontology", "failed", "egress_timeout"))

    abandoned = read_publication(record_world.database, PUBLICATION_ID)
    assert abandoned is not None
    assert abandoned.state == "abandoned"
    assert abandoned.failed_stage == "ontology"
    # Red-on-remove: deleting the extract branch in ``_advance`` reads 0 here.
    assert abandoned.value_count == ASSERTED


def test_a_failed_extract_row_writes_no_count(record_world: _World) -> None:
    # The delivery is present, so only the failed row's own state can keep the count unwritten.
    record_world.state.extraction = _outcome()
    record_world.record(_row("extract", "failed", "ingest_refused"))

    row = read_publication(record_world.database, PUBLICATION_ID)
    assert row is not None
    assert row.state == "abandoned"
    assert row.failed_stage == "extract"
    assert row.value_count == 0


def test_the_count_equals_the_asserted_items_not_the_record_length(
    record_world: _World,
) -> None:
    outcome = _outcome(asserted=4)
    record_world.state.extraction = outcome
    record_world.record(_row("extract", "ok"))

    row = read_publication(record_world.database, PUBLICATION_ID)
    assert row is not None
    assert len(outcome.extraction.items) == 5
    assert row.value_count == len(asserted_items(outcome.extraction)) == 4


def test_abandoned_row_preserves_a_carried_value_count() -> None:
    carried = _staged_publication(_inbox_job(), PUBLICATION_ID).model_copy(
        update={"value_count": 5}
    )
    abandoned = _abandoned_row(carried, "ontology", "egress_timeout")

    assert abandoned.state == "abandoned"
    assert abandoned.value_count == 5
